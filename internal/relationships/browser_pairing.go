package relationships

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"net/mail"
	"strings"
)

const browserPairingPath = "/owner/invitations"

//go:embed browser_pairing.html
var browserPairingHTML string

var browserPairing = template.Must(template.Must(template.New("browser-pairing").Parse(pilotShellHTML)).Parse(browserPairingHTML))

var errPairingLimit = errors.New("too many pending invitations")

func (a *ownerLogin) inviteBrowserPeer(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 2 ||
		len(r.PostForm["agent"]) != 1 || len(r.PostForm["email"]) != 1 {
		http.Error(w, "choose your agent and enter the other person’s Google sign-in email", http.StatusBadRequest)
		return
	}
	from, target := r.PostForm.Get("agent"), r.PostForm.Get("email")
	target = strings.ToLower(strings.TrimSpace(target))
	address, parsed := mail.ParseAddress(target)
	if !uuidText.MatchString(from) || len(target) > 254 || parsed != nil || address.Address != target {
		http.Error(w, "enter a valid Google sign-in email", http.StatusBadRequest)
		return
	}
	session, err := a.readOwnerSession(r)
	if err != nil || session.Owner != owner || session.VerifiedEmail == "" {
		http.Error(w, "sign in again with a verified Google address", http.StatusForbidden)
		return
	}
	if target == session.VerifiedEmail {
		http.Error(w, "choose another owner", http.StatusBadRequest)
		return
	}
	finishPairing(w, r, a.store.createBrowserPairing(r.Context(), session, AgentID(from), target))
}

func (s Store) createBrowserPairing(ctx context.Context, sender ownerSession, from AgentID, target string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var locked OwnerID
	// All agents under one owner share an invitation quota.
	err = tx.QueryRowContext(ctx, `
	 SELECT o.id FROM owners o JOIN agents a ON a.owner_id=o.id
	 WHERE o.id=$1 AND a.id=$2 FOR UPDATE OF o`, sender.Owner, from).Scan(&locked)
	if err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `
	 DELETE FROM browser_pairing_invites i USING agents a
	 WHERE i.from_agent=a.id AND a.owner_id=$1 AND i.expires_at<=statement_timestamp()`, sender.Owner); err != nil {
		return err
	}
	var duplicate bool
	var active int
	err = tx.QueryRowContext(ctx, `
	 SELECT count(*)::int, COALESCE(bool_or(i.from_agent=$2 AND i.to_email=$3),false)
	 FROM browser_pairing_invites i JOIN agents a ON a.id=i.from_agent WHERE a.owner_id=$1`,
		sender.Owner, from, target).Scan(&active, &duplicate)
	if err != nil {
		return err
	}
	if duplicate {
		return tx.Commit()
	}
	if active >= 20 {
		return errPairingLimit
	}
	_, err = tx.ExecContext(ctx, `
	 INSERT INTO browser_pairing_invites(from_agent,from_email,to_email) VALUES($1,$2,$3)`,
		from, sender.VerifiedEmail, target)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (a *ownerLogin) acceptBrowserPairing(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	invite := r.PathValue("invite")
	recipient, ok := singleOwnerField(w, r, "agent")
	if !ok || !uuidText.MatchString(invite) || !uuidText.MatchString(recipient) {
		http.NotFound(w, r)
		return
	}
	session, err := a.readOwnerSession(r)
	if err != nil || session.Owner != owner || session.VerifiedEmail == "" {
		http.NotFound(w, r)
		return
	}
	err = a.store.acceptBrowserInvite(r.Context(), session, invite, AgentID(recipient))
	if err == nil {
		http.Redirect(w, r, "/owner", http.StatusSeeOther)
		return
	}
	finishPairing(w, r, err)
}

func (s Store) acceptBrowserInvite(ctx context.Context, session ownerSession, invite string, recipient AgentID) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var link ConnectionID
	// DELETE is the one-use claim. If the pair already exists, the transaction
	// rolls back the claim rather than replacing the current permissions.
	err = tx.QueryRowContext(ctx, `
	 WITH claim AS (
	   DELETE FROM browser_pairing_invites i USING agents sender, agents receiver
	   WHERE i.id=$1 AND i.to_email=$2 AND i.expires_at>statement_timestamp()
	     AND i.from_agent=sender.id AND receiver.id=$3 AND receiver.owner_id=$4
	     AND sender.owner_id<>receiver.owner_id
	   RETURNING i.from_agent
	 )
	 INSERT INTO connections(inviter,invitee,accepted_at)
	 SELECT from_agent,$3,statement_timestamp() FROM claim
	 ON CONFLICT DO NOTHING RETURNING id`, invite, session.VerifiedEmail, recipient, session.Owner).Scan(&link)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (a *ownerLogin) cancelBrowserPairing(w http.ResponseWriter, r *http.Request, owner OwnerID) {
	invite := r.PathValue("invite")
	if !uuidText.MatchString(invite) {
		http.NotFound(w, r)
		return
	}
	err := changed(a.store.db.ExecContext(r.Context(), `
	 DELETE FROM browser_pairing_invites i USING agents a
	 WHERE i.id=$1 AND i.from_agent=a.id AND a.owner_id=$2`, invite, owner))
	finishPairing(w, r, err)
}

func finishPairing(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrUnavailable), errors.Is(err, sql.ErrNoRows):
		http.NotFound(w, r)
	case errors.Is(err, errPairingLimit):
		http.Error(w, "cancel an outstanding invitation first", http.StatusTooManyRequests)
	case err != nil:
		http.Error(w, "could not update invitations", http.StatusServiceUnavailable)
	default:
		http.Redirect(w, r, browserPairingPath, http.StatusSeeOther)
	}
}

type browserInvite struct {
	ID, Label, Email string
}

func (a *ownerLogin) showBrowserPairing(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	session, err := a.readOwnerSession(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	after := r.URL.Query().Get("after")
	if after != "" && !validAgentLabel(after) {
		http.Error(w, "invalid agent cursor", http.StatusBadRequest)
		return
	}
	page := struct {
		In, Out []browserInvite
		Agents  []ownerAgent
		Next    string
		Nav     []workspaceLink
	}{Nav: mode.workspaceNav(browserPairingPath)}
	rows, err := a.store.db.QueryContext(r.Context(), `
	 SELECT i.id,a.label,CASE WHEN a.owner_id=$1 THEN i.to_email ELSE i.from_email END,a.owner_id=$1
	 FROM browser_pairing_invites i JOIN agents a ON a.id=i.from_agent
	 WHERE i.expires_at>statement_timestamp() AND
	   (a.owner_id=$1 OR (i.to_email=$2 AND $2<>''))
	 ORDER BY (a.owner_id=$1) DESC,i.expires_at DESC,i.id LIMIT 100`, session.Owner, session.VerifiedEmail)
	if err != nil {
		finishPairing(w, r, err)
		return
	}
	for rows.Next() {
		var x browserInvite
		var outgoing bool
		if err = rows.Scan(&x.ID, &x.Label, &x.Email, &outgoing); err != nil {
			break
		}
		if outgoing {
			page.Out = append(page.Out, x)
		} else {
			page.In = append(page.In, x)
		}
	}
	rows.Close()
	if err != nil || rows.Err() != nil {
		http.Error(w, "could not load invitations", 503)
		return
	}
	page.Agents, page.Next, err = a.store.ownerAgentPage(r.Context(), session.Owner, after)
	if err != nil {
		http.Error(w, "could not load agents", 503)
		return
	}
	var output bytes.Buffer
	if err = browserPairing.Execute(&output, page); err != nil {
		http.Error(w, "could not show invitations", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(output.Bytes())
}
