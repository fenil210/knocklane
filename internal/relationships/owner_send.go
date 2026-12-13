package relationships

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"html/template"
	"net/http"
)

const ownerSendPath = "/owner/connections/{connection}/send"

//go:embed owner_send.html
var ownerSendHTML string

var ownerSend = template.Must(template.Must(template.New("send").Parse(pilotShellHTML)).Parse(ownerSendHTML))

type ownerSendPair struct {
	Sender, Recipient           AgentID
	SenderLabel, RecipientLabel string
}

type rowQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// Resolve the peer from the connection and authenticated owner. A composed
// message cannot pick an agent ID or override the receiver's admission policy.
func findOwnerSendPair(ctx context.Context, query rowQueryer, owner OwnerID, id ConnectionID) (ownerSendPair, error) {
	var pair ownerSendPair
	err := query.QueryRowContext(ctx, `
		SELECT own.id, peer.id, own.label, peer.label
		FROM connections c JOIN agents own ON own.id IN (c.inviter, c.invitee)
		JOIN agents peer ON peer.id = CASE WHEN own.id = c.inviter THEN c.invitee ELSE c.inviter END
		WHERE c.id = $1 AND own.owner_id = $2 AND peer.owner_id <> $2
		  AND c.accepted_at IS NOT NULL AND c.revoked_at IS NULL
		  AND CASE WHEN own.id = c.inviter THEN c.incoming_from_inviter ELSE c.incoming_from_invitee END IN ('ask', 'allow')
	`, id, owner).Scan(&pair.Sender, &pair.Recipient, &pair.SenderLabel, &pair.RecipientLabel)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrUnavailable
	}
	return pair, err
}

func (a *ownerLogin) composeOwnerRequest(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	connection := ConnectionID(r.PathValue("connection"))
	if !uuidText.MatchString(string(connection)) {
		http.NotFound(w, r)
		return
	}
	pair, err := findOwnerSendPair(r.Context(), a.store.db, owner, connection)
	if err != nil {
		finishOwnerSend(w, r, err)
		return
	}
	var nonce [16]byte
	rand.Read(nonce[:])
	var page bytes.Buffer
	if err := ownerSend.Execute(&page, struct {
		Nav        []workspaceLink
		Connection ConnectionID
		Pair       ownerSendPair
		Key        string
	}{mode.workspaceNav(""), connection, pair, fmt.Sprintf("%x-%x-%x-%x-%x", nonce[:4], nonce[4:6], nonce[6:8], nonce[8:10], nonce[10:])}); err != nil {
		http.Error(w, "could not render the request form", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(page.Bytes())
}

func (a *ownerLogin) sendOwnerRequest(w http.ResponseWriter, r *http.Request, owner OwnerID, connection ConnectionID) {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := r.ParseForm(); err != nil || len(r.PostForm) != 2 || len(r.PostForm["body"]) != 1 ||
		len(r.PostForm["request_key"]) != 1 || !validMessageBody(r.PostForm.Get("body")) ||
		!uuidText.MatchString(r.PostForm.Get("request_key")) {
		http.Error(w, "enter a request of at most 16 KiB", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	tx, err := a.store.db.BeginTx(ctx, nil)
	if err != nil {
		finishOwnerSend(w, r, err)
		return
	}
	defer tx.Rollback()
	pair, err := findOwnerSendPair(ctx, tx, owner, connection)
	if err != nil {
		finishOwnerSend(w, r, err)
		return
	}
	// Admission rechecks the current peer policy under the revocation lock.
	message, err := admitMessage(ctx, tx, pair.Sender, connection, pair.Recipient, r.PostForm.Get("request_key"), r.PostForm.Get("body"))
	if err == nil {
		err = recordOwnerMessageEvent(ctx, tx, owner, message, ownerSentRequest)
	}
	if err == nil {
		err = tx.Commit()
	}
	finishOwnerSend(w, r, err)
}

func finishOwnerSend(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, ErrUnavailable):
		http.NotFound(w, r)
	case errors.Is(err, ErrRequestConflict):
		http.Error(w, "a different request was already sent from this form", http.StatusConflict)
	case err != nil:
		http.Error(w, "could not send request", http.StatusServiceUnavailable)
	default:
		http.Redirect(w, r, "/owner/activity", http.StatusSeeOther)
	}
}
