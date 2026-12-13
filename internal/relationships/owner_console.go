package relationships

import (
	"bytes"
	"context"
	_ "embed"
	"html/template"
	"net/http"
	"net/url"
)

type ownerConnection struct {
	ID                    ConnectionID
	LocalLabel, PeerLabel string
	Incoming, Outgoing    IncomingMode
	Accepted              bool
	IncomingInvite        bool
}

func (s Store) openConnections(ctx context.Context, owner OwnerID) ([]ownerConnection, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.id, a.label, peer.label, c.accepted_at IS NOT NULL,
		       c.incoming_from_invitee, c.incoming_from_inviter, false
		FROM agents a JOIN connections c ON c.inviter = a.id JOIN agents peer ON peer.id=c.invitee
		WHERE a.owner_id = $1 AND c.revoked_at IS NULL
		UNION ALL
		SELECT c.id, a.label, peer.label, c.accepted_at IS NOT NULL,
		       c.incoming_from_inviter, c.incoming_from_invitee, true
		FROM agents a JOIN connections c ON c.invitee = a.id JOIN agents peer ON peer.id=c.inviter
		WHERE a.owner_id = $1 AND c.revoked_at IS NULL
		ORDER BY id LIMIT 51
	`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []ownerConnection
	for rows.Next() {
		var conn ownerConnection
		if err := rows.Scan(&conn.ID, &conn.LocalLabel, &conn.PeerLabel, &conn.Accepted, &conn.Incoming, &conn.Outgoing, &conn.IncomingInvite); err != nil {
			return nil, err
		}
		result = append(result, conn)
	}
	return result, rows.Err()
}

//go:embed owner_console.html
var ownerConsoleHTML string

//go:embed pilot_shell.html
var pilotShellHTML string

var ownerConsole = template.Must(template.Must(template.New("connections").Parse(pilotShellHTML)).Parse(ownerConsoleHTML))

// The private MCP console lets a signed-in owner send a linked reply
// without giving their read-only connector permission to send.
type consoleMode int

const (
	consoleLocal consoleMode = iota
	consoleMCP
	consoleBrowser
	consoleBrowserMCP
)

func (m consoleMode) browser() bool { return m == consoleBrowser || m == consoleBrowserMCP }

func (m consoleMode) hasMCP() bool               { return m == consoleMCP || m == consoleBrowserMCP }
func (m consoleMode) hasLegacyCredentials() bool { return m == consoleLocal || m == consoleMCP }

type workspaceLink struct {
	Path, Label string
	Current     bool
}

func (m consoleMode) workspaceNav(current string) []workspaceLink {
	var nav []workspaceLink
	add := func(path, label string) {
		nav = append(nav, workspaceLink{path, label, path == current})
	}
	add("/owner", "Connections")
	add("/owner/agents", "Your agents")
	if m.browser() {
		add(browserPairingPath, "Invitations")
	}
	if m.hasMCP() {
		add("/owner/installations", "Connected apps")
	}
	return nav
}

func (a *ownerLogin) console(mode consoleMode) http.Handler {
	callback, _ := url.Parse(a.oauth.RedirectURL) // validated by newOwnerLogin
	origin := callback.Scheme + "://" + callback.Host
	mux := http.NewServeMux()
	mux.HandleFunc("GET /owner/login", a.start)
	mux.HandleFunc("GET "+ownerCallbackPath, a.callback)
	mux.HandleFunc("GET /owner", func(w http.ResponseWriter, r *http.Request) {
		a.showConnections(w, r, mode)
	})
	if mode != consoleLocal {
		mux.HandleFunc("GET "+ownerSendPath, func(w http.ResponseWriter, r *http.Request) { a.composeOwnerRequest(w, r, mode) })
		mux.HandleFunc("POST "+ownerSendPath, a.connectionPost(origin, a.sendOwnerRequest))
		mux.HandleFunc("GET /owner/activity", func(w http.ResponseWriter, r *http.Request) { a.showOwnerActivity(w, r, mode) })
		mux.HandleFunc("GET /owner/replies", func(w http.ResponseWriter, r *http.Request) { a.showReplyableRequests(w, r, mode) })
		mux.HandleFunc("POST "+ownerReplyPath, a.connectionPost(origin, a.sendOwnerReply))
	}
	if mode == consoleBrowserMCP {
		mux.HandleFunc("GET "+draftPagePath, func(w http.ResponseWriter, r *http.Request) { a.showMCPDrafts(w, r, mode) })
		mux.HandleFunc("POST "+draftPagePath+"/{draft}", a.ownerPost(origin, a.decideMCPDraft))
	}
	if mode.hasMCP() {
		mux.HandleFunc("GET /owner/installations", func(w http.ResponseWriter, r *http.Request) { a.showMCPInstallations(w, r, mode) })
		mux.HandleFunc("POST /owner/installations/{installation}/revoke", a.ownerPost(origin, a.revokeMCPInstallation))
	}
	mux.HandleFunc("GET /owner/agents", func(w http.ResponseWriter, r *http.Request) { a.showAgents(w, r, mode) })
	mux.HandleFunc("POST /owner/agents", a.ownerPost(origin, a.registerAgent))
	if mode.hasLegacyCredentials() {
		mux.HandleFunc("GET /owner/agents/{agent}/credentials", a.showCredentials)
		mux.HandleFunc("POST /owner/agents/{agent}/credentials", a.ownerPost(origin, a.issueCredential))
		mux.HandleFunc("POST /owner/credentials/{credential}/revoke", a.ownerPost(origin, a.revokeCredential))
	}
	if mode.browser() {
		mux.HandleFunc("GET "+browserPairingPath, func(w http.ResponseWriter, r *http.Request) { a.showBrowserPairing(w, r, mode) })
		mux.HandleFunc("POST "+browserPairingPath, a.ownerPost(origin, a.inviteBrowserPeer))
		mux.HandleFunc("POST "+browserPairingPath+"/agents", a.ownerPost(origin, a.registerInvitationAgent))
		mux.HandleFunc("POST "+browserPairingPath+"/{invite}/accept", a.ownerPost(origin, a.acceptBrowserPairing))
		mux.HandleFunc("POST "+browserPairingPath+"/{invite}/cancel", a.ownerPost(origin, a.cancelBrowserPairing))
	} else {
		mux.HandleFunc("POST /owner/agents/{agent}/invite", a.ownerPost(origin, a.invitePeer))
	}
	mux.HandleFunc("POST /owner/connections/{connection}/accept", a.connectionPost(origin, a.acceptPeer))
	mux.HandleFunc("POST /owner/connections/{connection}/incoming", a.connectionPost(origin, a.setPeerIncoming))
	mux.HandleFunc("POST /owner/connections/{connection}/requests/{request}/decision", a.connectionPost(origin, a.decidePeerRequest))
	mux.HandleFunc("POST /owner/connections/{connection}/revoke", a.connectionPost(origin, a.revokePeer))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		mux.ServeHTTP(w, r)
	})
}

func (a *ownerLogin) ownerPost(origin string, action func(http.ResponseWriter, *http.Request, OwnerID)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != origin {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		owner, err := a.session(r)
		if err != nil {
			http.Error(w, "sign in required", http.StatusUnauthorized)
			return
		}
		action(w, r, owner)
	}
}

func (a *ownerLogin) showConnections(w http.ResponseWriter, r *http.Request, mode consoleMode) {
	owner, err := a.session(r)
	if err != nil {
		http.Redirect(w, r, "/owner/login", http.StatusSeeOther)
		return
	}
	rows, err := a.store.openConnections(r.Context(), owner)
	if err != nil {
		http.Error(w, "could not load connections", http.StatusServiceUnavailable)
		return
	}
	more := len(rows) > 50
	if more {
		rows = rows[:50]
	}
	pending, err := a.store.pendingOwnerRequests(r.Context(), owner)
	if err != nil {
		http.Error(w, "could not load requests for review", http.StatusServiceUnavailable)
		return
	}
	morePending := len(pending) > pendingOwnerPageSize
	if morePending {
		pending = pending[:pendingOwnerPageSize]
	}
	data := struct {
		Connections []ownerConnection
		Pending     []pendingOwnerRequest
		More        bool
		MorePending bool
		Nav         []workspaceLink
		Drafts      bool
		OwnerTools  bool
		Browser     bool
	}{rows, pending, more, morePending, mode.workspaceNav("/owner"), mode == consoleBrowserMCP, mode != consoleLocal, mode.browser()}
	var output bytes.Buffer
	if err := ownerConsole.Execute(&output, data); err != nil {
		http.Error(w, "could not render connections", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(output.Bytes())
}
