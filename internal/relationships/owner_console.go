package relationships

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"html/template"
	"net/http"
	"net/url"
)

type ownerConnection struct {
	ID                            ConnectionID
	LocalAgent, PeerAgent         AgentID
	Accepted, CanReceive, CanSend bool
}

func (s Store) openConnections(ctx context.Context, owner OwnerID) ([]ownerConnection, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT c.id, c.inviter, c.invitee, c.accepted_at IS NOT NULL,
		       c.accept_from_invitee, c.accept_from_inviter
		FROM agents a JOIN connections c ON c.inviter = a.id
		WHERE a.owner_id = $1 AND c.revoked_at IS NULL
		UNION ALL
		SELECT c.id, c.invitee, c.inviter, c.accepted_at IS NOT NULL,
		       c.accept_from_inviter, c.accept_from_invitee
		FROM agents a JOIN connections c ON c.invitee = a.id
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
		if err := rows.Scan(&conn.ID, &conn.LocalAgent, &conn.PeerAgent, &conn.Accepted, &conn.CanReceive, &conn.CanSend); err != nil {
			return nil, err
		}
		result = append(result, conn)
	}
	return result, rows.Err()
}

//go:embed owner_console.html
var ownerConsoleHTML string

var ownerConsole = template.Must(template.New("connections").Parse(ownerConsoleHTML))

// Owner sessions can manage connections but cannot read or send peer messages.
func (a *ownerLogin) console() http.Handler {
	callback, _ := url.Parse(a.oauth.RedirectURL) // validated by newOwnerLogin
	origin := callback.Scheme + "://" + callback.Host
	mux := http.NewServeMux()
	mux.HandleFunc("GET /owner/login", a.start)
	mux.HandleFunc("GET "+ownerCallbackPath, a.callback)
	mux.HandleFunc("GET /owner", a.showConnections)
	mux.HandleFunc("GET /owner/agents", a.showAgents)
	mux.HandleFunc("POST /owner/agents", a.ownerPost(origin, a.registerAgent))
	mux.HandleFunc("GET /owner/agents/{agent}/credentials", a.showCredentials)
	mux.HandleFunc("POST /owner/agents/{agent}/credentials", a.ownerPost(origin, a.issueCredential))
	mux.HandleFunc("POST /owner/credentials/{credential}/revoke", a.ownerPost(origin, a.revokeCredential))
	mux.HandleFunc("POST /owner/connections/{connection}/revoke", a.ownerPost(origin, func(w http.ResponseWriter, r *http.Request, owner OwnerID) {
		id := r.PathValue("connection")
		if !uuidText.MatchString(id) {
			http.NotFound(w, r)
			return
		}
		if err := a.store.Revoke(r.Context(), owner, ConnectionID(id)); errors.Is(err, ErrUnavailable) {
			http.NotFound(w, r)
			return
		} else if err != nil {
			http.Error(w, "could not revoke connection", http.StatusServiceUnavailable)
			return
		}
		http.Redirect(w, r, "/owner", http.StatusSeeOther)
	}))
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

func (a *ownerLogin) showConnections(w http.ResponseWriter, r *http.Request) {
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
	data := struct {
		Connections []ownerConnection
		More        bool
	}{rows, more}
	var output bytes.Buffer
	if err := ownerConsole.Execute(&output, data); err != nil {
		http.Error(w, "could not render connections", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(output.Bytes())
}
