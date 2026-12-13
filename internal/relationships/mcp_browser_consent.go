package relationships

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
)

//go:embed mcp_browser_consent.html
var mcpConsentHTML string
var mcpConsentPage = template.Must(template.Must(template.New("mcp-consent").Parse(pilotShellHTML)).Parse(mcpConsentHTML))
var mcpState = regexp.MustCompile(`^[\x21-\x7e]{1,256}$`)

const mcpAuthorizePath = "/authorize"
const grokBrowserCallback = "https://www.cursor.com/agents/mcp/oauth/callback"

func (a *ownerLogin) privateMCPAuthorize(host string, clients map[string]mcpRegistration, primary string, enableDrafts bool) http.Handler {
	origin := "https://" + host
	policy := "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	callbackPolicy := func(client mcpClient) string {
		redirect, _ := url.Parse(client.redirect) // validated at startup
		if client.redirect == grokBrowserCallback {
			return policy
		}
		return policy + " https://" + redirect.Host
	}
	handler := http.NewServeMux()
	handler.HandleFunc("GET "+mcpAuthorizePath, func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.RawQuery) > 4096 {
			http.Error(w, "invalid authorization parameters", http.StatusBadRequest)
			return
		}
		q, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil {
			http.Error(w, "invalid authorization parameters", http.StatusBadRequest)
			return
		}
		for _, field := range []string{"client_id", "redirect_uri", "resource", "response_type", "scope", "state", "code_challenge", "code_challenge_method"} {
			if len(q[field]) != 1 {
				http.Error(w, "invalid authorization parameters", http.StatusBadRequest)
				return
			}
		}
		registration, registered := clients[q.Get("client_id")]
		client := registration.mcpClient
		wantsDrafts := enableDrafts && (q.Get("scope") == mcpReadScope+" "+mcpDraftScope || q.Get("scope") == mcpDraftScope+" "+mcpReadScope)
		challenge, ok := decodeMCPSecret(q.Get("code_challenge"))
		if !ok || q.Get("code_challenge_method") != "S256" || q.Get("response_type") != "code" ||
			!registered || q.Get("redirect_uri") != client.redirect ||
			q.Get("resource") != client.resource || (q.Get("scope") != mcpReadScope && !wantsDrafts) || !mcpState.MatchString(q.Get("state")) {
			http.Error(w, "invalid authorization parameters", http.StatusBadRequest)
			return
		}
		owner, err := a.session(r)
		if err != nil {
			a.startFor(w, r, mcpAuthorizePath+"?"+q.Encode())
			return
		}
		data := struct {
			Client, ClientID, Attempt string
			Agents                    []ownerAgent
			WantsDrafts               bool
		}{Client: registration.name, ClientID: client.id, WantsDrafts: wantsDrafts}
		ctx := r.Context()
		rows, err := a.store.db.QueryContext(ctx, `
			SELECT id, label FROM agents WHERE owner_id = $1 ORDER BY label LIMIT $2
		`, owner, ownerAgentPageSize)
		if err != nil {
			http.Error(w, "could not load your agents", http.StatusServiceUnavailable)
			return
		}
		defer rows.Close()
		for rows.Next() {
			var agent ownerAgent
			if err := rows.Scan(&agent.ID, &agent.Label); err != nil {
				http.Error(w, "could not load your agents", http.StatusServiceUnavailable)
				return
			}
			data.Agents = append(data.Agents, agent)
		}
		if rows.Err() != nil {
			http.Error(w, "could not load your agents", http.StatusServiceUnavailable)
			return
		}
		data.Attempt, err = a.store.startMCPAttempt(ctx, owner, client, challenge, q.Get("state"), wantsDrafts)
		if err != nil {
			http.Error(w, "could not prepare consent", http.StatusServiceUnavailable)
			return
		}
		var output bytes.Buffer
		if err := mcpConsentPage.Execute(&output, data); err != nil {
			http.Error(w, "could not render consent", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Security-Policy", callbackPolicy(client))
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(output.Bytes())
	})
	handler.HandleFunc("POST "+mcpAuthorizePath, a.ownerPost(origin, func(w http.ResponseWriter, r *http.Request, owner OwnerID) {
		r.Body = http.MaxBytesReader(w, r.Body, 1024)
		if err := r.ParseForm(); err != nil || len(r.PostForm["attempt"]) != 1 ||
			len(r.PostForm["decision"]) != 1 || len(r.PostForm["agent"]) > 1 || len(r.PostForm["client_id"]) > 1 {
			http.Error(w, "invalid consent form", http.StatusBadRequest)
			return
		}
		clientID := r.PostForm.Get("client_id")
		if !r.PostForm.Has("client_id") {
			// Forms opened before the client selector was introduced can only
			// belong to the primary client; the attempt still binds the client.
			clientID = primary
		}
		registration, registered := clients[clientID]
		if !registered {
			http.NotFound(w, r)
			return
		}
		client := registration.mcpClient
		decision, rawAgent := r.PostForm.Get("decision"), r.PostForm.Get("agent")
		if (decision != "allow" && decision != "deny") || (decision == "allow" && !uuidText.MatchString(rawAgent)) {
			http.Error(w, "invalid consent form", http.StatusBadRequest)
			return
		}
		code, state, err := a.store.completeMCPAttempt(r.Context(), owner, client, r.PostForm.Get("attempt"), AgentID(rawAgent), decision == "allow", enableDrafts)
		if errors.Is(err, ErrUnavailable) {
			slog.Info("MCP consent unavailable", "client", client.id)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusConflict)
			_ = mcpConsentPage.ExecuteTemplate(w, "consent-unavailable", nil)
			return
		}
		if err != nil {
			slog.Warn("MCP consent could not be saved", "client", client.id)
			http.Error(w, "could not save consent", http.StatusServiceUnavailable)
			return
		}
		redirect, _ := url.Parse(client.redirect) // validated at startup
		q := redirect.Query()
		q.Set("state", state)
		q.Set("iss", origin)
		if decision == "allow" {
			q.Set("code", code)
		} else {
			q.Set("error", "access_denied")
		}
		redirect.RawQuery = q.Encode()
		slog.Info("MCP consent handled", "client", client.id, "decision", decision)
		if client.redirect == grokBrowserCallback {
			// The app's browser handoff did not complete through a POST redirect.
			// Give the browser an ordinary navigation to the unchanged callback.
			var output bytes.Buffer
			if err := mcpConsentPage.ExecuteTemplate(&output, "return-to-app", struct {
				Client, URL string
				Allowed     bool
			}{registration.name, redirect.String(), decision == "allow"}); err != nil {
				http.Error(w, "could not render the app handoff", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(output.Bytes())
			return
		}
		w.Header().Set("Content-Security-Policy", callbackPolicy(client))
		http.Redirect(w, r, redirect.String(), http.StatusSeeOther)
	}))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", policy)
		if r.TLS == nil || r.Host != host {
			http.Error(w, "unexpected MCP consent origin", http.StatusMisdirectedRequest)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func (s Store) startMCPAttempt(ctx context.Context, owner OwnerID, client mcpClient, challenge []byte, state string, wantsDrafts bool) (string, error) {
	raw, digest, err := randomMCPSecret()
	if err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO mcp_consent_attempts (digest, owner_id, client_id, redirect_uri, resource, challenge, state, wants_drafts, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, statement_timestamp() + interval '5 minutes')
	`, digest[:], owner, client.id, client.redirect, client.resource, challenge, state, wantsDrafts)
	return raw, err
}

func (s Store) completeMCPAttempt(ctx context.Context, owner OwnerID, client mcpClient, attempt string, agent AgentID, allow, enableDrafts bool) (string, string, error) {
	raw, ok := decodeMCPSecret(attempt)
	if !ok {
		return "", "", ErrUnavailable
	}
	digest := sha256.Sum256(raw)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer tx.Rollback()
	var state string
	var challenge []byte
	var wantsDrafts bool
	err = tx.QueryRowContext(ctx, `
		DELETE FROM mcp_consent_attempts
		WHERE digest = $1 AND owner_id = $2 AND client_id = $3 AND redirect_uri = $4 AND resource = $5
		  AND expires_at > statement_timestamp()
		RETURNING state, challenge, wants_drafts
	`, digest[:], owner, client.id, client.redirect, client.resource).Scan(&state, &challenge, &wantsDrafts)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrUnavailable
	}
	if err != nil {
		return "", "", err
	}
	var code string
	if allow {
		code, err = writeMCPConsentCode(ctx, tx, owner, agent, client, challenge, wantsDrafts && enableDrafts)
		if err != nil {
			return "", "", err
		}
	}
	if err := tx.Commit(); err != nil {
		return "", "", err
	}
	return code, state, nil
}
