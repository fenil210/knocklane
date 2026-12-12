package relationships

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

const googleIssuer = "https://accounts.google.com"

// BrowserPilotHandler serves the invite-only owner site. The deployment
// terminates TLS at this handler's listener; forwarded headers are not auth.
func (s Store) BrowserPilotHandler(ctx context.Context, origin, clientID, secret string, mcp *MCPClientConfig) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() != u.Host ||
		net.ParseIP(u.Hostname()) != nil || !strings.Contains(u.Hostname(), ".") ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ".") ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.String() != origin || secret == "" {
		return nil, errOwnerConfig
	}
	login, err := newOwnerLogin(ctx, s, googleIssuer, clientID, secret, origin+ownerCallbackPath, nil)
	if err != nil {
		return nil, err
	}
	return login.browserPilotSite(mcp)
}

// browserPilotSite is shared by the production Google constructor and the
// controlled OIDC integration test. It mounts no legacy connector API.
func (a *ownerLogin) browserPilotSite(mcp *MCPClientConfig) (http.Handler, error) {
	a.invitedBrowser = true
	a.oauth.Scopes = append(a.oauth.Scopes, "email")
	u, _ := url.Parse(a.oauth.RedirectURL) // validated by newOwnerLogin
	mux := http.NewServeMux()
	mode := consoleBrowser
	if mcp != nil {
		if err := a.mountMCP(mux, "https://"+u.Host, *mcp, true); err != nil {
			return nil, err
		}
		mode = consoleBrowserMCP
	}
	console := a.console(mode)
	mux.Handle("/owner", console)
	mux.Handle("/owner/", console)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if _, err := a.session(r); err == nil {
			http.Redirect(w, r, "/owner", http.StatusSeeOther)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, browserWelcome)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Robots-Tag", "noindex")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		if r.TLS == nil || r.Host != u.Host {
			http.Error(w, "unexpected browser pilot origin", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

const browserWelcome = `<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · Knocklane</title>
<style>:root{color-scheme:light dark;font-family:system-ui,sans-serif}main{max-width:32rem;margin:5rem auto;padding:0 1.25rem}a{color:inherit}</style>
<main><p>Knocklane / Private pilot</p><h1>Sign in to Knocklane</h1>
<p>Use the Google account that was invited. No password or connector key to share.</p>
<p><a href="/owner/login">Continue with Google</a></p></main></html>`

// Enroll only Google-managed addresses, not external addresses whose owner
// Google may have verified once but does not continue to control.
func managedInviteEmail(email, hostedDomain string, verified bool) string {
	email = strings.ToLower(email)
	local, domain, ok := strings.Cut(email, "@")
	if !verified || !ok || local == "" || len(email) > 254 ||
		strings.ContainsAny(email, " \r\n\t") || strings.Contains(domain, "@") ||
		(domain != "gmail.com" && (domain == "" || !strings.EqualFold(domain, hostedDomain))) {
		return ""
	}
	return email
}

func (s Store) openInvitedBrowserSession(ctx context.Context, issuer, subject, email string, digest []byte) error {
	// Look up an existing issuer/subject or atomically consume an unclaimed
	// invite for a new identity. Email never selects an existing owner.
	var owner OwnerID
	err := s.db.QueryRowContext(ctx, `
		WITH existing AS (
			SELECT id FROM owners WHERE issuer = $2 AND subject = $3
		), invite AS (
			DELETE FROM browser_pilot_invites
			WHERE email = $4 AND expires_at > statement_timestamp() AND NOT EXISTS (SELECT 1 FROM existing)
			RETURNING email
		), enrolled AS (
			INSERT INTO owners (issuer, subject)
			SELECT $2, $3 FROM invite ON CONFLICT (issuer, subject) DO NOTHING
			RETURNING id
		)
		INSERT INTO owner_sessions (digest, owner_id, expires_at, verified_email)
		SELECT $1, id, statement_timestamp() + interval '8 hours', $4
		FROM (SELECT id FROM existing UNION ALL SELECT id FROM enrolled) eligible
		RETURNING owner_id
	`, digest, issuer, subject, email).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnavailable
	}
	return err
}
