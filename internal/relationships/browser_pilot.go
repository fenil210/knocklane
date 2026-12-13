package relationships

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"html/template"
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
		_ = browserWelcome.Execute(w, false)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		// An HTML form POST needs its Origin for the same-origin CSRF check.
		w.Header().Set("Referrer-Policy", "same-origin")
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

//go:embed browser_welcome.html
var browserWelcomeHTML string

var browserWelcome = template.Must(template.Must(template.New("welcome").Parse(pilotShellHTML)).Parse(browserWelcomeHTML))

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

func (s Store) openInvitedBrowserSession(ctx context.Context, issuer, subject, email string, digest []byte) (bool, error) {
	// Existing accounts are selected by issuer and subject, never email.
	// A live invitation can enroll its verified recipient but cannot accept a
	// connection. Lock it against concurrent cancellation while enrolling.
	var invitedByPeer bool
	err := s.db.QueryRowContext(ctx, `
		WITH existing AS (
			SELECT id FROM owners WHERE issuer = $2 AND subject = $3
		), invite AS (
			DELETE FROM browser_pilot_invites
			WHERE email = $4 AND expires_at > statement_timestamp() AND NOT EXISTS (SELECT 1 FROM existing)
			RETURNING email
		), peer_invite AS (
			SELECT id FROM browser_pairing_invites
			WHERE to_email = $4 AND $4 <> '' AND expires_at > statement_timestamp()
			  AND NOT EXISTS (SELECT 1 FROM existing)
			ORDER BY expires_at, id LIMIT 1 FOR KEY SHARE
		), enrolled AS (
			INSERT INTO owners (issuer, subject)
			SELECT $2, $3 WHERE EXISTS (SELECT 1 FROM invite) OR EXISTS (SELECT 1 FROM peer_invite)
			ON CONFLICT (issuer, subject) DO NOTHING
			RETURNING id
		)
		INSERT INTO owner_sessions (digest, owner_id, expires_at, verified_email)
		SELECT $1, id, statement_timestamp() + interval '8 hours', $4
		FROM (SELECT id FROM existing UNION ALL SELECT id FROM enrolled) eligible
		RETURNING EXISTS (SELECT 1 FROM peer_invite)
	`, digest, issuer, subject, email).Scan(&invitedByPeer)
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrUnavailable
	}
	return invitedByPeer, err
}
