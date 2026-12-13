package relationships

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	ownerStateCookie   = "__Host-knocklane-login"
	ownerSessionCookie = "__Host-knocklane-owner"
	ownerCallbackPath  = "/owner/callback"
)

type ownerLogin struct {
	store          Store
	client         *http.Client
	verifier       *oidc.IDTokenVerifier
	oauth          oauth2.Config
	invitedBrowser bool
	mcpProfiles    []ownerMCPProfile
	mcpClients     map[string]mcpRegistration
}

// newOwnerLogin is private to the pilot. A trusted operator configures a fixed
// HTTPS provider and callback.
func newOwnerLogin(ctx context.Context, s Store, issuer, clientID, secret, callback string, client *http.Client) (*ownerLogin, error) {
	for _, value := range []string{issuer, callback} {
		u, err := url.Parse(value)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
			u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
			return nil, errOwnerConfig
		}
	}
	callbackURL, _ := url.Parse(callback)
	if clientID == "" || callbackURL.Path != ownerCallbackPath || callbackURL.RawPath != "" {
		return nil, errOwnerConfig
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	provider, err := oidc.NewProvider(oidc.ClientContext(ctx, client), issuer)
	if err != nil {
		return nil, err
	}
	return &ownerLogin{
		store: s, client: client,
		verifier: provider.Verifier(&oidc.Config{ClientID: clientID}),
		oauth:    oauth2.Config{ClientID: clientID, ClientSecret: secret, Endpoint: provider.Endpoint(), RedirectURL: callback, Scopes: []string{oidc.ScopeOpenID}},
	}, nil
}

var errOwnerConfig = errors.New("invalid owner sign-in configuration")

func (a *ownerLogin) start(w http.ResponseWriter, r *http.Request) {
	a.startFor(w, r, "/owner")
}

// startFor takes only a server-constructed local continuation.
func (a *ownerLogin) startFor(w http.ResponseWriter, r *http.Request, next string) {
	w.Header().Set("Cache-Control", "no-store")
	state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
	digest := sha256.Sum256([]byte(state))
	_, err := a.store.db.ExecContext(r.Context(), `
		INSERT INTO owner_login_attempts (digest, nonce, verifier, return_path, expires_at)
		VALUES ($1, $2, $3, $4, statement_timestamp() + interval '5 minutes')
	`, digest[:], nonce, verifier, next)
	if err != nil {
		http.Error(w, "sign-in unavailable", http.StatusServiceUnavailable)
		return
	}
	setOwnerCookie(w, ownerStateCookie, state, 300)
	params := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if a.invitedBrowser && r.URL.Path == "/owner/login" && r.URL.Query().Get("choose") == "1" {
		params = append(params, oauth2.SetAuthURLParam("prompt", "select_account"))
	}
	http.Redirect(w, r, a.oauth.AuthCodeURL(state, params...), http.StatusSeeOther)
}

func (a *ownerLogin) callback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	ctx := oidc.ClientContext(r.Context(), a.client)
	stateCookie, err := r.Cookie(ownerStateCookie)
	query := r.URL.Query()
	state, code := query.Get("state"), query.Get("code")
	deny := func() { http.Error(w, "sign-in rejected", http.StatusUnauthorized) }
	if err != nil || len(state) != 43 || code == "" || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(state)) != 1 {
		deny()
		return
	}
	digest := sha256.Sum256([]byte(state))
	var nonce, verifier, next string
	err = a.store.db.QueryRowContext(ctx, `
		DELETE FROM owner_login_attempts WHERE digest = $1 AND expires_at > statement_timestamp()
		RETURNING nonce, verifier, return_path
	`, digest[:]).Scan(&nonce, &verifier, &next)
	if err != nil {
		deny()
		return
	}
	setOwnerCookie(w, ownerStateCookie, "", -1)
	token, err := a.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		deny()
		return
	}
	raw, ok := token.Extra("id_token").(string)
	if !ok {
		deny()
		return
	}
	identity, err := a.verifier.Verify(ctx, raw)
	if err != nil || identity.Subject == "" || len(identity.Audience) != 1 || identity.Nonce != nonce {
		deny()
		return
	}
	session := oauth2.GenerateVerifier()
	sessionDigest := sha256.Sum256([]byte(session))
	if a.invitedBrowser {
		var claims struct {
			Email        string `json:"email"`
			Verified     bool   `json:"email_verified"`
			HostedDomain string `json:"hd"`
		}
		if err := identity.Claims(&claims); err != nil {
			deny()
			return
		}
		var invitedByPeer bool
		invitedByPeer, err = a.store.openInvitedBrowserSession(ctx, identity.Issuer, identity.Subject,
			managedInviteEmail(claims.Email, claims.HostedDomain, claims.Verified), sessionDigest[:])
		if errors.Is(err, ErrUnavailable) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_ = browserWelcome.Execute(w, true)
			return
		}
		if invitedByPeer && next == "/owner" {
			next = browserPairingPath
		}
	} else {
		err = changed(a.store.db.ExecContext(ctx, `
		INSERT INTO owner_sessions (digest, owner_id, expires_at)
		SELECT $1, id, statement_timestamp() + interval '8 hours'
		FROM owners WHERE issuer = $2 AND subject = $3
	`, sessionDigest[:], identity.Issuer, identity.Subject))
	}
	if err != nil {
		deny()
		return
	}
	setOwnerCookie(w, ownerSessionCookie, session, 8*60*60)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

type ownerSession struct {
	Owner         OwnerID
	VerifiedEmail string
}

func (a *ownerLogin) session(r *http.Request) (OwnerID, error) {
	session, err := a.readOwnerSession(r)
	return session.Owner, err
}

func (a *ownerLogin) readOwnerSession(r *http.Request) (ownerSession, error) {
	cookie, err := r.Cookie(ownerSessionCookie)
	if err != nil || len(cookie.Value) != 43 {
		return ownerSession{}, ErrUnavailable
	}
	digest := sha256.Sum256([]byte(cookie.Value))
	var session ownerSession
	err = a.store.db.QueryRowContext(r.Context(), `
		SELECT owner_id, verified_email FROM owner_sessions WHERE digest = $1 AND expires_at > statement_timestamp()
	`, digest[:]).Scan(&session.Owner, &session.VerifiedEmail)
	return session, err
}

func setOwnerCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: maxAge})
}
