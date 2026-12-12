package relationships

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func checkOwnerLogin(t *testing.T, ctx context.Context, store Store) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	b64 := base64.RawURLEncoding.EncodeToString
	const clientID, code, subject = "dashboard-pilot", "synthetic-code", "pre-enrolled-subject"
	var app, provider *httptest.Server
	var nextSubject atomic.Value
	nextSubject.Store(subject)
	var expectedRedirect atomic.Value
	expectedRedirect.Store("")
	var identityClaims atomic.Value
	identityClaims.Store(map[string]any{})
	redirect := func() string {
		if configured := expectedRedirect.Load().(string); configured != "" {
			return configured
		}
		return app.URL + ownerCallbackPath
	}
	type grant struct{ nonce, challenge, subject string }
	codes := make(chan grant, 1)
	idp := http.NewServeMux()
	idp.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		pilotJSON(w, 200, map[string]any{
			"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
			"token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	idp.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		pilotJSON(w, 200, map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "alg": "RS256", "kid": "test",
			"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
		}}})
	})
	idp.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("redirect_uri") != redirect() || q.Get("client_id") != clientID ||
			q.Get("response_type") != "code" || (q.Get("scope") != "openid" && q.Get("scope") != "openid email") ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
			http.Error(w, "bad authorize", 400)
			return
		}
		codes <- grant{q.Get("nonce"), q.Get("code_challenge"), nextSubject.Load().(string)}
		http.Redirect(w, r, redirect()+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), 303)
	})
	idp.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		var issued grant
		select {
		case issued = <-codes:
		default:
			http.Error(w, "not issued", 400)
			return
		}
		digest := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		id, secret, _ := r.BasicAuth()
		if id != clientID || secret != "local-test" || r.FormValue("code") != code ||
			r.FormValue("redirect_uri") != redirect() || b64(digest[:]) != issued.challenge {
			http.Error(w, "exchange rejected", 400)
			return
		}
		now := time.Now()
		claimsMap := map[string]any{
			"iss": provider.URL, "aud": clientID, "sub": issued.subject,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": issued.nonce,
		}
		for k, v := range identityClaims.Load().(map[string]any) {
			claimsMap[k] = v
		}
		claims, _ := json.Marshal(claimsMap)
		signing := b64([]byte(`{"typ":"JWT","alg":"RS256","kid":"test"}`)) + "." + b64(claims)
		hash := sha256.Sum256([]byte(signing))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
		if err != nil {
			http.Error(w, "signing failed", 500)
			return
		}
		pilotJSON(w, 200, map[string]string{"id_token": signing + "." + b64(sig), "access_token": "synthetic", "token_type": "Bearer"})
	})
	provider = httptest.NewTLSServer(idp)
	defer provider.Close()
	var wantID OwnerID
	must(t, store.db.QueryRowContext(ctx, "INSERT INTO owners (issuer,subject) VALUES ($1,$2) RETURNING id", provider.URL, subject).Scan(&wantID))

	mux := http.NewServeMux()
	app = httptest.NewTLSServer(mux)
	defer app.Close()
	handler, err := store.LocalPilotHandler(ctx, strings.TrimPrefix(app.URL, "https://"), provider.URL, clientID, "local-test", provider.Client())
	must(t, err)
	mux.Handle("/", handler)
	_, signingKey, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	registered := mcpClient{"registered-client", "https://registered-client.test.invalid/callback", app.URL + "/mcp"}
	privateApp, err := store.LocalMCPPilotHandler(ctx, strings.TrimPrefix(app.URL, "https://"), provider.URL, clientID, "local-test", provider.Client(),
		MCPClientConfig{ClientID: registered.id, Name: "Registered client", RedirectURI: registered.redirect, SigningKey: signingKey})
	must(t, err)
	for _, path := range []string{"/authorize", "/token", "/mcp", mcpMetadataPath, mcpIssuerMetadataPath, "/owner/installations", "/owner/installations/", "/owner/replies", "/owner/activity", ownerReplyPath} {
		mux.Handle(path, privateApp)
	}

	fixture := func(label string) (OwnerID, AgentID) {
		t.Helper()
		var owner OwnerID
		var agent AgentID
		must(t, store.db.QueryRowContext(ctx, "INSERT INTO owners (issuer,subject) VALUES ($1,$2) RETURNING id", provider.URL, label).Scan(&owner))
		must(t, store.db.QueryRowContext(ctx, "INSERT INTO agents (owner_id,label) VALUES ($1,$2) RETURNING id", owner, label).Scan(&agent))
		return owner, agent
	}
	var mine AgentID
	must(t, store.db.QueryRowContext(ctx, "INSERT INTO agents (owner_id,label) VALUES ($1,$2) RETURNING id", wantID, "Existing agent").Scan(&mine))
	bob, b := fixture("console-bob")
	claire, c := fixture("console-claire")
	link := func(owner OwnerID, from AgentID, peer OwnerID, to AgentID) ConnectionID {
		t.Helper()
		id, err := store.Invite(ctx, owner, from, to)
		must(t, err)
		must(t, store.Accept(ctx, peer, id))
		must(t, store.SetIncoming(ctx, peer, id, IncomingAllow))
		return id
	}
	owned := link(wantID, mine, bob, b)
	otherOwned := link(wantID, mine, claire, c)
	foreign := link(bob, b, claire, c)
	const request = "6a80a51b-8889-4fa9-b2ff-5729dd58d72a"
	message, err := store.AdmitMessage(ctx, mine, owned, b, request, "pending message")
	must(t, err)

	client := app.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	get := func(where string, cookie *http.Cookie, want int) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", where, nil)
		must(t, err)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res, err := client.Do(req)
		must(t, err)
		t.Cleanup(func() { res.Body.Close() })
		if res.StatusCode != want {
			t.Fatalf("GET %s: got %d, want %d", req.URL.Path, res.StatusCode, want)
		}
		return res
	}
	get(app.URL+"/owner", nil, 303)
	wrongHost, err := http.NewRequestWithContext(ctx, "GET", app.URL+"/owner", nil)
	must(t, err)
	wrongHost.Host = "another.example"
	wrong, err := client.Do(wrongHost)
	must(t, err)
	wrong.Body.Close()
	if wrong.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("unexpected host was accepted: %d", wrong.StatusCode)
	}
	start := get(app.URL+"/owner/login", nil, 303)
	state := start.Cookies()[0]
	auth := get(start.Header.Get("Location"), nil, 303)
	callback := auth.Header.Get("Location")
	get(callback, nil, 401)
	result := get(callback, state, 303)
	var session *http.Cookie
	for _, c := range result.Cookies() {
		if c.Name == ownerSessionCookie {
			session = c
		}
	}
	if session == nil || !session.Secure || !session.HttpOnly || session.SameSite != http.SameSiteLaxMode {
		t.Fatal("missing or unsafe owner session cookie")
	}
	get(callback, state, 401)
	get(app.URL+"/pilot/v1/inbox", session, 401)
	checkMCPBrowserConsent(t, ctx, store, client, app.URL, registered, mine, bob, b, get)

	agentPage := app.URL + "/owner/agents"
	get(agentPage, nil, 303)
	postAgent := func(cookie *http.Cookie, origin string, form url.Values, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", agentPage, strings.NewReader(form.Encode()))
		must(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("register agent: got %d, want %d", res.StatusCode, want)
		}
	}
	postAgent(nil, app.URL, url.Values{"label": {"No session"}}, 401)
	postAgent(session, "https://another.example", url.Values{"label": {"Wrong origin"}}, 403)
	postAgent(session, "", url.Values{"label": {"Missing origin"}}, 403)
	postAgent(session, app.URL, url.Values{"label": {"Invalid\x00name"}}, 400)
	postAgent(session, app.URL, url.Values{"label": {"Wrong owner"}, "owner_id": {string(bob)}}, 400)
	postAgent(session, app.URL, url.Values{"label": {"Research & Drafts"}}, 303)
	postAgent(session, app.URL, url.Values{"label": {" Research & Drafts "}}, 303)
	res := get(agentPage, session, 200)
	agents, err := io.ReadAll(res.Body)
	must(t, err)
	if strings.Count(string(agents), "Research &amp; Drafts") != 1 ||
		!strings.Contains(string(agents), "Existing agent") ||
		strings.Contains(string(agents), "console-bob") {
		t.Fatal("agents page did not show only this owner's existing and newly registered agents")
	}
	var enrolled AgentID
	must(t, store.db.QueryRowContext(ctx, "SELECT id FROM agents WHERE owner_id=$1 AND label=$2", wantID, "Research & Drafts").Scan(&enrolled))
	if !strings.Contains(string(agents), string(enrolled)) {
		t.Fatal("registered agent ID missing from the page")
	}
	var agentCount int
	must(t, store.db.QueryRowContext(ctx, "SELECT count(*) FROM agents WHERE owner_id IN ($1,$2)", wantID, bob).Scan(&agentCount))
	if agentCount != 3 {
		t.Fatalf("registration retries or denied attempts created an additional agent: %d", agentCount)
	}

	_, err = store.db.ExecContext(ctx, `
		INSERT INTO agents (owner_id, label)
		SELECT $1, 'Test agent ' || lpad(n::text, 2, '0') FROM generate_series(1, 50) AS n
	`, wantID)
	must(t, err)
	firstPage, err := io.ReadAll(get(agentPage, session, 200).Body)
	must(t, err)
	lastPage, err := io.ReadAll(get(agentPage+"?after=Test+agent+48", session, 200).Body)
	must(t, err)
	if !strings.Contains(string(firstPage), "Next page") || strings.Contains(string(firstPage), "Test agent 49") ||
		!strings.Contains(string(lastPage), "Test agent 49") || !strings.Contains(string(lastPage), "Test agent 50") ||
		strings.Contains(string(lastPage), "Test agent 48") || strings.Contains(string(lastPage), "Next page") {
		t.Fatal("agent pagination did not keep the final entries reachable")
	}

	inbound := link(bob, b, wantID, enrolled)
	enrolledMessage, err := store.AdmitMessage(ctx, b, inbound, enrolled, request, "New agent inbox")
	must(t, err)
	checkOwnerCredentials(t, ctx, store, client, app.URL, session, enrolled, enrolledMessage, bob, b)

	newPeerOwner, newPeer := fixture("pairing-peer")
	nextSubject.Store("pairing-peer")
	peerStart := get(app.URL+"/owner/login", nil, 303)
	peerAuth := get(peerStart.Header.Get("Location"), nil, 303)
	peerResult := get(peerAuth.Header.Get("Location"), peerStart.Cookies()[0], 303)
	var peerSession *http.Cookie
	for _, cookie := range peerResult.Cookies() {
		if cookie.Name == ownerSessionCookie {
			peerSession = cookie
		}
	}
	if peerSession == nil || peerSession.Value == session.Value {
		t.Fatal("second owner did not receive an independent session")
	}
	checkOwnerPairing(t, ctx, client, app.URL, enrolled, newPeer, session, peerSession)
	checkOwnerReplies(t, ctx, store, client, app.URL, wantID, session, mine, newPeerOwner, peerSession, newPeer, get)

	page := func() string {
		t.Helper()
		res := get(app.URL+"/owner", session, 200)
		body, err := io.ReadAll(res.Body)
		must(t, err)
		return string(body)
	}
	body := page()
	if !strings.Contains(body, string(owned)) || !strings.Contains(body, string(otherOwned)) || strings.Contains(body, string(foreign)) {
		t.Fatal("dashboard did not list exactly this owner's connections")
	}
	revoke := func(id ConnectionID, origin string, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", app.URL+"/owner/connections/"+string(id)+"/revoke", nil)
		must(t, err)
		req.AddCookie(session)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := client.Do(req)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("revoke: got %d, want %d", res.StatusCode, want)
		}
	}
	revoke(owned, "https://another.example", 403)
	revoke(owned, "", 403)
	revoke(foreign, app.URL, 404)
	visible, err := store.ReleaseMessage(ctx, b, owned, message)
	must(t, err)
	if visible != "pending message" {
		t.Fatal("denied actions changed the authorized connection")
	}
	const second = "71272475-2971-4130-bea2-bb4e212f8753"
	pending, err := store.AdmitMessage(ctx, mine, owned, b, second, "still unread")
	must(t, err)
	_, bobToken, err := store.IssueConnector(ctx, bob, b)
	must(t, err)
	pendingURL := app.URL + "/pilot/v1/connections/" + string(owned) + "/messages/" + string(pending)
	readPending := func(want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "GET", pendingURL, nil)
		must(t, err)
		req.Header.Set("Authorization", "Bearer "+bobToken)
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("pending message: got %d, want %d", res.StatusCode, want)
		}
	}
	revoke(owned, app.URL, 303)
	readPending(404)
	visible, err = store.ReleaseMessage(ctx, b, owned, pending)
	if !errors.Is(err, ErrUnavailable) || visible != "" {
		t.Fatal("revoked connection released a queued message")
	}
	if after := page(); strings.Contains(after, string(owned)) || !strings.Contains(after, string(otherOwned)) {
		t.Fatal("dashboard did not reflect just the revoked connection")
	}
	for _, pair := range []struct {
		id       ConnectionID
		from, to AgentID
	}{{otherOwned, mine, c}, {foreign, b, c}} {
		allowed, err := store.AllowsInitiation(ctx, pair.id, pair.from, pair.to)
		must(t, err)
		if !allowed {
			t.Fatal("unrelated connection no longer works")
		}
	}

	_, err = store.db.ExecContext(ctx, "UPDATE owner_sessions SET expires_at = now() WHERE owner_id = $1", wantID)
	must(t, err)
	get(app.URL+"/owner", session, 303)
	t.Run("invited browser site", func(t *testing.T) {
		checkInvitedBrowserSite(t, ctx, store, provider, clientID, func(callback, sub, email string, verified bool) {
			expectedRedirect.Store(callback)
			nextSubject.Store(sub)
			identityClaims.Store(map[string]any{"email": email, "email_verified": verified})
		})
	})
}
