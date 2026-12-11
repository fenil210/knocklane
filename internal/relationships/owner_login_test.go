package relationships

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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
	type grant struct{ nonce, challenge string }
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
		if q.Get("redirect_uri") != app.URL+ownerCallbackPath || q.Get("client_id") != clientID ||
			q.Get("response_type") != "code" || q.Get("scope") != "openid" ||
			q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
			http.Error(w, "bad authorize", 400)
			return
		}
		codes <- grant{q.Get("nonce"), q.Get("code_challenge")}
		http.Redirect(w, r, app.URL+ownerCallbackPath+"?"+url.Values{"code": {code}, "state": {q.Get("state")}}.Encode(), 303)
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
			r.FormValue("redirect_uri") != app.URL+ownerCallbackPath || b64(digest[:]) != issued.challenge {
			http.Error(w, "exchange rejected", 400)
			return
		}
		now := time.Now()
		claims, _ := json.Marshal(map[string]any{
			"iss": provider.URL, "aud": clientID, "sub": subject,
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "nonce": issued.nonce,
		})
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
	login, err := newOwnerLogin(ctx, store, provider.URL, clientID, "local-test", app.URL+ownerCallbackPath, provider.Client())
	must(t, err)
	mux.HandleFunc("GET /owner/login", login.start)
	mux.HandleFunc("GET "+ownerCallbackPath, login.callback)
	mux.HandleFunc("GET /owner", func(w http.ResponseWriter, r *http.Request) {
		got, err := login.session(r)
		if err != nil {
			http.Error(w, "sign in required", 401)
			return
		}
		_, _ = io.WriteString(w, string(got))
	})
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
	get(app.URL+"/owner", nil, 401)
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
	res := get(app.URL+"/owner", session, 200)
	got, err := io.ReadAll(res.Body)
	must(t, err)
	if strings.TrimSpace(string(got)) != string(wantID) {
		t.Fatalf("wrong signed-in owner: %q", got)
	}
	_, err = store.db.ExecContext(ctx, "UPDATE owner_sessions SET expires_at = now() WHERE owner_id = $1", wantID)
	must(t, err)
	get(app.URL+"/owner", session, 401)
}
