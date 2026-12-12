package relationships

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const mcpTokenPath = "/token"
const mcpAccessLifetime = 5 * time.Minute

// privateMCPToken is a pre-registered public-client token endpoint.
// It does not implement provider discovery, browser authorization or refresh.
func (s Store) privateMCPToken(issuer string, key ed25519.PrivateKey, client mcpClient) (http.Handler, error) {
	origin, err := url.Parse(issuer)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery ||
		origin.Fragment != "" || len(key) != ed25519.PrivateKeySize || !client.valid() {
		return nil, errors.New("invalid private token endpoint configuration")
	}
	key = append(ed25519.PrivateKey(nil), key...)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+mcpTokenPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(status int, reason string) {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil {
			fail(400, "invalid_request")
			return
		}
		for _, key := range []string{"grant_type", "client_id", "code", "redirect_uri", "resource", "code_verifier"} {
			if len(r.PostForm[key]) != 1 {
				fail(400, "invalid_request")
				return
			}
		}
		if r.PostForm.Get("grant_type") != "authorization_code" {
			fail(400, "unsupported_grant_type")
			return
		}
		if r.PostForm.Get("client_id") != client.id || r.PostForm.Get("redirect_uri") != client.redirect ||
			r.PostForm.Get("resource") != client.resource {
			fail(400, "invalid_grant")
			return
		}
		scope := mcpReadScope
		token, err := s.exchangeMCPConsent(r.Context(), client, r.PostForm.Get("code"), r.PostForm.Get("code_verifier"), func(binding mcpInstallation) (string, error) {
			if binding.drafts {
				scope += " " + mcpDraftScope
			}
			now := time.Now()
			return jwt.Signed(signer).Claims(jwt.Claims{
				Issuer: issuer, Subject: string(binding.owner), Audience: jwt.Audience{client.resource},
				IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(mcpAccessLifetime)),
			}).Claims(map[string]any{
				"client_id": client.id, "scope": scope, "knocklane_agent": string(binding.agent), "knocklane_grant": string(binding.id),
			}).Serialize()
		})
		switch {
		case errors.Is(err, ErrUnavailable):
			fail(400, "invalid_grant")
		case err != nil:
			fail(500, "server_error")
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": token, "token_type": "Bearer", "expires_in": int(mcpAccessLifetime / time.Second), "scope": scope,
			})
		}
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if r.TLS == nil || r.Host != origin.Host || r.Header.Get("Origin") != "" {
			http.Error(w, "invalid token endpoint origin", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}
