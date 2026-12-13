package relationships

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const mcpTokenPath = "/token"
const mcpAccessLifetime = 5 * time.Minute

type mcpTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
}

func tokenScope(drafts bool) string {
	if drafts {
		return mcpReadScope + " " + mcpDraftScope
	}
	return mcpReadScope
}

// privateMCPToken issues tokens only for the exact pre-registered public OAuth client.
func (s Store) privateMCPToken(issuer string, key ed25519.PrivateKey, client mcpClient) (http.Handler, error) {
	if !client.valid() {
		return nil, errors.New("invalid private token endpoint configuration")
	}
	return s.privateMCPTokenForClients(issuer, key, map[string]mcpRegistration{client.id: {mcpClient: client}})
}

func (s Store) privateMCPTokenForClients(issuer string, key ed25519.PrivateKey, clients map[string]mcpRegistration) (http.Handler, error) {
	origin, err := url.Parse(issuer)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" ||
		origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.ForceQuery ||
		origin.Fragment != "" || len(key) != ed25519.PrivateKeySize || len(clients) == 0 {
		return nil, errors.New("invalid private token endpoint configuration")
	}
	key = append(ed25519.PrivateKey(nil), key...)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithType("at+jwt"))
	if err != nil {
		return nil, err
	}
	refreshSigner, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: key}, (&jose.SignerOptions{}).WithType(mcpRefreshType))
	if err != nil {
		return nil, err
	}
	pub := key.Public().(ed25519.PublicKey)
	sign := func(client mcpClient, binding mcpInstallation) (mcpTokenResponse, error) {
		now := time.Now()
		claims := jwt.Claims{
			Issuer: issuer, Subject: string(binding.owner), Audience: jwt.Audience{client.resource},
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(mcpAccessLifetime)),
		}
		scope := tokenScope(binding.drafts)
		access, err := jwt.Signed(signer).Claims(claims).Claims(map[string]any{
			"client_id": client.id, "scope": scope, "knocklane_agent": string(binding.agent), "knocklane_grant": string(binding.id),
		}).Serialize()
		if err != nil {
			return mcpTokenResponse{}, err
		}
		claims.Expiry = jwt.NewNumericDate(binding.refreshExpires)
		refresh, err := jwt.Signed(refreshSigner).Claims(claims).Claims(mcpRefreshBinding{
			Grant: binding.id, Client: client.id, Redirect: client.redirect, Generation: &binding.refreshGeneration,
		}).Serialize()
		return mcpTokenResponse{access, refresh, "Bearer", int(mcpAccessLifetime / time.Second), scope}, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+mcpTokenPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		clientLabel := "unregistered"
		stage := "parse"
		fail := func(status int, reason string) {
			if clientLabel != "unregistered" {
				slog.Info("MCP token request rejected", "client", clientLabel, "stage", stage, "reason", reason)
			}
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
		}
		r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
		if err := r.ParseForm(); err != nil {
			fail(400, "invalid_request")
			return
		}
		form := r.PostForm
		if len(form["grant_type"]) != 1 || len(form["client_id"]) != 1 ||
			len(form["resource"]) > 1 || len(form["scope"]) > 1 {
			fail(400, "invalid_request")
			return
		}
		registration, registered := clients[form.Get("client_id")]
		client := registration.mcpClient
		if registered {
			clientLabel = client.id
		}
		stage = "client_or_resource"
		if !registered || (form.Has("resource") && form.Get("resource") != client.resource) {
			fail(400, "invalid_grant")
			return
		}
		signForClient := func(binding mcpInstallation) (mcpTokenResponse, error) { return sign(client, binding) }
		var tokens mcpTokenResponse
		var err error
		switch form.Get("grant_type") {
		case "authorization_code":
			stage = "code_parameters"
			if len(form["code"]) != 1 || len(form["redirect_uri"]) != 1 ||
				len(form["resource"]) != 1 || len(form["code_verifier"]) != 1 {
				fail(400, "invalid_request")
				return
			}
			if form.Get("redirect_uri") != client.redirect {
				fail(400, "invalid_grant")
				return
			}
			stage = "code_exchange"
			tokens, err = s.exchangeMCPConsent(r.Context(), client, form.Get("code"), form.Get("code_verifier"), signForClient)
		case "refresh_token":
			stage = "refresh"
			if len(form["refresh_token"]) != 1 {
				fail(400, "invalid_request")
				return
			}
			var owner OwnerID
			var binding mcpRefreshBinding
			owner, binding, err = parseMCPRefresh(form.Get("refresh_token"), issuer, pub, client)
			if err == nil {
				tokens, err = s.rotateMCPRefresh(r.Context(), owner, binding, form.Get("scope"), signForClient)
			}
		default:
			stage = "grant_type"
			fail(400, "unsupported_grant_type")
			return
		}
		switch {
		case errors.Is(err, ErrUnavailable):
			fail(400, "invalid_grant")
		case errors.Is(err, errMCPScope):
			fail(400, "invalid_scope")
		case err != nil:
			fail(500, "server_error")
		default:
			if stage == "code_exchange" {
				slog.Info("MCP authorization code redeemed", "client", clientLabel)
			}
			_ = json.NewEncoder(w).Encode(tokens)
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
