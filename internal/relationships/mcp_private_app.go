package relationships

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

const mcpIssuerMetadataPath = "/.well-known/oauth-authorization-server"

// LocalMCPConfig registers one client for the loopback-only consent app.
type LocalMCPConfig struct {
	ClientID, Name, RedirectURI string
	SigningKey                  ed25519.PrivateKey
}

// LocalMCPPilotHandler serves the private owner, token and MCP routes. Unlike
// LocalPilotHandler, it does not mount the broad pilot connector API.
func (s Store) LocalMCPPilotHandler(ctx context.Context, addr, issuer, clientID, secret string, httpClient *http.Client, config LocalMCPConfig) (http.Handler, error) {
	login, err := s.localOwnerLogin(ctx, addr, issuer, clientID, secret, httpClient)
	if err != nil {
		return nil, err
	}
	client := mcpClient{config.ClientID, config.RedirectURI, "https://" + addr + "/mcp"}
	return login.privateMCPApp(client, config.Name, config.SigningKey)
}

// privateMCPApp joins the owner dashboard and local OAuth/MCP paths without
// exposing the broad pilot connector API. It never starts a listener.
func (a *ownerLogin) privateMCPApp(client mcpClient, name string, key ed25519.PrivateKey) (http.Handler, error) {
	u, _ := url.Parse(a.oauth.RedirectURL) // validated by newOwnerLogin
	origin := "https://" + u.Host
	if u.Hostname() != "127.0.0.1" || client.resource != origin+"/mcp" || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid private MCP app configuration")
	}
	consent, err := a.privateMCPAuthorize(client, name)
	if err != nil {
		return nil, err
	}
	issuer, err := a.store.privateMCPToken(origin, key, client)
	if err != nil {
		return nil, err
	}
	resource, err := a.store.privateMCP(client.resource, origin, key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	console := a.console(consoleMCP)
	mux.Handle("/owner", console)
	mux.Handle("/owner/", console)
	mux.Handle(mcpAuthorizePath, consent)
	mux.Handle(mcpTokenPath, issuer)
	mux.HandleFunc("GET "+mcpIssuerMetadataPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": origin, "authorization_endpoint": origin + mcpAuthorizePath, "token_endpoint": origin + mcpTokenPath,
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code"},
			"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
			"scopes_supported": []string{mcpReadScope}, "authorization_response_iss_parameter_supported": true,
		})
	})
	mux.Handle("/mcp", resource)
	mux.Handle(mcpMetadataPath, resource)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != u.Host {
			http.Error(w, "unexpected private MCP app origin", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}
