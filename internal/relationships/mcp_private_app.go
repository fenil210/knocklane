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

// MCPClientConfig registers one public client with an exact redirect URI.
type MCPClientConfig struct {
	ClientID, Name, RedirectURI string
	SigningKey                  ed25519.PrivateKey
}

// LocalMCPPilotHandler serves the private owner, token and MCP routes. Unlike
// LocalPilotHandler, it does not mount the broad pilot connector API.
func (s Store) LocalMCPPilotHandler(ctx context.Context, addr, issuer, clientID, secret string, httpClient *http.Client, config MCPClientConfig) (http.Handler, error) {
	login, err := s.localOwnerLogin(ctx, addr, issuer, clientID, secret, httpClient)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	if err := login.mountMCP(mux, "https://"+addr, config, false); err != nil {
		return nil, err
	}
	console := login.console(consoleMCP)
	mux.Handle("/owner", console)
	mux.Handle("/owner/", console)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.Host != addr {
			http.Error(w, "unexpected private MCP app origin", http.StatusMisdirectedRequest)
			return
		}
		mux.ServeHTTP(w, r)
	}), nil
}

// mountMCP is called only after the app has selected and validated its origin.
func (a *ownerLogin) mountMCP(mux *http.ServeMux, origin string, config MCPClientConfig, enableDrafts bool) error {
	u, _ := url.Parse(a.oauth.RedirectURL)
	key := config.SigningKey
	if origin != "https://"+u.Host || len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid private MCP app configuration")
	}
	client := mcpClient{config.ClientID, config.RedirectURI, origin + "/mcp"}
	consent, err := a.privateMCPAuthorize(client, config.Name, enableDrafts)
	if err != nil {
		return err
	}
	issuer, err := a.store.privateMCPToken(origin, key, client)
	if err != nil {
		return err
	}
	resource, err := a.store.privateMCP(client.resource, origin, key.Public().(ed25519.PublicKey), enableDrafts)
	if err != nil {
		return err
	}
	a.mcpProfile = ownerMCPProfile{Name: config.Name, ClientID: client.id, Endpoint: client.resource}
	mux.Handle(mcpAuthorizePath, consent)
	mux.Handle(mcpTokenPath, issuer)
	mux.HandleFunc("GET "+mcpIssuerMetadataPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": origin, "authorization_endpoint": origin + mcpAuthorizePath, "token_endpoint": origin + mcpTokenPath,
			"response_types_supported": []string{"code"}, "grant_types_supported": []string{"authorization_code", "refresh_token"},
			"code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none"},
			"scopes_supported": mcpScopes(enableDrafts), "authorization_response_iss_parameter_supported": true,
		})
	})
	mux.Handle("/mcp", resource)
	mux.Handle(mcpMetadataPath, resource)
	return nil
}
