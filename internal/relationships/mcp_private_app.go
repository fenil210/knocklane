package relationships

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

const mcpIssuerMetadataPath = "/.well-known/oauth-authorization-server"

// MCPClientConfig keeps one issuer and signing key for its registered public clients.
type MCPClientConfig struct {
	ClientID, Name, RedirectURI string
	SigningKey                  ed25519.PrivateKey
	AdditionalClients           []MCPClientRegistration
}

// MCPClientRegistration identifies a public client with one exact callback.
type MCPClientRegistration struct {
	ClientID    string `json:"client_id"`
	Name        string `json:"name"`
	RedirectURI string `json:"redirect_uri"`
}

type mcpRegistration struct {
	mcpClient
	name string
}

func registeredMCPClients(config MCPClientConfig, resource string) (map[string]mcpRegistration, []ownerMCPProfile, error) {
	if len(config.AdditionalClients) > 15 {
		return nil, nil, errors.New("too many registered MCP clients")
	}
	profiles := make([]ownerMCPProfile, 0, 1+len(config.AdditionalClients))
	clients := make(map[string]mcpRegistration, cap(profiles))
	names := make(map[string]bool, cap(profiles))
	for _, item := range append([]MCPClientRegistration{
		{ClientID: config.ClientID, Name: config.Name, RedirectURI: config.RedirectURI},
	}, config.AdditionalClients...) {
		client := mcpClient{item.ClientID, item.RedirectURI, resource}
		name := strings.TrimSpace(item.Name)
		if !client.valid() || !validAgentLabel(name) || names[strings.ToLower(name)] || clients[client.id].id != "" {
			return nil, nil, errors.New("invalid or duplicate MCP client registration")
		}
		clients[client.id] = mcpRegistration{mcpClient: client, name: name}
		names[strings.ToLower(name)] = true
		profiles = append(profiles, ownerMCPProfile{Name: name, ClientID: client.id, Endpoint: client.resource})
	}
	return clients, profiles, nil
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
	resourceURL := origin + "/mcp"
	clients, profiles, err := registeredMCPClients(config, resourceURL)
	if err != nil {
		return err
	}
	consent := a.privateMCPAuthorize(u.Host, clients, config.ClientID, enableDrafts)
	issuer, err := a.store.privateMCPTokenForClients(origin, key, clients)
	if err != nil {
		return err
	}
	resource, err := a.store.privateMCPForClients(resourceURL, origin, key.Public().(ed25519.PublicKey), enableDrafts, clients)
	if err != nil {
		return err
	}
	a.mcpProfiles = profiles
	a.mcpClients = clients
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
