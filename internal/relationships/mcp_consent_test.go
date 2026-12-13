package relationships

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
)

func checkMCPConsent(t *testing.T, ctx context.Context, s Store, sender OwnerID, a AgentID, owner OwnerID, b AgentID) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	mcpServer := httptest.NewUnstartedServer(nil)
	issuerServer := httptest.NewUnstartedServer(nil)
	issuer := "https://" + issuerServer.Listener.Addr().String()
	client := mcpClient{"pilot-client", "https://client.test.invalid/callback", "https://" + mcpServer.Listener.Addr().String() + "/mcp"}
	mcpServer.Config.Handler, err = s.privateMCP(client.resource, issuer, pub, false)
	must(t, err)
	issuerServer.Config.Handler, err = s.privateMCPToken(issuer, private, client)
	must(t, err)
	mcpServer.StartTLS()
	defer mcpServer.Close()
	issuerServer.StartTLS()
	defer issuerServer.Close()

	verifier := oauth2.GenerateVerifier()
	challenge := oauth2.S256ChallengeFromVerifier(verifier)
	if _, err := s.approveMCPConsent(ctx, sender, b, client, challenge); !errors.Is(err, ErrUnavailable) {
		t.Fatal("the wrong owner could approve consent")
	}
	code, err := s.approveMCPConsent(ctx, owner, b, client, challenge)
	must(t, err)
	cfg := oauth2.Config{
		ClientID: client.id, RedirectURL: client.redirect,
		Endpoint: oauth2.Endpoint{TokenURL: issuer + "/token", AuthStyle: oauth2.AuthStyleInParams},
	}
	exchange := func(config oauth2.Config, proof, resource string) (*oauth2.Token, error) {
		return config.Exchange(context.WithValue(ctx, oauth2.HTTPClient, issuerServer.Client()), code,
			oauth2.VerifierOption(proof), oauth2.SetAuthURLParam("resource", resource))
	}
	for _, tc := range []struct {
		name     string
		config   oauth2.Config
		proof    string
		resource string
	}{
		{"wrong verifier", cfg, oauth2.GenerateVerifier(), client.resource},
		{"wrong client", oauth2.Config{ClientID: "other-client", RedirectURL: cfg.RedirectURL, Endpoint: cfg.Endpoint}, verifier, client.resource},
		{"wrong redirect", oauth2.Config{ClientID: cfg.ClientID, RedirectURL: "https://other.test.invalid/callback", Endpoint: cfg.Endpoint}, verifier, client.resource},
		{"wrong resource", cfg, verifier, "https://other.test.invalid/mcp"},
	} {
		_, err := exchange(tc.config, tc.proof, tc.resource)
		var denied *oauth2.RetrieveError
		if !errors.As(err, &denied) || denied.ErrorCode != "invalid_grant" {
			t.Fatalf("%s was not rejected as invalid_grant: %v", tc.name, err)
		}
	}
	type result struct {
		token *oauth2.Token
		err   error
	}
	transfers := make(chan result, 2)
	for range 2 {
		go func() {
			token, err := exchange(cfg, verifier, client.resource)
			transfers <- result{token, err}
		}()
	}
	var token *oauth2.Token
	for range 2 {
		got := <-transfers
		if got.err == nil {
			if token != nil {
				t.Fatal("replayed authorization code issued two tokens")
			}
			token = got.token
			continue
		}
		var denied *oauth2.RetrieveError
		if !errors.As(got.err, &denied) || denied.ErrorCode != "invalid_grant" {
			t.Fatalf("unexpected replay response: %v", got.err)
		}
	}
	if token == nil || token.AccessToken == "" || token.RefreshToken != "" {
		t.Fatal("expected one short-lived access token with no refresh token")
	}
	connection, err := s.Invite(ctx, sender, a, b)
	must(t, err)
	must(t, s.Accept(ctx, owner, connection))
	must(t, s.SetIncoming(ctx, owner, connection, IncomingAsk))
	const text = "One eligible consent-exchange message"
	msg, err := s.AdmitMessage(ctx, a, connection, b, "9c79b7e2-1fab-4821-9d62-adbe5dc20736", text)
	must(t, err)
	sdk := mcp.NewClient(&mcp.Implementation{Name: "consent-exchange-test", Version: "1"}, nil)
	session, err := sdk.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: client.resource, HTTPClient: &http.Client{
		Transport: signedMCPRequests{transport: mcpServer.Client().Transport, token: token.AccessToken},
	}}, nil)
	must(t, err)
	defer session.Close()
	read := func() *mcp.CallToolResult {
		t.Helper()
		got, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "knocklane_read_message", Arguments: map[string]string{"connection_id": string(connection), "message_id": string(msg)},
		})
		must(t, err)
		return got
	}
	if !read().IsError {
		t.Fatal("installation consent bypassed the pending peer request")
	}
	must(t, s.DecideRequest(ctx, owner, connection, msg, true))
	got := read()
	body, ok := got.StructuredContent.(map[string]any)
	if got.IsError || !ok || !strings.Contains(body["untrusted_peer_text"].(string), text) {
		t.Fatal("an exchanged access token could not read the approved message")
	}
}

func TestMCPClientRedirect(t *testing.T) {
	for _, tc := range []struct {
		name, redirect, resource string
		want                     bool
	}{
		{"web callback", "https://client.test.invalid/callback", "https://app.test.invalid/mcp", true},
		{"fixed localhost", "http://localhost:43187/callback", "https://app.test.invalid/mcp", true},
		{"HTTP MCP refused", "http://localhost:43187/callback", "http://localhost:43187/mcp", false},
		{"arbitrary HTTP host refused", "http://localhost.example.com:43187/callback", "https://app.test.invalid/mcp", false},
		{"callback without a port refused", "http://localhost/callback", "https://app.test.invalid/mcp", false},
		{"callback with parameters refused", "http://localhost:43187/callback?next=external", "https://app.test.invalid/mcp", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := (mcpClient{"desktop", tc.redirect, tc.resource}).valid(); got != tc.want {
				t.Fatalf("valid() = %t, want %t", got, tc.want)
			}
		})
	}
}
