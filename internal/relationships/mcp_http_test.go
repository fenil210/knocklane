package relationships

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type signedMCPRequests struct {
	transport http.RoundTripper
	token     string
}

func (c signedMCPRequests) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+c.token)
	return c.transport.RoundTrip(copy)
}

func checkPrivateMCP(t *testing.T, ctx context.Context, s Store, sender OwnerID, a AgentID, recipient OwnerID, b AgentID) {
	t.Helper()
	connection, err := s.Invite(ctx, sender, a, b)
	must(t, err)
	must(t, s.Accept(ctx, recipient, connection))
	must(t, s.SetIncoming(ctx, recipient, connection, IncomingAsk))
	const peerText = "Synthetic request for the receiving owner"
	msg, err := s.AdmitMessage(ctx, a, connection, b, "dd94b13f-f301-44a9-841a-602bafc40001", peerText)
	must(t, err)

	pub, private, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	server := httptest.NewUnstartedServer(nil)
	resource := "https://" + server.Listener.Addr().String() + "/mcp"
	const issuer = "https://test.invalid"
	server.Config.Handler, err = s.privateMCP(resource, issuer, pub)
	must(t, err)
	server.StartTLS()
	defer server.Close()
	signed := func(subject, audience, scope, typ string, expires time.Time) string {
		t.Helper()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.EdDSA, Key: private}, (&jose.SignerOptions{}).WithType(jose.ContentType(typ)))
		must(t, err)
		token, err := jwt.Signed(signer).Claims(jwt.Claims{
			Issuer: issuer, Subject: subject, Audience: jwt.Audience{audience}, Expiry: jwt.NewNumericDate(expires),
		}).Claims(map[string]any{"knocklane_agent": string(b), "scope": scope}).Serialize()
		must(t, err)
		return token
	}
	until := time.Now().Add(time.Minute)
	reader := signed("http-mcp-recipient", resource, mcpReadScope, "at+jwt", until)
	payloadEnd := strings.LastIndexByte(reader, '.') + 1
	signature := reader[payloadEnd:]
	badSignature := "A"
	if signature[0] == 'A' {
		badSignature = "B"
	}
	tampered := reader[:payloadEnd] + badSignature + signature[1:]
	// The transport boundary rejects bad access tokens before any tool runs.
	for _, tc := range []struct {
		label  string
		token  string
		origin string
		status int
	}{
		{"missing", "", "", 401},
		{"invalid signature", tampered, "", 401},
		{"wrong audience", signed("http-mcp-recipient", issuer, mcpReadScope, "at+jwt", until), "", 401},
		{"wrong scope", signed("http-mcp-recipient", resource, "unrelated", "at+jwt", until), "", 403},
		{"not access token", signed("http-mcp-recipient", resource, mcpReadScope, "JWT", until), "", 401},
		{"expired", signed("http-mcp-recipient", resource, mcpReadScope, "at+jwt", time.Now().Add(-time.Minute)), "", 401},
		{"wrong origin", reader, "https://unrelated.invalid", 403},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, resource, nil)
		must(t, err)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		req.Header.Set("Origin", tc.origin)
		res, err := server.Client().Do(req)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != tc.status {
			t.Fatalf("%s: got %d, want %d", tc.label, res.StatusCode, tc.status)
		}
		if tc.label == "missing" && !strings.Contains(res.Header.Get("WWW-Authenticate"), server.URL+mcpMetadataPath) {
			t.Fatal("missing bearer challenge did not advertise discovery metadata")
		}
	}
	connect := func(token string) *mcp.ClientSession {
		t.Helper()
		client := mcp.NewClient(&mcp.Implementation{Name: "private-http-test", Version: "1"}, nil)
		session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: resource, HTTPClient: &http.Client{
			Transport: signedMCPRequests{transport: server.Client().Transport, token: token},
		}}, nil)
		must(t, err)
		return session
	}
	session := connect(reader)
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	must(t, err)
	if len(tools.Tools) != 2 {
		t.Fatal("private MCP should expose only the two read tools")
	}
	for _, tool := range tools.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Fatal("private MCP advertised a non-read-only tool")
		}
	}
	call := func(client *mcp.ClientSession, tool string, args map[string]string) (string, bool) {
		t.Helper()
		res, err := client.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: args})
		must(t, err)
		raw, err := json.Marshal(res.StructuredContent)
		must(t, err)
		return string(raw), res.IsError
	}
	const list = "knocklane_list_inbox"
	const read = "knocklane_read_message"
	args := map[string]string{"connection_id": string(connection), "message_id": string(msg)}
	if raw, failed := call(session, list, nil); failed || raw != `{"messages":[]}` {
		t.Fatal("pending message was not hidden from inbox")
	}
	if raw, failed := call(session, read, args); !failed || strings.Contains(raw, peerText) {
		t.Fatal("pending content was not blocked")
	}
	must(t, s.DecideRequest(ctx, recipient, connection, msg, true))
	if raw, failed := call(session, list, nil); failed || !strings.Contains(raw, string(msg)) || strings.Contains(raw, peerText) {
		t.Fatal("approved reference was not discoverable as metadata only")
	}
	if raw, failed := call(session, read, args); failed || !strings.Contains(raw, peerText) || !strings.Contains(raw, "untrusted_peer_text") {
		t.Fatal("approved content was not returned as untrusted peer text")
	}
	mismatch := connect(signed("http-mcp-sender", resource, mcpReadScope, "at+jwt", until))
	defer mismatch.Close()
	if raw, failed := call(mismatch, read, args); !failed || strings.Contains(raw, peerText) {
		t.Fatal("validly signed token for the wrong owner was accepted")
	}
	must(t, s.Revoke(ctx, recipient, connection))
	if raw, failed := call(session, read, args); !failed || strings.Contains(raw, peerText) {
		t.Fatal("an existing MCP client retained access after revocation")
	}
}
