package relationships

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fenil210/knocklane/internal/pilotmcp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPilotMCPStdio(t *testing.T) {
	// The integration test launches this test binary as a separate stdio server.
	addr := os.Getenv("KNOCKLANE_TEST_MCP_ADDR")
	if addr == "" {
		t.Skip("subprocess entrypoint")
	}
	if err := pilotmcp.Run(context.Background(), addr, os.Getenv("KNOCKLANE_MCP_CA"), os.Getenv("KNOCKLANE_MCP_TOKEN_FILE")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

func checkPilotMCP(t *testing.T, ctx context.Context, s Store, ownerA OwnerID, a AgentID, ownerB OwnerID, b AgentID) {
	t.Helper()
	connection, err := s.Invite(ctx, ownerA, a, b)
	must(t, err)
	must(t, s.Accept(ctx, ownerB, connection))
	must(t, s.SetIncoming(ctx, ownerB, connection, IncomingAllow))
	id, token, err := s.IssueConnector(ctx, ownerB, b)
	must(t, err)
	const peerText = "Can you review this draft?"
	message, err := s.AdmitMessage(ctx, a, connection, b, "698ad8a8-67ce-4f3d-ae18-2d96f508ecc1", peerText)
	must(t, err)

	var requests atomic.Int32
	pilot := s.pilotHandler()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		pilot.ServeHTTP(w, r)
	}))
	defer server.Close()

	dir := t.TempDir()
	ca, secret := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "token")
	must(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	must(t, os.WriteFile(secret, []byte(token+"\n"), 0600))
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPilotMCPStdio$")
	command.Env = append(command.Environ(), "KNOCKLANE_TEST_MCP_ADDR="+server.Listener.Addr().String(),
		"KNOCKLANE_MCP_CA="+ca, "KNOCKLANE_MCP_TOKEN_FILE="+secret)
	command.Stderr = os.Stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "knocklane-integration-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: command}, nil)
	must(t, err)
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	must(t, err)
	if len(tools.Tools) != 2 || requests.Load() != 0 {
		t.Fatalf("want exactly two tools and no requests before a call; got %d tools, %d requests", len(tools.Tools), requests.Load())
	}
	call := func(name string, args map[string]string) ([]byte, bool) {
		t.Helper()
		got, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
		must(t, err)
		data, err := json.Marshal(got)
		must(t, err)
		if strings.Contains(string(data), token) {
			t.Fatal("tool exposed the connector credential")
		}
		structured, err := json.Marshal(got.StructuredContent)
		must(t, err)
		return structured, got.IsError
	}
	list := func(want int) inboxPage {
		t.Helper()
		raw, failed := call("knocklane_list_inbox", map[string]string{})
		if failed || strings.Contains(string(raw), peerText) {
			t.Fatalf("metadata-only inbox failed: %s", raw)
		}
		var page inboxPage
		must(t, json.Unmarshal(raw, &page))
		if page.Messages == nil || len(page.Messages) != want {
			t.Fatalf("inbox has %d references, want %d", len(page.Messages), want)
		}
		return page
	}
	ref := list(1).Messages[0]
	if ref.Connection != connection || ref.Message != message {
		t.Fatal("the inbox returned a different reference")
	}
	args := map[string]string{"connection_id": string(ref.Connection), "message_id": string(ref.Message)}
	raw, failed := call("knocklane_read_message", args)
	var read struct {
		Text string `json:"untrusted_peer_text"`
	}
	must(t, json.Unmarshal(raw, &read))
	if failed || read.Text != peerText {
		t.Fatalf("read returned %s", raw)
	}

	must(t, s.SetIncoming(ctx, ownerB, connection, IncomingOff))
	list(0)
	if stale, failed := call("knocklane_read_message", args); !failed || string(stale) != "null" {
		t.Fatal("a previously listed reference stayed readable after permission was removed")
	}
	must(t, s.RevokeConnector(ctx, ownerB, id))
	if _, failed := call("knocklane_list_inbox", map[string]string{}); !failed {
		t.Fatal("revoked connector could still list inbox")
	}
}
