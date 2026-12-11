package relationships

import (
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func checkPilotHTTP(t *testing.T, ctx context.Context, db *sql.DB, s Store, ownerA OwnerID, a AgentID, ownerB OwnerID, b AgentID) {
	t.Helper()
	connection, err := s.Invite(ctx, ownerA, a, b)
	must(t, err)
	must(t, s.Accept(ctx, ownerB, connection))
	must(t, s.SetIncoming(ctx, ownerB, connection, true))
	must(t, s.SetIncoming(ctx, ownerA, connection, true))
	idA, tokenA, err := s.IssueConnector(ctx, ownerA, a)
	must(t, err)
	_, tokenB, err := s.IssueConnector(ctx, ownerB, b)
	must(t, err)
	expiring, expiredToken, err := s.IssueConnector(ctx, ownerB, b)
	must(t, err)
	must(t, changed(db.ExecContext(ctx, "UPDATE connector_credentials SET expires_at = now() WHERE id = $1", expiring)))

	server := httptest.NewServer(s.pilotHandler())
	defer server.Close()
	url := server.URL + "/pilot/v1/connections/" + string(connection) + "/messages"
	call := func(method, url, token, payload string, want int) []byte {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(payload))
		must(t, err)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if payload != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		res, err := server.Client().Do(r)
		must(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", method, url, res.StatusCode, want)
		}
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("response is cacheable")
		}
		return body
	}
	const key = "2a0d2a6e-7f31-40d2-953e-425d85092e27"
	send := func(token string, recipient AgentID, body string) string {
		t.Helper()
		data, err := json.Marshal(map[string]string{"recipient_id": string(recipient), "request_id": key, "text": body})
		must(t, err)
		var receipt struct {
			ID string `json:"message_id"`
		}
		must(t, json.Unmarshal(call("POST", url, token, string(data), 202), &receipt))
		if receipt.ID == "" {
			t.Fatal("empty receipt")
		}
		return url + "/" + receipt.ID
	}
	checkText := func(where, token, want string) {
		t.Helper()
		var body map[string]string
		must(t, json.Unmarshal(call("GET", where, token, "", 200), &body))
		if body["text"] != want {
			t.Fatalf("read %q, want %q", body["text"], want)
		}
	}
	call("POST", url, tokenA, `{"action":"run"}`, 400)
	first := send(tokenA, b, "Can you review this draft?")
	call("GET", first, "", "", 401)
	call("GET", first, expiredToken, "", 401)
	call("GET", first, tokenA, "", 404)
	checkText(first, tokenB, "Can you review this draft?")
	reply := send(tokenB, a, "Yes, share the outline.")
	checkText(reply, tokenA, "Yes, share the outline.")
	must(t, s.RevokeConnector(ctx, ownerA, idA))
	call("GET", reply, tokenA, "", 401)
	must(t, s.Revoke(ctx, ownerB, connection))
	call("GET", first, tokenB, "", 404)
}
