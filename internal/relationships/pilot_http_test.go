package relationships

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func checkPilotHTTP(t *testing.T, ctx context.Context, db *sql.DB, s Store, ownerA OwnerID, a AgentID, ownerB OwnerID, b AgentID, ownerC OwnerID, c AgentID) {
	t.Helper()
	connection, err := s.Invite(ctx, ownerA, a, b)
	must(t, err)
	must(t, s.Accept(ctx, ownerB, connection))
	must(t, s.SetIncoming(ctx, ownerB, connection, IncomingAllow))
	unrelated, err := s.Invite(ctx, ownerC, c, b)
	must(t, err)
	must(t, s.Accept(ctx, ownerB, unrelated))
	must(t, s.SetIncoming(ctx, ownerB, unrelated, IncomingAllow))
	_, tokenC, err := s.IssueConnector(ctx, ownerC, c)
	must(t, err)
	idA, tokenA, err := s.IssueConnector(ctx, ownerA, a)
	must(t, err)
	_, tokenB, err := s.IssueConnector(ctx, ownerB, b)
	must(t, err)
	expiring, expiredToken, err := s.IssueConnector(ctx, ownerB, b)
	must(t, err)
	must(t, changed(db.ExecContext(ctx, "UPDATE connector_credentials SET expires_at = now() WHERE id = $1", expiring)))

	server := httptest.NewServer(s.pilotHandler())
	defer server.Close()
	messageURL := func(id ConnectionID) string {
		return server.URL + "/pilot/v1/connections/" + string(id) + "/messages"
	}
	url := messageURL(connection)
	inboxURL := server.URL + "/pilot/v1/inbox"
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
	send := func(where, token string, recipient AgentID, key, body string) string {
		t.Helper()
		data, err := json.Marshal(map[string]string{"recipient_id": string(recipient), "request_id": key, "text": body})
		must(t, err)
		var receipt struct {
			ID string `json:"message_id"`
		}
		must(t, json.Unmarshal(call("POST", where, token, string(data), 202), &receipt))
		if receipt.ID == "" {
			t.Fatal("empty receipt")
		}
		return where + "/" + receipt.ID
	}
	checkText := func(where, token, want string) {
		t.Helper()
		var body map[string]string
		must(t, json.Unmarshal(call("GET", where, token, "", 200), &body))
		if body["text"] != want {
			t.Fatalf("read %q, want %q", body["text"], want)
		}
	}
	readInbox := func(where, token string) inboxPage {
		t.Helper()
		var page inboxPage
		payload := call("GET", where, token, "", 200)
		dec := json.NewDecoder(strings.NewReader(string(payload)))
		dec.DisallowUnknownFields()
		must(t, dec.Decode(&page))
		if page.Messages == nil {
			t.Fatal("inbox did not return an array")
		}
		return page
	}
	discoveredURL := func(entry inboxEntry) string {
		return messageURL(entry.Connection) + "/" + string(entry.Message)
	}

	call("POST", url, tokenA, `{"action":"run"}`, 400)
	first := send(url, tokenA, b, key, "Can you review this draft?")
	call("GET", inboxURL, "", "", 401)
	call("GET", inboxURL, expiredToken, "", 401)
	call("GET", inboxURL+"?after=invalid", tokenB, "", 400)
	for _, wrong := range []string{tokenA, tokenC} {
		if page := readInbox(inboxURL, wrong); len(page.Messages) != 0 {
			t.Fatalf("non-recipient can discover message: %+v", page)
		}
	}
	found := readInbox(inboxURL, tokenB)
	if len(found.Messages) != 1 || found.NextAfter != "" {
		t.Fatalf("recipient did not discover one message: %+v", found)
	}
	fromInbox := discoveredURL(found.Messages[0])
	checkText(fromInbox, tokenB, "Can you review this draft?")
	if fromInbox != first {
		t.Fatal("discovered message differs from sender receipt")
	}
	call("GET", first, tokenA, "", 404)
	reverse, err := json.Marshal(map[string]string{"recipient_id": string(a), "request_id": key, "text": "Start a different request"})
	must(t, err)
	call("POST", url, tokenB, string(reverse), 404)
	const replyPayload = `{"request_id":"2a0d2a6e-7f31-40d2-953e-425d85092e27","text":"Yes, share the outline."}`
	replyTarget := fromInbox + "/reply"
	call("POST", replyTarget, tokenA, replyPayload, 404)
	call("POST", replyTarget, tokenC, replyPayload, 404)
	call("POST", messageURL(unrelated)+"/"+string(found.Messages[0].Message)+"/reply", tokenB, replyPayload, 404)
	call("POST", replyTarget, tokenB,
		`{"request_id":"2a0d2a6e-7f31-40d2-953e-425d85092e27","text":"Yes","recipient_id":"`+string(c)+`"}`, 400)
	var replyReceipt struct {
		ID MessageID `json:"message_id"`
	}
	must(t, json.Unmarshal(call("POST", replyTarget, tokenB, replyPayload, 202), &replyReceipt))
	var retryReceipt map[string]MessageID
	must(t, json.Unmarshal(call("POST", replyTarget, tokenB, replyPayload, 202), &retryReceipt))
	if replyReceipt.ID == "" || retryReceipt["message_id"] != replyReceipt.ID {
		t.Fatal("reply retry did not preserve the receipt")
	}
	call("POST", replyTarget, tokenB, strings.Replace(replyPayload, "Yes", "No", 1), 409)
	call("POST", replyTarget, tokenB, strings.Replace(replyPayload, key, "f0245f68-6c49-4fbd-9904-000000000000", 1), 409)
	replies := readInbox(inboxURL, tokenA)
	if len(replies.Messages) != 1 || replies.Messages[0].ReplyTo != found.Messages[0].Message || replies.Messages[0].Message != replyReceipt.ID {
		t.Fatalf("reply not linked in sender inbox: %+v", replies)
	}
	reply := discoveredURL(replies.Messages[0])
	checkText(reply, tokenA, "Yes, share the outline.")
	call("POST", reply+"/reply", tokenA, replyPayload, 404)

	// The reply inherits the original grant, not the reverse one.
	must(t, s.SetIncoming(ctx, ownerA, connection, IncomingAllow))
	must(t, s.SetIncoming(ctx, ownerB, connection, IncomingOff))
	call("GET", reply, tokenA, "", 404)
	if page := readInbox(inboxURL, tokenA); len(page.Messages) != 0 {
		t.Fatalf("reply remained visible under reverse grant: %+v", page)
	}
	call("POST", replyTarget, tokenB, replyPayload, 404)
	must(t, s.SetIncoming(ctx, ownerA, connection, IncomingOff))
	must(t, s.SetIncoming(ctx, ownerB, connection, IncomingAllow))

	// Fill one real page plus one entry. Leave all new messages unread.
	for i := 0; i < inboxPageSize-1; i++ {
		send(url, tokenA, b, fmt.Sprintf("f0245f68-6c49-4fbd-9904-%012x", i), "Follow-up")
	}
	other := send(messageURL(unrelated), tokenC, b, key, "Separate conversation")
	page := readInbox(inboxURL, tokenB)
	if len(page.Messages) != inboxPageSize || page.NextAfter != page.Messages[inboxPageSize-1].Message {
		t.Fatalf("first page size or cursor wrong: %+v", page)
	}
	last := readInbox(inboxURL+"?after="+string(page.NextAfter), tokenB)
	if len(last.Messages) != 1 || last.Messages[0].Message <= page.NextAfter || last.NextAfter != "" {
		t.Fatalf("second page did not continue after cursor: %+v", last)
	}
	var unread string
	for _, entry := range append(page.Messages, last.Messages...) {
		if entry.Connection == connection && discoveredURL(entry) != first {
			unread = discoveredURL(entry)
			break
		}
	}
	if unread == "" {
		t.Fatal("no pending follow-up found")
	}
	pendingPayload := strings.Replace(replyPayload, key, "f0245f68-6c49-4fbd-9904-000000000050", 1)
	var pendingReply map[string]MessageID
	must(t, json.Unmarshal(call("POST", unread+"/reply", tokenB, pendingPayload, 202), &pendingReply))
	must(t, s.Revoke(ctx, ownerB, connection))
	call("GET", url+"/"+string(pendingReply["message_id"]), tokenA, "", 404)
	if page := readInbox(inboxURL, tokenA); len(page.Messages) != 0 {
		t.Fatalf("revoked reply remained visible: %+v", page)
	}
	must(t, s.RevokeConnector(ctx, ownerA, idA))
	call("GET", inboxURL, tokenA, "", 401)
	remaining := readInbox(inboxURL, tokenB)
	if len(remaining.Messages) != 1 || discoveredURL(remaining.Messages[0]) != other {
		t.Fatalf("inbox after revocation: %+v", remaining)
	}
	call("GET", unread, tokenB, "", 404)
	checkText(discoveredURL(remaining.Messages[0]), tokenB, "Separate conversation")
}
