package relationships

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
)

func checkOwnerPairing(t *testing.T, ctx context.Context, client *http.Client, app string, from, to AgentID, inviter, peer *http.Cookie) {
	t.Helper()
	call := func(method, path string, cookie *http.Cookie, origin, contentType, body, token string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, app+path, strings.NewReader(body))
		must(t, err)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		bytes, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", method, path, res.StatusCode, want)
		}
		return string(bytes)
	}
	post := func(path string, owner *http.Cookie, origin string, fields url.Values, want int) string {
		return call("POST", path, owner, origin, "application/x-www-form-urlencoded", fields.Encode(), "", want)
	}
	dashboard := func(owner *http.Cookie) string {
		return call("GET", "/owner", owner, "", "", "", "", 200)
	}
	invitePath := "/owner/agents/" + string(from) + "/invite"
	fields := url.Values{"peer": {string(to)}}
	post(invitePath, peer, app, fields, 404)
	post(invitePath, inviter, "https://unrelated.example", fields, 403)
	post(invitePath, inviter, app, fields, 303)

	got := regexp.MustCompile(`action="/owner/connections/([0-9a-f-]{36})/accept"`).FindStringSubmatch(dashboard(peer))
	if len(got) != 2 {
		t.Fatal("the peer owner did not see an accept action")
	}
	ops := "/owner/connections/" + got[1]
	if !strings.Contains(dashboard(inviter), "Waiting for the peer owner") {
		t.Fatal("the inviter did not see the invitation as pending")
	}
	post(ops+"/accept", inviter, app, nil, 404)
	post(ops+"/incoming", peer, app, url.Values{"mode": {"allow"}}, 404)
	post(ops+"/accept", peer, app, nil, 303)

	issue := func(owner *http.Cookie, agent AgentID) string {
		t.Helper()
		issued := post("/owner/agents/"+string(agent)+"/credentials", owner, app, nil, 200)
		got := issuedTokenPattern.FindStringSubmatch(issued)
		if len(got) != 2 {
			t.Fatal("owner did not receive a connector credential")
		}
		return got[1]
	}
	senderToken, peerToken := issue(inviter, from), issue(peer, to)
	messages := "/pilot/v1/connections/" + got[1] + "/messages"
	send := func(token string, recipient AgentID, want int) {
		t.Helper()
		body, err := json.Marshal(map[string]string{
			"recipient_id": string(recipient), "request_id": "9134796e-f458-45d4-a018-07746d1fcb31", "text": "Review the synthetic draft",
		})
		must(t, err)
		call("POST", messages, nil, "", "application/json", string(body), token, want)
	}
	send(senderToken, to, 404)
	send(peerToken, from, 404)
	post(ops+"/incoming", peer, app, url.Values{"mode": {"allow"}}, 303)
	send(senderToken, to, 202)
	send(peerToken, from, 404)
	var inbox inboxPage
	body := call("GET", "/pilot/v1/inbox", nil, "", "", "", peerToken, 200)
	must(t, json.Unmarshal([]byte(body), &inbox))
	if len(inbox.Messages) != 1 || string(inbox.Messages[0].Connection) != got[1] {
		t.Fatal("the peer did not discover the request from the paired owner")
	}
	path := messages + "/" + string(inbox.Messages[0].Message)
	var released map[string]string
	must(t, json.Unmarshal([]byte(call("GET", path, nil, "", "", "", peerToken, 200)), &released))
	if released["text"] != "Review the synthetic draft" {
		t.Fatal("the peer did not receive the admitted text")
	}
	post(ops+"/incoming", peer, app, url.Values{"mode": {"off"}}, 303)
	call("GET", path, nil, "", "", "", peerToken, 404)
	send(senderToken, to, 404)

	post(ops+"/incoming", peer, app, url.Values{"mode": {"ask"}}, 303)
	if !strings.Contains(dashboard(peer), `value="ask" selected`) || !strings.Contains(dashboard(inviter), "peer reviews each request") {
		t.Fatal("the two owners did not see the new direction mode")
	}
	queue := func(key, text string) MessageID {
		t.Helper()
		payload, err := json.Marshal(map[string]string{
			"recipient_id": string(to), "request_id": key, "text": text,
		})
		must(t, err)
		var receipt struct {
			ID MessageID `json:"message_id"`
		}
		raw := call("POST", messages, nil, "", "application/json", string(payload), senderToken, 202)
		must(t, json.Unmarshal([]byte(raw), &receipt))
		if !uuidText.MatchString(string(receipt.ID)) {
			t.Fatal("connector did not receive a request receipt")
		}
		return receipt.ID
	}
	const firstText = "One request <b>for review</b>"
	const secondText = "A second independent request"
	first := queue("60c242b4-5988-41eb-888f-256e4745b56b", firstText)
	second := queue("5d179605-f5a6-4bfa-a07a-a54f229d66fb", secondText)
	firstPath, secondPath := messages+"/"+string(first), messages+"/"+string(second)
	decision := func(id MessageID) string { return ops + "/requests/" + string(id) + "/decision" }
	approve := url.Values{"decision": {"approve"}}
	deny := url.Values{"decision": {"deny"}}
	recipient := dashboard(peer)
	if !strings.Contains(recipient, decision(first)) || !strings.Contains(recipient, decision(second)) ||
		!strings.Contains(recipient, "One request &lt;b&gt;for review&lt;/b&gt;") || strings.Contains(recipient, firstText) {
		t.Fatal("the receiving owner must see both exact request actions with escaped message text")
	}
	if sender := dashboard(inviter); strings.Contains(sender, decision(first)) || strings.Contains(sender, secondText) {
		t.Fatal("the sender owner saw the recipient's review queue")
	}
	readInbox := func() []inboxEntry {
		t.Helper()
		var page inboxPage
		raw := call("GET", "/pilot/v1/inbox", nil, "", "", "", peerToken, 200)
		must(t, json.Unmarshal([]byte(raw), &page))
		return page.Messages
	}
	if pending := readInbox(); len(pending) != 0 {
		t.Fatal("pending requests leaked to the receiving connector")
	}
	call("GET", firstPath, nil, "", "", "", peerToken, 404)
	post(decision(first), peer, "https://unrelated.example", approve, 403)
	post(decision(first), inviter, app, approve, 404)
	post(decision(first), peer, app, approve, 303)
	if visible := readInbox(); len(visible) != 1 || visible[0].Message != first {
		t.Fatal("approving the first request released more or less than one")
	}
	clear(released)
	must(t, json.Unmarshal([]byte(call("GET", firstPath, nil, "", "", "", peerToken, 200)), &released))
	if released["text"] != firstText {
		t.Fatal("the approved request did not reach the receiving connector intact")
	}
	call("GET", secondPath, nil, "", "", "", peerToken, 404)
	if page := dashboard(peer); strings.Contains(page, decision(first)) || !strings.Contains(page, decision(second)) {
		t.Fatal("the approved request was not removed independently from its sibling")
	}
	post(decision(second), peer, app, deny, 303)
	post(decision(second), peer, app, approve, 404)
	call("GET", secondPath, nil, "", "", "", peerToken, 404)
	if page := dashboard(peer); strings.Contains(page, decision(second)) {
		t.Fatal("the denied request remains in the review queue")
	}
	third := queue("6a4e0e7e-b7a0-445d-a830-4af6eb937675", "A fresh request after decisions")
	if pending := readInbox(); len(pending) != 1 || pending[0].Message != first {
		t.Fatal("a prior decision changed policy for a new request")
	}
	post(ops+"/revoke", peer, app, nil, 303)
	post(decision(third), peer, app, approve, 404)
	call("GET", firstPath, nil, "", "", "", peerToken, 404)
	if page := dashboard(peer); strings.Contains(page, decision(third)) {
		t.Fatal("a revoked connection stayed in the review queue")
	}

}
