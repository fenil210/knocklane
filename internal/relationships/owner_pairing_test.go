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
	post(ops+"/incoming", peer, app, url.Values{"allow": {"true"}}, 404)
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
	post(ops+"/incoming", peer, app, url.Values{"allow": {"true"}}, 303)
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
	post(ops+"/incoming", peer, app, url.Values{"allow": {"false"}}, 303)
	call("GET", path, nil, "", "", "", peerToken, 404)
	send(senderToken, to, 404)
}
