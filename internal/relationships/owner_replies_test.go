package relationships

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func checkOwnerReplies(t *testing.T, ctx context.Context, store Store, client *http.Client, app string, owner OwnerID, session *http.Cookie, agent AgentID, peerOwner OwnerID, peerSession *http.Cookie, peer AgentID, get func(string, *http.Cookie, int) *http.Response) {
	t.Helper()
	connection, err := store.Invite(ctx, peerOwner, peer, agent)
	must(t, err)
	must(t, store.Accept(ctx, owner, connection))
	must(t, store.SetIncoming(ctx, owner, connection, IncomingAsk))
	const key = "552be469-c97c-4a5a-a246-8cf5823c56a1"
	parent, err := store.AdmitMessage(ctx, peer, connection, agent, key, "<b>Review me</b>")
	must(t, err)
	path := app + "/owner/connections/" + string(connection) + "/requests/" + string(parent) + "/reply"
	post := func(where string, form url.Values, origin string, cookie *http.Cookie, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, "POST", where, strings.NewReader(form.Encode()))
		must(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("reply status = %d; want %d", res.StatusCode, want)
		}
	}
	replyPost := func(where, body, origin string, cookie *http.Cookie, want int) {
		t.Helper()
		post(where, url.Values{"reply": {body}}, origin, cookie, want)
	}
	page := func() string {
		t.Helper()
		res := get(app+"/owner/replies", session, 200)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(t, err)
		return string(body)
	}
	if strings.Contains(page(), "Review me") {
		t.Fatal("pending request is visible on reply page")
	}
	replyPost(path, "Not yet", app, session, 404)
	decision := strings.TrimSuffix(path, "/reply") + "/decision"
	form := url.Values{"decision": {"approve"}}
	post(decision, form, app, session, 303)
	post(decision, form, app, session, 303)
	post(decision, url.Values{"decision": {"deny"}}, app, session, 404)
	visible := page()
	if !strings.Contains(visible, "&lt;b&gt;Review me&lt;/b&gt;") || !strings.Contains(visible, strings.TrimPrefix(path, app)) {
		t.Fatal("approved request and its exact reply form were not shown safely")
	}
	replyPost(path, "No session", app, nil, 401)
	replyPost(path, "Bad origin", "https://elsewhere.example", session, 403)
	replyPost(path, "Wrong owner", app, peerSession, 404)
	const reply = "Approved by the recipient owner"
	replyPost(path, reply, app, session, 303)
	replyPost(path, reply, app, session, 303)
	replyPost(path, "Different content", app, session, 409)
	if strings.Contains(page(), "Review me") {
		t.Fatal("answered request is still offered for reply")
	}
	_, token, err := store.IssueConnector(ctx, peerOwner, peer)
	must(t, err)
	inbox, err := store.connectorInbox(ctx, token, "")
	must(t, err)
	var replies int
	var replyID MessageID
	for _, message := range inbox.Messages {
		if message.ReplyTo != parent {
			continue
		}
		replies++
		replyID = message.Message
		body, err := store.ReleaseToConnector(ctx, token, connection, message.Message)
		must(t, err)
		if body != reply {
			t.Fatalf("recipient received %q; want approved reply", body)
		}
	}
	if replies != 1 {
		t.Fatalf("recipient saw %d replies; want exactly one", replies)
	}
	activity := func(cookie *http.Cookie) string {
		t.Helper()
		res := get(app+"/owner/activity", cookie, 200)
		defer res.Body.Close()
		text, err := io.ReadAll(res.Body)
		must(t, err)
		return string(text)
	}
	seen := activity(session)
	if strings.Count(seen, "Approved request") != 1 || strings.Count(seen, "Sent reply") != 1 ||
		strings.Count(seen, "<time ") != 2 || !strings.Contains(seen, string(parent)) || !strings.Contains(seen, string(replyID)) ||
		strings.Contains(seen, "Review me") || strings.Contains(seen, reply) || strings.Contains(seen, token) {
		t.Fatal("activity did not show exactly the approval and reply references without content")
	}
	if foreign := activity(peerSession); strings.Contains(foreign, string(parent)) || strings.Contains(foreign, string(replyID)) {
		t.Fatal("the peer owner could see another owner's events")
	}
	must(t, store.Revoke(ctx, owner, connection))
	replyPost(path, reply, app, session, 404)
}
