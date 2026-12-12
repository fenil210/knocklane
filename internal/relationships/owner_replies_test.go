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
	post := func(where, body, origin string, cookie *http.Cookie, want int) {
		t.Helper()
		form := url.Values{"reply": {body}}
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
	post(path, "Not yet", app, session, 404)
	must(t, store.DecideRequest(ctx, owner, connection, parent, true))
	visible := page()
	if !strings.Contains(visible, "&lt;b&gt;Review me&lt;/b&gt;") || !strings.Contains(visible, strings.TrimPrefix(path, app)) {
		t.Fatal("approved request and its exact reply form were not shown safely")
	}
	post(path, "No session", app, nil, 401)
	post(path, "Bad origin", "https://elsewhere.example", session, 403)
	post(path, "Wrong owner", app, peerSession, 404)
	const reply = "Approved by the recipient owner"
	post(path, reply, app, session, 303)
	post(path, reply, app, session, 303)
	post(path, "Different content", app, session, 409)
	if strings.Contains(page(), "Review me") {
		t.Fatal("answered request is still offered for reply")
	}
	_, token, err := store.IssueConnector(ctx, peerOwner, peer)
	must(t, err)
	inbox, err := store.connectorInbox(ctx, token, "")
	must(t, err)
	var replies int
	for _, message := range inbox.Messages {
		if message.ReplyTo != parent {
			continue
		}
		replies++
		body, err := store.ReleaseToConnector(ctx, token, connection, message.Message)
		must(t, err)
		if body != reply {
			t.Fatalf("recipient received %q; want approved reply", body)
		}
	}
	if replies != 1 {
		t.Fatalf("recipient saw %d replies; want exactly one", replies)
	}
	must(t, store.Revoke(ctx, owner, connection))
	post(path, reply, app, session, 404)
}
