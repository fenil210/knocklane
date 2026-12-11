package relationships

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"
)

var issuedTokenPattern = regexp.MustCompile(`<code id="connector-token">([A-Za-z0-9_-]{43})</code>`)

func checkOwnerCredentials(t *testing.T, ctx context.Context, store Store, client *http.Client, app string, session *http.Cookie, enrolled AgentID, expected MessageID, foreignOwner OwnerID, foreignAgent AgentID) {
	t.Helper()
	ownURL := app + "/owner/agents/" + string(enrolled) + "/credentials"
	foreignURL := app + "/owner/agents/" + string(foreignAgent) + "/credentials"
	inbox := app + "/pilot/v1/inbox"
	foreignID, foreignToken, err := store.IssueConnector(ctx, foreignOwner, foreignAgent)
	must(t, err)
	revokeURL := func(id CredentialID) string {
		return app + "/owner/credentials/" + string(id) + "/revoke"
	}
	call := func(method, target, origin, token string, cookie *http.Cookie, want int) (http.Header, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, target, nil)
		must(t, err)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := client.Do(req)
		must(t, err)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(t, err)
		if res.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", method, req.URL.Path, res.StatusCode, want)
		}
		return res.Header, string(body)
	}

	call("GET", foreignURL, "", "", session, 404)
	call("POST", foreignURL, app, "", session, 404)
	call("POST", ownURL, app, "", nil, 401)
	call("POST", ownURL, "", "", session, 403)
	call("POST", ownURL, "https://another.example", "", session, 403)

	headers, issued := call("POST", ownURL, app, "", session, 200)
	match := issuedTokenPattern.FindStringSubmatch(issued)
	if len(match) != 2 || headers.Get("Cache-Control") != "no-store" || headers.Get("Referrer-Policy") != "no-referrer" || headers.Get("Location") != "" {
		t.Fatal("credential is missing or its response can be cached or forwarded")
	}
	token := match[1]
	var id CredentialID
	must(t, store.db.QueryRowContext(ctx, `
		SELECT id FROM connector_credentials WHERE agent_id = $1
		AND expires_at BETWEEN now() + interval '23 hours 59 minutes' AND now() + interval '24 hours'
	`, enrolled).Scan(&id))
	_, listed := call("GET", ownURL, "", "", session, 200)
	if strings.Contains(listed, token) || !strings.Contains(listed, string(id)) {
		t.Fatal("credential list did not restrict output to metadata")
	}
	_, body := call("GET", inbox, "", token, nil, 200)
	var page inboxPage
	must(t, json.Unmarshal([]byte(body), &page))
	if len(page.Messages) != 1 || page.Messages[0].Message != expected {
		t.Fatal("new credential did not see the registered agent’s inbox")
	}

	call("POST", revokeURL(foreignID), app, "", session, 404)
	call("POST", revokeURL(id), "https://another.example", "", session, 403)
	call("GET", inbox, "", token, nil, 200)
	call("POST", revokeURL(id), app, "", session, 303)
	call("GET", inbox, "", token, nil, 401)
	call("GET", inbox, "", foreignToken, nil, 200)
	_, after := call("GET", ownURL, "", "", session, 200)
	if strings.Contains(after, string(id)) {
		t.Fatal("revoked credential is still listed as active")
	}
}
