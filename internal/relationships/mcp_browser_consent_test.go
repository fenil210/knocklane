package relationships

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/oauth2"
)

func checkMCPBrowserConsent(t *testing.T, ctx context.Context, store Store, client *http.Client, app string, registered mcpClient, own AgentID, other OwnerID, foreign AgentID, get func(string, *http.Cookie, int) *http.Response) {
	t.Helper()
	verifier := oauth2.GenerateVerifier()
	request := url.Values{
		"response_type": {"code"}, "client_id": {registered.id}, "redirect_uri": {registered.redirect},
		"resource": {registered.resource}, "scope": {mcpReadScope}, "state": {"client-state"},
		"code_challenge_method": {"S256"}, "code_challenge": {oauth2.S256ChallengeFromVerifier(verifier)},
	}
	valid := app + "/authorize?" + request.Encode()
	request.Set("redirect_uri", "https://wrong.test.invalid/callback")
	bad := get(app+"/authorize?"+request.Encode(), nil, 400)
	if bad.Header.Get("Location") != "" {
		t.Fatal("unregistered callback received a redirect")
	}
	start := get(valid, nil, 303)
	login := get(start.Header.Get("Location"), nil, 303)
	finish := get(login.Header.Get("Location"), start.Cookies()[0], 303)
	if finish.Header.Get("Location") != strings.TrimPrefix(valid, app) {
		t.Fatal("OIDC sign-in did not return to the selected authorization request")
	}
	cookie := finish.Cookies()[len(finish.Cookies())-1]
	if cookie.Name != ownerSessionCookie {
		t.Fatal("owner session missing after OIDC")
	}
	attempt := func() string {
		t.Helper()
		res := get(valid, cookie, 200)
		page, err := io.ReadAll(res.Body)
		must(t, err)
		res.Body.Close()
		if !strings.Contains(string(page), "Registered client") || !strings.Contains(string(page), string(own)) ||
			strings.Contains(string(page), string(foreign)) {
			t.Fatal("consent screen did not show the registered client and only owned agents")
		}
		match := regexp.MustCompile(`name="attempt" value="([A-Za-z0-9_-]{43})"`).FindSubmatch(page)
		if len(match) != 2 {
			t.Fatal("one-time consent field not rendered")
		}
		return string(match[1])
	}
	post := func(nonce, decision string, agent AgentID, origin string, want int) *url.URL {
		t.Helper()
		form := url.Values{"attempt": {nonce}, "decision": {decision}, "agent": {string(agent)}}
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, app+"/authorize", strings.NewReader(form.Encode()))
		must(t, err)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Origin", origin)
		r.AddCookie(cookie)
		res, err := client.Do(r)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("consent decision status %d, want %d", res.StatusCode, want)
		}
		if want != 303 {
			if res.Header.Get("Location") != "" {
				t.Fatal("failed approval attempted an external redirect")
			}
			return nil
		}
		out, err := res.Location()
		must(t, err)
		return out
	}
	nonce := attempt()
	post(nonce, "allow", own, "https://other.test.invalid", 403)
	post(nonce, "allow", foreign, app, 404)
	out := post(nonce, "allow", own, app, 303)
	q := out.Query()
	if out.Host != "registered-client.test.invalid" || out.Path != "/callback" ||
		q.Get("state") != "client-state" || q.Get("code") == "" || q.Get("error") != "" {
		t.Fatal("approval did not return one code and original state to the exact registered callback")
	}
	post(nonce, "allow", own, app, 404)
	denied := post(attempt(), "deny", "", app, 303).Query()
	if denied.Get("error") != "access_denied" || denied.Get("state") != "client-state" || denied.Has("code") {
		t.Fatal("denying consent issued a code or lost callback state")
	}
	cfg := oauth2.Config{ClientID: registered.id, RedirectURL: registered.redirect,
		Endpoint: oauth2.Endpoint{TokenURL: app + "/token", AuthStyle: oauth2.AuthStyleInParams}}
	token, err := cfg.Exchange(context.WithValue(ctx, oauth2.HTTPClient, client), q.Get("code"),
		oauth2.VerifierOption(verifier), oauth2.SetAuthURLParam("resource", registered.resource))
	must(t, err)
	sdk := mcp.NewClient(&mcp.Implementation{Name: "consent-screen-test", Version: "1"}, nil)
	session, err := sdk.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: registered.resource, HTTPClient: &http.Client{
		Transport: signedMCPRequests{transport: client.Transport, token: token.AccessToken},
	}}, nil)
	must(t, err)
	defer session.Close()
	inbox, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_list_inbox"})
	must(t, err)
	if inbox.IsError {
		t.Fatal("a token from browser consent could not open the signed-in owner's agent inbox")
	}

	otherGrant, err := store.grantMCPRead(ctx, other, foreign, "another-owner-private-client")
	must(t, err)
	installations := func() string {
		t.Helper()
		res := get(app+"/owner/installations", cookie, 200)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(t, err)
		return string(body)
	}
	visible := installations()
	disconnect := regexp.MustCompile(`action="(/owner/installations/[0-9a-f-]{36}/revoke)"`).FindStringSubmatch(visible)
	if !strings.Contains(visible, registered.id) || strings.Contains(visible, "another-owner-private-client") || len(disconnect) != 2 {
		t.Fatal("connected clients did not show only the signed-in owner's installation")
	}
	revoke := func(path, origin string, want int) {
		t.Helper()
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, app+path, nil)
		must(t, err)
		r.Header.Set("Origin", origin)
		r.AddCookie(cookie)
		res, err := client.Do(r)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("dashboard disconnect: got %d, want %d", res.StatusCode, want)
		}
	}
	revoke(disconnect[1], "https://another.test.invalid", 403)
	revoke("/owner/installations/"+string(otherGrant)+"/revoke", app, 404)
	revoke(disconnect[1], app, 303)
	if page := installations(); strings.Contains(page, registered.id) {
		t.Fatal("disconnected client still appeared in the active dashboard")
	}
	inbox, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_list_inbox"})
	must(t, err)
	if !inbox.IsError {
		t.Fatal("an existing MCP session could still read after dashboard disconnect")
	}

}
