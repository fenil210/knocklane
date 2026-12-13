package relationships

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func checkMCPBrowserConsent(t *testing.T, ctx context.Context, store Store, client *http.Client, app string, registered mcpClient, own AgentID, other OwnerID, foreign AgentID, get func(string, *http.Cookie, int) *http.Response) {
	t.Helper()
	var cookie *http.Cookie
	oauth, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		PreregisteredClient: &oauthex.ClientCredentials{ClientID: registered.id, Issuer: app},
		RedirectURL:         registered.redirect,
		Client:              client,
		AuthorizationCodeFetcher: func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
			valid := args.URL
			target, err := url.Parse(valid)
			must(t, err)
			request := target.Query()
			state := request.Get("state")
			if target.Scheme+"://"+target.Host != app || target.Path != "/authorize" ||
				request.Get("scope") != "knocklane:inbox:read" || request.Get("resource") != app+"/mcp" ||
				request.Get("code_challenge_method") != "S256" || state == "" {
				t.Fatal("SDK did not discover the intended resource, scope and PKCE authorization endpoint")
			}
			for _, otherRedirect := range []string{
				"http://localhost:43188/callback",
				"http://127.0.0.1:43187/callback",
				"https://wrong.test.invalid/callback",
			} {
				request.Set("redirect_uri", otherRedirect)
				bad := get(app+"/authorize?"+request.Encode(), nil, 400)
				if bad.Header.Get("Location") != "" {
					t.Fatal("unregistered callback received a redirect")
				}
			}
			start := get(valid, nil, 303)
			login := get(start.Header.Get("Location"), nil, 303)
			finish := get(login.Header.Get("Location"), start.Cookies()[0], 303)
			if finish.Header.Get("Location") != strings.TrimPrefix(valid, app) {
				t.Fatal("OIDC sign-in did not return to the selected authorization request")
			}
			cookie = finish.Cookies()[len(finish.Cookies())-1]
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
			if out.Scheme+"://"+out.Host+out.Path != registered.redirect ||
				q.Get("state") != state || q.Get("iss") != app || q.Get("code") == "" || q.Get("error") != "" {
				t.Fatal("approval did not return one code and original state to the exact registered callback")
			}
			post(nonce, "allow", own, app, 404)
			denied := post(attempt(), "deny", "", app, 303).Query()
			if denied.Get("error") != "access_denied" || denied.Get("state") != state || denied.Get("iss") != app || denied.Has("code") {
				t.Fatal("denying consent issued a code or lost callback state")
			}

			return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
		},
	})
	must(t, err)
	sdk := mcp.NewClient(&mcp.Implementation{Name: "consent-screen-test", Version: "1"}, nil)
	session, err := sdk.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: registered.resource, HTTPClient: client, OAuthHandler: oauth, DisableStandaloneSSE: true,
	}, nil)
	must(t, err)
	defer session.Close()
	tools, err := session.ListTools(ctx, nil)
	must(t, err)
	expected := []any{map[string]any{"type": "oauth2", "scopes": []any{"knocklane:inbox:read"}}}
	names := map[string]bool{"knocklane_list_inbox": true, "knocklane_read_message": true}
	for _, tool := range tools.Tools {
		if !names[tool.Name] {
			t.Fatalf("unexpected tool on the scoped connector: %s", tool.Name)
		}
		delete(names, tool.Name)
		raw, err := json.Marshal(tool.Meta["securitySchemes"])
		must(t, err)
		var schemes any
		must(t, json.Unmarshal(raw, &schemes))
		if !reflect.DeepEqual(schemes, expected) {
			t.Fatalf("tool %s did not advertise only the inbox-read scope: %s", tool.Name, raw)
		}
	}
	if len(names) != 0 {
		t.Fatal("expected both inbox tools to be discoverable")
	}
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
