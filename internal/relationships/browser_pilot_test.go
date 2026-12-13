package relationships

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

func checkInvitedBrowserSite(t *testing.T, ctx context.Context, store Store, provider *httptest.Server, clientID string, claim func(string, string, string, bool)) {
	t.Helper()
	app := httptest.NewUnstartedServer(nil)
	// Listen on test loopback TLS, but route through a named browser origin.
	const origin = "https://pilot.example.com"
	a, err := newOwnerLogin(ctx, store, provider.URL, clientID, "local-test", origin+ownerCallbackPath, provider.Client())
	must(t, err)
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	const clientRegistration = "knocklane-test-client"
	const clientCallback = "https://registered-client.test.invalid/callback"
	const secondID = "second-test-client"
	const secondCallback = "https://www.cursor.com/agents/mcp/oauth/callback"
	const secondName = "Second app"
	app.Config.Handler, err = a.browserPilotSite(&MCPClientConfig{
		ClientID: clientRegistration, Name: "Registered client", RedirectURI: clientCallback, SigningKey: key,
		AdditionalClients: []MCPClientRegistration{{ClientID: secondID, Name: secondName, RedirectURI: secondCallback}},
	})
	must(t, err)
	app.StartTLS()
	defer app.Close()
	client := app.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	request := func(method, path string, cookie *http.Cookie, form url.Values, want int) *http.Response {
		t.Helper()
		target := path
		if strings.HasPrefix(path, origin+"/") {
			target = strings.TrimPrefix(path, origin)
		}
		if strings.HasPrefix(target, "/") {
			target = app.URL + target
		}
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(form.Encode()))
		must(t, err)
		if strings.HasPrefix(target, app.URL+"/") {
			req.Host = "pilot.example.com"
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if method == http.MethodPost {
			if req.URL.Path != mcpTokenPath {
				req.Header.Set("Origin", origin)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		var res *http.Response
		if strings.HasPrefix(target, provider.URL+"/") {
			providerClient := *provider.Client()
			providerClient.CheckRedirect = client.CheckRedirect
			res, err = providerClient.Do(req)
		} else {
			res, err = client.Do(req)
		}
		must(t, err)
		t.Cleanup(func() { res.Body.Close() })
		if res.StatusCode != want {
			t.Fatalf("%s %s: status %d, want %d", method, req.URL.Path, res.StatusCode, want)
		}
		return res
	}
	page := func(path string, cookie *http.Cookie) string {
		t.Helper()
		res := request("GET", path, cookie, nil, 200)
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		must(t, err)
		return string(body)
	}
	if !strings.Contains(page("/", nil), "Continue with Google") {
		t.Fatal("site entry missing Google sign-in")
	}
	wrongHost, err := http.NewRequestWithContext(ctx, "GET", app.URL+"/", nil)
	must(t, err)
	wrongHost.Header.Set("X-Forwarded-Host", "pilot.example.com")
	res, err := client.Do(wrongHost)
	must(t, err)
	res.Body.Close()
	if res.StatusCode != 421 {
		t.Fatal("forwarded host overrode canonical origin")
	}

	signIn := func(sub, email string, verified bool, want int, redirect ...string) *http.Cookie {
		t.Helper()
		claim(origin+ownerCallbackPath, sub, email, verified)
		start := request("GET", "/owner/login", nil, nil, 303)
		providerResult := request("GET", start.Header.Get("Location"), nil, nil, 303)
		finish := request("GET", providerResult.Header.Get("Location"), start.Cookies()[0], nil, want)
		if len(redirect) != 0 && finish.Header.Get("Location") != redirect[0] {
			t.Fatalf("sign-in redirect: got %q, want %q", finish.Header.Get("Location"), redirect[0])
		}
		for _, c := range finish.Cookies() {
			if c.Name == ownerSessionCookie {
				return c
			}
		}
		return nil
	}
	_, err = store.db.ExecContext(ctx, `
		INSERT INTO browser_pilot_invites(email, expires_at) VALUES
		('one@gmail.com',now()+interval '1 day'),
		('expired@gmail.com',now()-interval '1 day')
	`)
	must(t, err)
	if signIn("stranger", "unknown@gmail.com", true, 401) != nil ||
		signIn("expired", "expired@gmail.com", true, 401) != nil ||
		signIn("unverified", "one@gmail.com", false, 401) != nil {
		t.Fatal("uninvited or unverified account received an owner session")
	}
	one := signIn("browser-one", "ONE@gmail.com", true, 303)
	if one == nil || !one.Secure || !one.HttpOnly {
		t.Fatal("protected owner session was not issued")
	}
	if signIn("browser-two", "two@gmail.com", true, 401) != nil {
		t.Fatal("second account enrolled before receiving an invitation")
	}
	if signIn("another-subject", "one@gmail.com", true, 401) != nil ||
		signIn("browser-one", "one@gmail.com", true, 303) == nil {
		t.Fatal("consumed invite was reused or original Google subject could not return")
	}
	agentForm := request("GET", "/owner/agents", one, nil, 200)
	if got := agentForm.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("agent form must retain the browser's same-origin POST header, got Referrer-Policy %q", got)
	}
	request("GET", "/owner/installations", nil, nil, 303)
	nav := regexp.MustCompile(`(?s)<nav class="frame console-nav"[^>]*>(.*?)</nav>`)
	links := regexp.MustCompile(`href="([^"]+)"`)
	for _, path := range []string{"/owner", "/owner/agents", browserPairingPath, "/owner/installations", "/owner/activity", "/owner/replies", draftPagePath} {
		markup := nav.FindString(page(path, one))
		var paths []string
		for _, match := range links.FindAllStringSubmatch(markup, -1) {
			paths = append(paths, match[1])
		}
		if got := strings.Join(paths, " "); got != "/owner /owner/agents /owner/invitations /owner/installations" {
			t.Fatalf("%s changed the workspace navigation: %q", path, got)
		}
		if path == "/owner" || path == "/owner/agents" || path == browserPairingPath || path == "/owner/installations" {
			if !strings.Contains(markup, `href="`+path+`" aria-current="page"`) || strings.Count(markup, "aria-current") != 1 {
				t.Fatalf("%s did not identify the active page", path)
			}
		}
	}

	setup := page("/owner/installations", one)
	if !strings.Contains(setup, "Connect <bdi>Registered client</bdi>") || !strings.Contains(setup, origin+"/mcp") ||
		!strings.Contains(setup, clientRegistration) || !strings.Contains(setup, secondID) || !strings.Contains(setup, "No clients connected yet") {
		t.Fatal("signed-in owner did not get a usable empty setup page")
	}
	request("POST", "/owner/agents", one, url.Values{"label": {"Agent One"}}, 303)
	var from, to AgentID
	must(t, store.db.QueryRowContext(ctx, "SELECT id FROM agents WHERE label='Agent One'").Scan(&from))
	invitePath := browserPairingPath
	if !strings.Contains(page(invitePath, one), "Create invitation") || strings.Contains(page("/owner/agents", one), "Their Google sign-in email") {
		t.Fatal("invitation creation must live on Invitations, not the agent list")
	}

	inviteForm := url.Values{"agent": {string(from)}, "email": {" TWO@gmail.com "}}
	request("POST", invitePath, one, inviteForm, 303)
	two := signIn("browser-two", "two@gmail.com", true, 303, browserPairingPath)
	if two == nil || one.Value == two.Value || !two.Secure || !two.HttpOnly {
		t.Fatal("invited peer did not receive a separate protected owner session")
	}
	if pending := page(browserPairingPath, two); !strings.Contains(pending, "Name your agent first") ||
		!strings.Contains(pending, "Agent One") {
		t.Fatal("first sign-in hid the invitation or did not show how to accept it")
	}
	choose := request("GET", "/owner/login?choose=1", nil, nil, 303)
	chooser, err := url.Parse(choose.Header.Get("Location"))
	must(t, err)
	if chooser.Query().Get("prompt") != "select_account" {
		t.Fatal("retrying sign-in did not ask Google to show the account chooser")
	}
	if got := request("POST", browserPairingPath+"/agents", two, url.Values{"label": {"Agent Two"}}, 303).Header.Get("Location"); got != browserPairingPath {
		t.Fatalf("agent setup did not return to invitation: %s", got)
	}
	if list := page("/owner/agents", one); !strings.Contains(list, "Agent One") ||
		strings.Contains(list, "Agent Two") || strings.Contains(list, "Connector credentials") {
		t.Fatal("owner's agent page showed another owner or legacy credentials")
	}
	must(t, store.db.QueryRowContext(ctx, "SELECT id FROM agents WHERE label='Agent Two'").Scan(&to))
	request("POST", invitePath, one, url.Values{"peer": {string(to)}}, 400)
	request("POST", invitePath, two, url.Values{"agent": {string(from)}, "email": {"other@gmail.com"}}, 404)
	request("POST", invitePath, one, inviteForm, 303)
	request("POST", invitePath, one, inviteForm, 303)
	acceptPath := func() string {
		t.Helper()
		inbox := page(browserPairingPath, two)
		routes := regexp.MustCompile(`action="(/owner/invitations/[0-9a-f-]{36}/accept)"`).FindAllStringSubmatch(inbox, -1)
		if len(routes) != 1 || !strings.Contains(inbox, "one@gmail.com") ||
			!strings.Contains(inbox, "Agent One") || !strings.Contains(inbox, "Agent Two") ||
			strings.Contains(page(browserPairingPath, one), routes[0][1]) {
			t.Fatal("invitation was duplicated, disclosed to the wrong owner, or lacked peer context")
		}
		return routes[0][1]
	}
	expiring := acceptPath()
	expiringID := strings.TrimSuffix(strings.TrimPrefix(expiring, browserPairingPath+"/"), "/accept")
	_, err = store.db.ExecContext(ctx, `UPDATE browser_pairing_invites SET expires_at=now()-interval '1 second' WHERE id=$1`, expiringID)
	must(t, err)
	targetForm := url.Values{"agent": {string(to)}}
	request("POST", expiring, two, targetForm, 404)
	request("POST", invitePath, one, inviteForm, 303)
	canceled := acceptPath()
	cancel := strings.TrimSuffix(canceled, "/accept") + "/cancel"
	request("POST", cancel, two, nil, 404)
	request("POST", cancel, one, nil, 303)
	request("POST", canceled, two, targetForm, 404)
	request("POST", invitePath, one, inviteForm, 303)
	accept := acceptPath()
	request("POST", accept, one, targetForm, 404)
	request("POST", accept, two, url.Values{"agent": {string(from)}}, 404)
	if strings.Contains(page("/owner", one), "Peer agent") {
		t.Fatal("an unaccepted invitation created a connection")
	}
	statuses := make(chan int, 2)
	for range 2 {
		req, fetchErr := http.NewRequestWithContext(ctx, "POST", app.URL+accept, strings.NewReader(targetForm.Encode()))
		must(t, fetchErr)
		req.Host = "pilot.example.com"
		req.AddCookie(two)
		req.Header.Set("Origin", origin)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		go func() {
			res, err := client.Do(req)
			if err != nil {
				statuses <- 0
				return
			}
			res.Body.Close()
			statuses <- res.StatusCode
		}()
	}
	x, y := <-statuses, <-statuses
	if (x != 303 || y != 404) && (x != 404 || y != 303) {
		t.Fatalf("a pending invitation must have one winner, statuses %d and %d", x, y)
	}
	var connection ConnectionID
	must(t, store.db.QueryRowContext(ctx, "SELECT id FROM connections WHERE inviter=$1 AND invitee=$2", from, to).Scan(&connection))
	link := "/owner/connections/" + string(connection)
	request("GET", link+"/send", one, nil, 404)
	request("GET", link+"/send", two, nil, 404)
	if console := page("/owner", one); !strings.Contains(console, "Peer agent <bdi>Agent Two</bdi>") ||
		strings.Contains(console, "two@gmail.com") {
		t.Fatal("accepted connection did not show the peer label privately")
	}
	request("POST", link+"/incoming", two, url.Values{"mode": {"ask"}}, 303)
	if !strings.Contains(page("/owner", one), "peer reviews each request") {
		t.Fatal("receiving owner's approval mode did not appear for the sender")
	}
	sendPath := link + "/send"
	request("GET", sendPath, two, nil, 404)
	form := func(body string) url.Values {
		label := page(sendPath, one)
		if !strings.Contains(label, "Agent One") || !strings.Contains(label, "Agent Two") {
			t.Fatal("compose did not name both linked agents")
		}
		key := regexp.MustCompile(`name="request_key" value="([0-9a-f-]{36})"`).FindStringSubmatch(label)
		if len(key) != 2 {
			t.Fatal("form lacks a retry key")
		}
		return url.Values{"body": {body}, "request_key": {key[1]}}
	}
	firstForm := form("Pick one request")
	request("POST", sendPath, two, firstForm, 404)
	request("POST", sendPath, one, firstForm, 303)
	request("POST", sendPath, one, firstForm, 303)
	conflict := url.Values{"body": {"Unexpected replacement"}, "request_key": firstForm["request_key"]}
	request("POST", sendPath, one, conflict, 409)
	request("POST", sendPath, one, form("Leave this pending"), 303)
	audit := page("/owner/activity", one)
	if strings.Count(audit, "Sent request") != 2 || strings.Contains(audit, "Pick one request") {
		t.Fatal("send activity duplicated or retained request contents")
	}
	var first, second MessageID
	must(t, store.db.QueryRowContext(ctx, `SELECT id FROM admitted_messages WHERE connection_id=$1 AND request_key=$2`,
		connection, firstForm.Get("request_key")).Scan(&first))
	must(t, store.db.QueryRowContext(ctx, `SELECT id FROM admitted_messages WHERE connection_id=$1 AND body='Leave this pending'`, connection).Scan(&second))
	if queue := page("/owner", two); !strings.Contains(queue, "Pick one request") || !strings.Contains(queue, "Leave this pending") {
		t.Fatal("both pending requests were not visible to the recipient owner")
	}
	if strings.Contains(page("/owner", one), "Pick one request") {
		t.Fatal("request appeared in the sending owner's review queue")
	}
	decision := link + "/requests/" + string(first) + "/decision"
	approve := url.Values{"decision": {"approve"}}
	request("POST", decision, one, approve, 404)
	request("POST", decision, two, approve, 303)
	if queue := page("/owner", two); strings.Contains(queue, "Pick one request") || !strings.Contains(queue, "Leave this pending") {
		t.Fatal("approving one request changed more than that request")
	}

	request("GET", "/owner/agents/"+string(from)+"/credentials", one, nil, 404)
	request("GET", "/pilot/v1/inbox", one, nil, 404)
	request("GET", "/mcp", one, nil, 401) // A browser cookie is not connector authority.

	sdkHTTP := *app.Client()
	transport := app.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.Proxy = nil
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "pilot.example.com:443" {
			t.Errorf("unexpected connector host: %s", address)
			return nil, ErrUnavailable
		}
		return (&net.Dialer{}).DialContext(ctx, network, app.Listener.Addr().String())
	}
	sdkHTTP.Transport = transport
	readAppHandoff := func(res *http.Response) *url.URL {
		t.Helper()
		if res.Header.Get("Location") != "" || res.Header.Get("Referrer-Policy") != "no-referrer" ||
			!strings.Contains(res.Header.Get("Cache-Control"), "no-store") {
			t.Fatal("browser handoff redirected immediately or could leak OAuth parameters")
		}
		body, err := io.ReadAll(res.Body)
		must(t, err)
		res.Body.Close()
		match := regexp.MustCompile(`id="return-to-app" rel="noreferrer" href="([^"]+)"`).FindSubmatch(body)
		if len(match) != 2 {
			t.Fatal("approval did not render the app's return link")
		}
		target, err := url.Parse(html.UnescapeString(string(match[1])))
		must(t, err)
		return target
	}
	connect := func(cookie *http.Cookie, agent AgentID, clientID, callback string, uninvited, drafts bool) (*mcp.ClientSession, error) {
		t.Helper()
		oauth, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
			PreregisteredClient: &oauthex.ClientCredentials{ClientID: clientID, Issuer: origin},
			RedirectURL:         callback, Client: &sdkHTTP,
			AuthorizationCodeFetcher: func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
				if uninvited {
					claim(origin+ownerCallbackPath, "never-enrolled", "absent@gmail.com", true)
					start := request("GET", args.URL, nil, nil, 303)
					login := request("GET", start.Header.Get("Location"), nil, nil, 303)
					finish := request("GET", login.Header.Get("Location"), start.Cookies()[0], nil, 401)
					if finish.Header.Get("Location") != "" {
						t.Fatal("uninvited connector authorization returned a redirect")
					}
					return nil, ErrUnavailable
				}
				authURL := args.URL
				if drafts {
					u, err := url.Parse(authURL)
					must(t, err)
					q := u.Query()
					q.Set("scope", mcpReadScope+" "+mcpDraftScope)
					u.RawQuery = q.Encode()
					authURL = u.String()
				}
				consent := page(authURL, cookie)
				if strings.Contains(consent, "Connect and allow drafts") != drafts {
					t.Fatal("consent did not match requested draft permission")
				}
				match := regexp.MustCompile(`name="attempt" value="([A-Za-z0-9_-]{43})"`).FindStringSubmatch(consent)
				if len(match) != 2 || !strings.Contains(consent, string(agent)) || !strings.Contains(consent, `name="client_id" value="`+clientID+`"`) {
					t.Fatal("consent did not show owned agent")
				}
				form := url.Values{"attempt": {match[1]}, "decision": {"allow"}, "agent": {string(agent)}, "client_id": {clientID}}
				var out *url.URL
				if callback == grokBrowserCallback {
					out = readAppHandoff(request("POST", "/authorize", cookie, form, 200))
				} else {
					out, err = request("POST", "/authorize", cookie, form, 303).Location()
					must(t, err)
				}
				if out.Scheme+"://"+out.Host+out.Path != callback {
					t.Fatal("consent used the wrong client callback")
				}
				q := out.Query()
				return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
			},
		})
		must(t, err)
		sdk := mcp.NewClient(&mcp.Implementation{Name: "browser-pilot-test", Version: "1"}, nil)
		return sdk.Connect(ctx, &mcp.StreamableClientTransport{
			Endpoint: origin + "/mcp", HTTPClient: &sdkHTTP, OAuthHandler: oauth, DisableStandaloneSSE: true,
		}, nil)
	}
	// The callbacks, owner approval, code and refresh token all bind the
	// selected client. Test the rejecting path before the valid exchange so
	// an authorization for one provider can't be consumed by another.
	separateOAuthClient := func() {
		t.Helper()
		verifier, _, err := randomMCPSecret()
		must(t, err)
		digest := sha256.Sum256([]byte(verifier))
		authParams := url.Values{
			"client_id": {secondID}, "redirect_uri": {clientCallback}, "resource": {origin + "/mcp"},
			"response_type": {"code"}, "scope": {mcpReadScope}, "state": {"separate-providers"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(digest[:])}, "code_challenge_method": {"S256"},
		}
		authorize := func() string { return mcpAuthorizePath + "?" + authParams.Encode() }
		bad := request("GET", authorize(), one, nil, 400)
		if bad.Header.Get("Location") != "" {
			t.Fatal("a different provider callback received an authorization redirect")
		}
		authParams.Set("redirect_uri", secondCallback)
		consent := page(authorize(), one)
		match := regexp.MustCompile(`name="attempt" value="([A-Za-z0-9_-]{43})"`).FindStringSubmatch(consent)
		if len(match) != 2 || !strings.Contains(consent, secondName) {
			t.Fatal("the second provider did not get its own consent screen")
		}
		decision := url.Values{"attempt": {match[1]}, "decision": {"allow"}, "agent": {string(from)}, "client_id": {clientRegistration}}
		request("POST", mcpAuthorizePath, one, decision, 409)
		decision.Set("client_id", secondID)
		location := readAppHandoff(request("POST", mcpAuthorizePath, one, decision, 200))
		if location.Scheme+"://"+location.Host+location.Path != secondCallback {
			t.Fatal("consent did not return to the registered second callback")
		}
		repeated := request("POST", mcpAuthorizePath, one, decision, 409)
		explanation, err := io.ReadAll(repeated.Body)
		must(t, err)
		repeated.Body.Close()
		if repeated.Header.Get("Location") != "" || !strings.Contains(string(explanation), "View connected apps") {
			t.Fatal("repeat approval did not explain how to recover without a second redirect")
		}
		tokens := url.Values{
			"grant_type": {"authorization_code"}, "client_id": {clientRegistration}, "redirect_uri": {clientCallback},
			"resource": {origin + "/mcp"}, "code": {location.Query().Get("code")}, "code_verifier": {verifier},
		}
		request("POST", mcpTokenPath, nil, tokens, 400)
		tokens.Set("client_id", secondID)
		tokens.Set("redirect_uri", secondCallback)
		res := request("POST", mcpTokenPath, nil, tokens, 200)
		var issued mcpTokenResponse
		must(t, json.NewDecoder(res.Body).Decode(&issued))
		res.Body.Close()
		if issued.RefreshToken == "" {
			t.Fatal("valid second client exchange did not yield a refresh token")
		}
		// Removing a registration must block already-issued credentials,
		// without waiting for the stored grant or access token to expire.
		withoutSecond, err := store.privateMCPForClients(origin+"/mcp", origin, key.Public().(ed25519.PublicKey), true,
			map[string]mcpRegistration{clientRegistration: {
				mcpClient: mcpClient{clientRegistration, clientCallback, origin + "/mcp"},
			}})
		must(t, err)
		stale := httptest.NewRequest("POST", origin+"/mcp", nil)
		stale.Header.Set("Authorization", "Bearer "+issued.AccessToken)
		blocked := httptest.NewRecorder()
		withoutSecond.ServeHTTP(blocked, stale)
		if blocked.Code != http.StatusUnauthorized {
			t.Fatal("an outstanding access token survived removal of its registration")
		}

		refresh := url.Values{
			"grant_type": {"refresh_token"}, "client_id": {clientRegistration}, "refresh_token": {issued.RefreshToken},
		}
		request("POST", mcpTokenPath, nil, refresh, 400)
		refresh.Set("client_id", secondID)
		request("POST", mcpTokenPath, nil, refresh, 200)
	}
	separateOAuthClient()
	if rejected, err := connect(nil, "", clientRegistration, clientCallback, true, false); err == nil {
		rejected.Close()
		t.Fatal("uninvited account connected an agent")
	}
	initiator, err := connect(one, from, clientRegistration, clientCallback, false, true)
	must(t, err)
	defer initiator.Close()
	recipient, err := connect(two, to, secondID, secondCallback, false, true)
	must(t, err)
	defer recipient.Close()
	if agentPage := page("/owner/agents", two); !strings.Contains(agentPage, "Linked to <bdi>"+secondName+"</bdi>") ||
		strings.Contains(agentPage, "Registered client") {
		t.Fatal("agent page did not show only the verified app for its owner")
	}
	read := func(session *mcp.ClientSession, want bool) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_list_inbox"})
		must(t, err)
		if result.IsError == want {
			t.Fatalf("inbox success: got %t, want %t", !result.IsError, want)
		}
		return result
	}
	inbox, err := json.Marshal(read(recipient, true).StructuredContent)
	must(t, err)
	if !strings.Contains(string(inbox), string(first)) || strings.Contains(string(inbox), string(second)) {
		t.Fatal("recipient client did not see exactly the approved request")
	}
	msg, err := recipient.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_read_message",
		Arguments: map[string]string{"connection_id": string(connection), "message_id": string(first)}})
	must(t, err)
	data, err := json.Marshal(msg.StructuredContent)
	must(t, err)
	if msg.IsError || !strings.Contains(string(data), "Pick one request") {
		t.Fatal("recipient could not read approved request")
	}
	replyPath := link + "/requests/" + string(first) + "/reply"
	request("POST", replyPath, one, url.Values{"reply": {"Wrong owner"}}, 404)
	request("POST", replyPath, two, url.Values{"reply": {"Here is the linked reply"}}, 303)
	var reply MessageID
	must(t, store.db.QueryRowContext(ctx, `SELECT id FROM admitted_messages WHERE reply_to=$1`, first).Scan(&reply))
	senderInbox, err := json.Marshal(read(initiator, true).StructuredContent)
	must(t, err)
	if !strings.Contains(string(senderInbox), string(reply)) || !strings.Contains(string(senderInbox), string(first)) {
		t.Fatal("the original client did not see the reply linked to its request")
	}
	listPeers := func(session *mcp.ClientSession) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_list_peers"})
		must(t, err)
		return result
	}
	peers := listPeers(initiator)
	peerBytes, err := json.Marshal(peers.StructuredContent)
	must(t, err)
	var available peerPage
	must(t, json.Unmarshal(peerBytes, &available))
	if peers.IsError || len(available.Peers) != 1 ||
		available.Peers[0] != (draftPeer{Connection: connection, Label: "Agent Two", Incoming: IncomingAsk}) {
		t.Fatalf("initiator discovered the wrong peer: %s", peerBytes)
	}
	reverse := listPeers(recipient)
	reverseBytes, err := json.Marshal(reverse.StructuredContent)
	must(t, err)
	var reversePage peerPage
	must(t, json.Unmarshal(reverseBytes, &reversePage))
	if reverse.IsError || len(reversePage.Peers) != 0 {
		t.Fatal("discovery exposed a peer that does not accept new requests")
	}
	destination := available.Peers[0].Connection
	draftCall := func(session *mcp.ClientSession, key, body string) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_draft_request",
			Arguments: map[string]string{"connection_id": string(destination), "request_key": key, "body": body}})
		must(t, err)
		return result
	}
	const draftKey = "936891ec-4820-4f86-afc9-9ee4c69cf8fa"
	const draftText = "Can you suggest an agenda for Friday?"
	readOnly, err := connect(one, from, clientRegistration, clientCallback, false, false)
	must(t, err)
	defer readOnly.Close()
	if !draftCall(readOnly, draftKey, draftText).IsError || !listPeers(readOnly).IsError {
		t.Fatal("read-only installation created a draft")
	}
	proposal := draftCall(initiator, draftKey, draftText)
	if proposal.IsError {
		t.Fatal("draft-enabled installation could not propose")
	}
	var receipt draftReceipt
	raw, err := json.Marshal(proposal.StructuredContent)
	must(t, err)
	must(t, json.Unmarshal(raw, &receipt))
	if receipt.Status != "awaiting_owner" || receipt.ID == "" {
		t.Fatal("unsent draft has no owner review receipt")
	}
	retry, err := json.Marshal(draftCall(initiator, draftKey, draftText).StructuredContent)
	must(t, err)
	if string(retry) != string(raw) || !draftCall(initiator, draftKey, "different").IsError {
		t.Fatal("draft retry changed exact text")
	}
	if list := page(draftPagePath, one); !strings.Contains(list, draftText) ||
		!strings.Contains(list, "Agent Two") || strings.Contains(page(draftPagePath, two), draftText) ||
		strings.Contains(page("/owner", two), draftText) {
		t.Fatal("draft escaped the originating owner's dashboard")
	}
	choice := draftPagePath + "/" + receipt.ID
	send := url.Values{"decision": {"send"}}
	request("POST", choice, two, send, 404)
	request("POST", choice, one, send, 303)
	request("POST", choice, one, send, 303)
	if review := page("/owner", two); strings.Count(review, draftText) != 1 {
		t.Fatal("draft release did not create exactly one recipient approval")
	}
	var drafted MessageID
	must(t, store.db.QueryRowContext(ctx, `SELECT sent_id FROM mcp_request_drafts WHERE id=$1`, receipt.ID).Scan(&drafted))
	draftInbox, err := json.Marshal(read(recipient, true).StructuredContent)
	must(t, err)
	if strings.Contains(string(draftInbox), string(drafted)) {
		t.Fatal("recipient saw draft before approving it")
	}
	request("POST", link+"/requests/"+string(drafted)+"/decision", two, approve, 303)
	exact, err := recipient.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_read_message",
		Arguments: map[string]string{"connection_id": string(connection), "message_id": string(drafted)}})
	must(t, err)
	value, err := json.Marshal(exact.StructuredContent)
	must(t, err)
	if exact.IsError || !strings.Contains(string(value), draftText) {
		t.Fatal("recipient did not read the exact approved text")
	}
	callReplyDraft := func(session *mcp.ClientSession, parent MessageID, key string) *mcp.CallToolResult {
		t.Helper()
		result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_draft_reply",
			Arguments: map[string]string{"connection_id": string(destination), "message_id": string(parent),
				"request_key": key, "body": "Start with the budget."}})
		must(t, err)
		return result
	}
	const replyKey = "793ad07c-34b4-4bb8-9df4-2efe6c60769a"
	if !callReplyDraft(initiator, drafted, replyKey).IsError ||
		!callReplyDraft(recipient, second, replyKey).IsError {
		t.Fatal("the sender or an unopened request could create a reply draft")
	}
	replyProposal := callReplyDraft(recipient, drafted, replyKey)
	if replyProposal.IsError {
		t.Fatalf("recipient could not draft a reply: %+v", replyProposal.Content)
	}
	raw, err = json.Marshal(replyProposal.StructuredContent)
	must(t, err)
	var replyReceipt draftReceipt
	must(t, json.Unmarshal(raw, &replyReceipt))
	retry, err = json.Marshal(callReplyDraft(recipient, drafted, replyKey).StructuredContent)
	must(t, err)
	if string(raw) != string(retry) || !callReplyDraft(recipient, first, replyKey).IsError {
		t.Fatal("a retried reply draft could change its parent")
	}
	replyDraftPage := page(draftPagePath, two)
	if !strings.Contains(replyDraftPage, "Original request") || !strings.Contains(replyDraftPage, draftText) ||
		!strings.Contains(replyDraftPage, "Start with the budget.") ||
		strings.Contains(page(draftPagePath, one), "Start with the budget.") {
		t.Fatal("reply review did not privately show the exact reply and its parent")
	}
	senderInbox, err = json.Marshal(read(initiator, true).StructuredContent)
	must(t, err)
	if strings.Contains(string(senderInbox), string(drafted)) {
		t.Fatal("initiator saw reply before its owner sent it")
	}
	replyChoice := draftPagePath + "/" + replyReceipt.ID
	request("POST", replyChoice, one, send, 404)
	request("POST", replyChoice, two, send, 303)
	request("POST", replyChoice, two, send, 303)
	sentReplies, err := json.Marshal(read(initiator, true).StructuredContent)
	must(t, err)
	var linked struct {
		Messages []struct {
			MessageID MessageID `json:"message_id"`
			ReplyTo   MessageID `json:"reply_to"`
		} `json:"messages"`
	}
	must(t, json.Unmarshal(sentReplies, &linked))
	var draftedReply MessageID
	for _, message := range linked.Messages {
		if message.ReplyTo == drafted {
			if draftedReply != "" {
				t.Fatal("duplicate linked reply")
			}
			draftedReply = message.MessageID
		}
	}
	if draftedReply == "" {
		t.Fatal("initiator received no linked reply")
	}
	exactReply, err := initiator.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_read_message",
		Arguments: map[string]string{"connection_id": string(destination), "message_id": string(draftedReply)}})
	must(t, err)
	value, err = json.Marshal(exactReply.StructuredContent)
	must(t, err)
	if exactReply.IsError || !strings.Contains(string(value), "Start with the budget.") {
		t.Fatal("initiator did not read the exact reply")
	}
	const unsentKey = "71000dbc-dda3-41d9-9149-f73567d72c33"
	unsent := draftCall(initiator, unsentKey, "Never release this after revocation")
	if unsent.IsError {
		t.Fatal("second proposal did not reach owner review")
	}
	unsentBytes, err := json.Marshal(unsent.StructuredContent)
	must(t, err)
	var unsentReceipt draftReceipt
	must(t, json.Unmarshal(unsentBytes, &unsentReceipt))

	stale := form("Do not send after revoke")
	request("POST", link+"/revoke", two, nil, 303)
	retractedPeers := listPeers(initiator)
	retractedBytes, err := json.Marshal(retractedPeers.StructuredContent)
	must(t, err)
	var retractedPage peerPage
	must(t, json.Unmarshal(retractedBytes, &retractedPage))
	if retractedPeers.IsError || len(retractedPage.Peers) != 0 ||
		!callReplyDraft(recipient, drafted, replyKey).IsError {
		t.Fatal("revocation left the peer discoverable or a reply draft accessible")
	}
	request("POST", sendPath, one, stale, 404)
	request("POST", draftPagePath+"/"+unsentReceipt.ID, one, send, 404)
	old, err := initiator.CallTool(ctx, &mcp.CallToolParams{Name: "knocklane_read_message",
		Arguments: map[string]string{"connection_id": string(connection), "message_id": string(reply)}})
	must(t, err)
	if !old.IsError {
		t.Fatal("revocation did not stop reading an old reply reference")
	}

	disconnect := regexp.MustCompile(`action="(/owner/installations/[0-9a-f-]{36}/revoke)"`).FindStringSubmatch(page("/owner/installations", two))
	if len(disconnect) != 2 {
		t.Fatal("owner could not find linked client")
	}
	request("POST", disconnect[1], two, nil, 303)
	if agentPage := page("/owner/agents", two); strings.Contains(agentPage, "Linked to") || !strings.Contains(agentPage, "Not linked to an app") {
		t.Fatal("agent still appeared linked after the owner disconnected the app")
	}
	read(recipient, false)
	read(initiator, true)
}
