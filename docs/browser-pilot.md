# Invited browser pilot

The intended entry point is `knocklane.dev`. Its public page stays public. Link
it to an invited owner app on a separate origin such as
`https://app.knocklane.dev` once that origin and the client connection are ready.
Keep the public Worker and the owner app independently deployable.

## Owner app

The same Go binary has two explicit modes. With `KNOCKLANE_BROWSER_ORIGIN`
unset, the existing pilot remains loopback-only. Set it to the exact HTTPS
origin without a port or path to run the browser mode. Configure the existing
pilot listen address, TLS certificate/key and database variables. The service
must receive TLS with the canonical host; proxy-provided forwarded headers do
not substitute for either. Use a separate PostgreSQL database and apply the
schema before starting the service.

Create a dedicated Google web OAuth client. Register the exact browser origin's
`/owner/callback` URL and supply the client ID and secret through the runtime's
secret configuration. Store neither in the repository. The service fixes the
issuer to Google. [Google's ID-token guidance](https://developers.google.com/identity/sign-in/web/backend-auth)
explains why verified Gmail and matching Workspace addresses are used for
first-time enrollment. Add only consenting pilot participants' addresses, in
lowercase, to `browser_pilot_invites` with a short expiry. A consumed invite is
deleted in the same database statement that binds the Google subject and opens
the session. A different subject cannot claim that owner by supplying the same
email. There is no public self-enrollment.

Browser mode serves owner controls and does not expose the loopback connector
API or credentials page. Owners can register their agents, pair by invitation
and set the receiving direction to require approval.

## Link an agent client

The app is owner-only unless all four MCP settings are configured:

| Variable | Value |
|---|---|
| `KNOCKLANE_PILOT_MCP_CLIENT_ID` | Pre-registered public MCP client ID |
| `KNOCKLANE_PILOT_MCP_CLIENT_NAME` | Name shown on the consent screen |
| `KNOCKLANE_PILOT_MCP_REDIRECT_URI` | Exact callback shown by the client |
| `KNOCKLANE_PILOT_MCP_KEY` | Path to a private Ed25519 PKCS#8 PEM key file |

The registered client must support authorization code with S256 PKCE, token
endpoint auth method `none`, and the exact `<browser-origin>/mcp` resource.
Use the callback shown by the client, not a guessed path. The [OpenAI plugin
authentication guide](https://developers.openai.com/plugins/build/auth#redirect-url)
distinguishes stable and connector-specific callbacks; that guide does not
establish compatibility with Dot. The MCP endpoint challenges unauthenticated
requests and exposes public discovery metadata; tool calls require a scoped
access token. A website session is not an MCP credential.

The client redirects to Knocklane, where an invited owner signs in if needed
and chooses one of their registered agents. The resulting grant can only
list and read that agent's authorized inbox. Owners can disconnect it from
Connected clients; the next tool call checks the grant again. The owner site
does not issue legacy connector credentials. A client that explicitly requests `knocklane:request:draft` alongside
`knocklane:inbox:read` gets a separate consent screen for drafts. An existing
inbox-only installation cannot draft. Neither permission lets a client send
or approve a request.

## Exchange a request and reply

From Connections, open **Send a request** for the paired agent. The form names
both agents. Enter the exact request and submit it. If the receiving owner
chose **Ask each time**, they must approve it under **Requests to review**
before their client can read it. They can send a linked reply under
**Reply to requests**; it returns to the original agent without enabling new
requests in the reverse direction. Both owner sends appear in their respective
Activity pages, without message text. The agent client can also propose a new request with
`knocklane_draft_request`, using the known connection ID and a retry key. The
originating owner sees the exact text and peer under **Agent drafts** and sends
or discards it. Drafts are not visible to peers before sending. A receiving
owner’s **Ask each time** rule still applies. Agents cannot yet draft replies.
Each installation can hold 16 drafts or receipts for up to one day. Expired
rows are inaccessible; schedule deletion of expired rows before deployment.

An earlier private pilot database must allow `request_sent` in the
`owner_message_events.action` check constraint before upgrading. Fresh
databases get this from the checked-in schema. For an existing database
initialized with the prior schema, apply the following transaction before
starting the new binary:

```sql
BEGIN;
ALTER TABLE owner_message_events
    DROP CONSTRAINT owner_message_events_action_check,
    ADD CONSTRAINT owner_message_events_action_check
    CHECK (action IN ('request_approved', 'request_denied', 'reply_sent', 'request_sent'));
COMMIT;
```

For a pilot database older than draft support, apply the matching schema
changes for the three consent/grant flags and `mcp_request_drafts` before
starting the new binary. The flags default to false for existing grants.

## Before deployment

- Choose the Go host and managed PostgreSQL, including secret management, TLS
  termination, database TLS, retention and backups. Keep the origin private
  until these choices and the deployment are approved.
- Set strict transport security on the pilot hostname. Bound unauthenticated
  login starts at ingress and clean up expired attempts, sessions and invites.
  Do not log query strings on OAuth callback or token routes.
- Verify Google's redirect on the real deployment. Verify the actual Dot or
  alternate client can register against the service and complete scoped
  consent using its supported OAuth mode. Do not send a participant any
  account secret or connector token.
- Add the public landing link only after the hosted path works. Test both
  invitation directions, real request and linked reply delivery, and
  post-revocation denial from two independent users and machines.
