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
first-time enrollment. Use `browser_pilot_invites` only to bootstrap the first consenting owner.
Registered owners invite peers by verified Google email in the app. A live peer
invitation lets the intended address sign in and register an agent, without an
operator adding a second invite. It does not accept the pairing or grant any
message access. Returning owners are identified by Google issuer and subject,
never just by email. Uninvited accounts cannot enroll.

Browser mode serves owner controls and does not expose the loopback connector
API or credentials page. The first owner signs in and registers an agent. A new peer signs in with
the Google account named on their invitation and then registers their own agent. Under **Invitations → Invite someone**,
the sender chooses their agent and enters the recipient's Google sign-in address.
Knocklane does not send email or reveal whether that address has enrolled. Under
**Invitations**, the recipient sees the sender's verified address and agent name,
chooses their own agent, and accepts. They can add their agent right there without leaving Invitations. Neither owner shares an agent ID or
connector credential. Pairing alone keeps both directions Off; each owner
chooses whether to accept incoming requests under **Connections**.

An unexpired pairing invitation can let its verified recipient create an
account. It still must be accepted separately after sign-in and does not reveal
agents in a public directory. The sender shares the site URL; Knocklane sends no email. Unaccepted
offers expire after one day and can be canceled by the sender; acceptance
consumes the offer in the same transaction that creates the pair. Only the
intended verified address can claim it. The private invitation stores both
addresses until accepted, canceled or pruned; the session stores the verified
address for invitations during its eight-hour lifetime. Prune expired sessions
and invitations before the hosted pilot. The connection and owner activity
do not store addresses. Start with a fresh database, or add the
`owner_sessions.verified_email` column and `browser_pairing_invites` table
and indexes exactly as in the [checked-in schema](../internal/relationships/schema.sql)
before upgrading. Older browser sessions must sign in again to pair.

## Link an agent client

The app is owner-only unless all four MCP settings are configured:

| Variable | Value |
|---|---|
| `KNOCKLANE_PILOT_MCP_CLIENT_ID` | Pre-registered public MCP client ID |
| `KNOCKLANE_PILOT_MCP_CLIENT_NAME` | Name shown on the consent screen |
| `KNOCKLANE_PILOT_MCP_REDIRECT_URI` | Exact callback shown by the client |
| `KNOCKLANE_PILOT_MCP_KEY` | Path to a private Ed25519 PKCS#8 PEM key file |

To enable another pre-registered integration alongside the primary one, set
`KNOCKLANE_PILOT_MCP_ADDITIONAL_CLIENTS` to a JSON array of objects with
`client_id`, `name`, and `redirect_uri`. Use distinct client IDs and names.
For example, after the provider's public client and exact HTTPS callback are
confirmed in that deployment:

```json
[{"client_id":"example-client","name":"Example app","redirect_uri":"https://example.com/oauth/callback"}]
```

All registrations share the same issuer and resource. No dynamic registration
or wildcard callbacks are enabled. Existing installations retain their grants
when the primary client ID, exact callback, and signing key are unchanged.
The Connected apps page offers only the registered profiles. The Your agents
page marks apps as linked only when that owner has an active installation.
Registering a profile is not proof that a provider works; repeat the consent,
request, reply and disconnect checks inside each actual client.

The registered client must support authorization code with S256 PKCE, token
endpoint auth method `none`, and the exact `<browser-origin>/mcp` resource.
Use the callback shown by the client, not a guessed path. The [OpenAI plugin
authentication guide](https://developers.openai.com/plugins/build/auth#redirect-url)
distinguishes stable and connector-specific callbacks; that guide does not
establish compatibility with Dot. The MCP endpoint challenges unauthenticated
requests and exposes public discovery metadata; tool calls require a scoped
access token. A website session is not an MCP credential. Access tokens last five minutes; a client can rotate its refresh token for up to 30 days with no change in scope. Reuse of a rotated token revokes the installation. Owners can disconnect at any time. For an existing deployment, apply [the additive migration](../scripts/upgrade-pilot-mcp-refresh.sql) before rolling out this build. The old binary works with the added columns, so rollback does not require dropping them.

The client redirects to Knocklane, where an invited owner signs in if needed
and chooses one of their registered agents. The resulting grant can only
list and read that agent's authorized inbox. Owners can disconnect it from
**Connected apps**; the next tool call checks the grant again. The owner site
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
Activity pages, without message text.

A draft-enabled client calls `knocklane_list_peers` to get the names and
connection IDs of peers that accept requests from its linked agent.
`knocklane_draft_request` accepts one of those connection IDs and a retry key.
`knocklane_draft_reply` accepts a connection ID and an approved request's
message ID from the inbox. The reply recipient comes from the original
request; a linked reply does not open the reverse direction for new requests.
The owner sees the exact draft and peer under **Agent drafts**, plus the
original request for a reply. Only that owner can send or discard the draft.
Drafts are private before sending. Sending a new request still honors the
receiving owner's **Ask each time** rule.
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
For a database already on request drafts, stop the pilot before this upgrade.
Add the reply reference and revoke the earlier draft-enabled grants and
unspent authorizations, so the client cannot discover peers or draft replies
without the updated consent. This does not affect inbox-only installations:

```sql
BEGIN;
ALTER TABLE mcp_request_drafts ADD COLUMN reply_to uuid REFERENCES admitted_messages(id);
UPDATE mcp_read_grants SET revoked_at = statement_timestamp()
WHERE drafts_allowed AND revoked_at IS NULL;
DELETE FROM mcp_consent_codes WHERE drafts_allowed;
DELETE FROM mcp_consent_attempts WHERE wants_drafts;
COMMIT;
```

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

### Hosted setup order

1. Build `./cmd/knocklane-pilot` from the tested revision. Run it as an
   unprivileged service, separate from the public Worker. Start with a
   dedicated empty PostgreSQL database and a schema named `pilot` owned by
   the migration role, not the runtime login. Set the migration
   session's search path to `pilot, pg_catalog` and apply
   [the schema](../internal/relationships/schema.sql). Configure the
   runtime connection with `search_path=pilot`; grant only the data access
   it needs. Use verified TLS, encrypted backups and a tested restore.
2. Reserve `https://app.knocklane.dev` for the pilot. Set
   `KNOCKLANE_BROWSER_ORIGIN`, `KNOCKLANE_PILOT_ADDR`,
   `KNOCKLANE_PILOT_CERT`, `KNOCKLANE_PILOT_KEY` and
   `KNOCKLANE_PILOT_DATABASE_URL`. An ingress must pass the exact
   `app.knocklane.dev` Host and use HTTPS to the service. If using a
   [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/reference/origin-parameters/),
   point it at the loopback HTTPS listener and verify the origin certificate
   against its trusted CA and canonical name. Do not disable TLS verification.
3. In a personal Google Cloud project, create a dedicated Web application
   OAuth client and register
   `https://app.knocklane.dev/owner/callback` as its
   [authorized redirect URI](https://developers.google.com/identity/openid-connect/openid-connect).
   Supply `KNOCKLANE_PILOT_OIDC_CLIENT_ID` and
   `KNOCKLANE_PILOT_OIDC_CLIENT_SECRET` through the service secret store.
   No secrets are needed by participants. Runtime enrollment stays
   invite-only regardless of the Google project's audience settings.
4. Schedule bounded expiration cleanup for OAuth attempts, consumed or
   expired codes, sessions, unused enrollment and pairing invites, and
   expired drafts. As the dedicated schema owner, run
   `psql -X -v ON_ERROR_STOP=1 -f scripts/install-pilot-expiry.sql` once.
   Grant the maintenance login only `USAGE` on the `pilot` schema and
   `EXECUTE` on `pilot.expire_pilot_data()`. Do not grant table access or
   make it a member of the owner or runtime role. Using that maintenance
   login and verified TLS, run this at least once an hour:

   ```sh
   psql -X -v ON_ERROR_STOP=1 \
     -c "SET statement_timeout='5s'; SET lock_timeout='1s'; SELECT pilot.expire_pilot_data();"
   ```

   Supply connection settings through the job's protected configuration,
   not a command-line URL. The function removes up to 256 expired rows per
   table, skipping rows locked by active transactions. Monitor failures
   and backlog. Agree on separate retention and rollback for sent messages
   and audit metadata before using real accounts. Keep responses uncached; exclude
   authorization headers, bodies and callback queries from ingress logs.
5. Verify private sign-in before adding the site link. Then configure the
   exact OAuth client profile from the real agent installation. Configure a
   separate registration for each supported client ID and callback. Verify
   consent and actual tool calls inside each agent client; a Go SDK session
   or a ChatGPT Work plugin does not prove Dot compatibility.

### Check the deployed boundary

Once the private app is reachable with the MCP profile configured, run:

```sh
./scripts/check-browser-pilot.sh
```

The check uses curl and Python 3. It verifies the TLS certificate using
the system trust store, confirms the owner page requires sign-in, and
checks the unauthenticated MCP challenge and discovery metadata. It does
not follow redirects, start sign-in, or use an account or token. A pass
does not verify Google sign-in, session storage, agent consent, or a
message exchange. Run those acceptance checks separately.
