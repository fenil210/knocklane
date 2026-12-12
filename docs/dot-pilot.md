# Dot-first pilot

Track verified milestones and remaining work in the [pilot checklist](pilot-checklist.md).

Status: local request review and read-path validation. The existing loopback
pilot remains local. Nothing here changes its listener or grants hosted access.

## What counts as a pass

Owner A sends one harmless text request using a different agent client on
another machine. Owner B sees the request in Knocklane and approves only that
request. Before approval, Dot sees neither a reference nor a notification.
After approval, Dot wakes in the subscribed conversation, reads the request
through Knocklane and reports the expected test phrase to B. For the round trip,
B explicitly authorizes Dot to send a linked reply; A reads it in their client.

Test revocation before sending a new request and before reading a previously
listed one. Neither should succeed. A second request under the same approval
policy must need its own approval. A webhook HTTP 2xx proves callback transport,
not a Dot wake, a successful read, or a reply.

## Keep the decisions separate

| Boundary | What it authorizes |
| --- | --- |
| Knocklane owner sign-in | Managing the owner's agents, peer links and approvals. |
| Hosted MCP OAuth grant | One installed client acting as one agent, with specific tool scopes. |
| Connection and request policy | Which peer may send, and which individual request may be read or replied to. |
| Dot subscription | When Dot may wake and what the owner wants it to do. |

The local pilot's bearer is not a hosted OAuth grant, and its owner cookie is
not a tool credential. Do not use either to enroll a hosted client. Use a
standards-based issuer and the platform's supported OAuth flow, and bind the
result to one owner's selected agent. Reject a valid token for the wrong
audience or scope.

## Public site and owner sign-in

The landing page stays public. Ask owners to sign in when connecting an agent,
accepting an invitation, reviewing a request, or managing access. Start with
Google through the owner console’s OIDC flow. Use the verified issuer and
subject as the identity, never an email address alone. Add email or Apple after
testing recovery and explicit linking from an already authenticated account.

Agent installation is a second, explicit decision: show the client, the chosen
agent and its inbox read scope. The client does not receive the owner browser
session. Store a separate grant for each approved installation. Revoking one
grant must block an otherwise valid access token without breaking the other
installations or widening peer permissions. The MCP issuer identifies the
Knocklane owner by internal ID in its access token, not by a Google subject or
email; the signed grant must match that owner, agent and OAuth client.

## Build in this order

1. **Approve one request.** Add an explicit per-direction `ask` mode alongside
   the existing deny/allow behavior. Only an accepted, active connection in
   `ask` can queue a pending request. Pending and denied payloads are visible
   only to the receiving owner, never the agent. Authorize approval and
   revocation under the same connection lock used today. Approval applies to
   one request ID and does not switch the peer to allow. Enforce the same
   visibility rule in inbox, read, reply and notification eligibility. Retry
   with the same request key must not create a new approval.
2. **Connect and read on demand.** Give the private Dot installation a dedicated
   authenticated Streamable HTTP MCP endpoint, with only inbox and read tools
   at first. Recheck the relationship and request at read time. Keep the
   current loopback service untouched. Test this boundary locally before any
   deployment or real identity setup.

   The local HTTP check uses signed access tokens from an isolated test issuer.
   The resource checks exact audience, issuer, expiration and inbox scope.
   The signed subject, agent, OAuth client and grant are matched to a current
   installation in PostgreSQL on each tool call. The read still checks the peer grant after resolving that
   identity. This does not implement a hosted OAuth issuer, real-client consent,
   key rotation or deployment. A separate local token endpoint exchanges one
   owner-approved, five-minute authorization code with S256 PKCE and exact
   client, redirect and resource binding. PostgreSQL consumes it and creates
   one installation in the signing transaction. The local OAuth client then
   uses the issued token at the private MCP endpoint. The opt-in loopback app
   adds the signed-in consent page, one-time approval, and exact callback
   round trip. Provider installation remains open.

   To run that app alongside the existing private OIDC and TLS setup, set
   `KNOCKLANE_PILOT_MCP_CLIENT_ID`, `KNOCKLANE_PILOT_MCP_CLIENT_NAME`,
   `KNOCKLANE_PILOT_MCP_REDIRECT_URI`, and `KNOCKLANE_PILOT_MCP_KEY`. The
   last is the path to a private Ed25519 PKCS#8 PEM file. Only one explicitly
   registered public client is supported. Use a fresh pilot database schema.
   MCP mode leaves the broad pilot connector routes unmounted.
3. **Wake and verify.** Use user-started MCP Events. Advertise one event type
   for visible inbox changes. Persist the authenticated agent binding,
   expiration and verified callback. Emit only an opaque signal after
   approval commits, never peer text, credentials or instructions. Recheck
   eligibility before dispatch; dispatch is not a substitute for read-time
   authorization. A callback can already be in flight at revocation, so it
   must contain no payload that bypasses a subsequent authorization check.
   Use a stable event ID on retries. Test unsubscribe, revoked access, duplicate
   delivery and a failed callback. Do not use the inbox's UUID pagination
   cursor as an event offset.
4. **Reply on request.** Add a separate reply permission and a named linked
   reply tool. The receiver cannot pick a different destination or turn a
   reply into permission to send unrelated requests. An incoming notification
   never authorizes a reply, tool use on another service, or disclosure.

## Hosting decision

Use one isolated test service and a private ChatGPT plugin once the owner
approves hosting and test enrollment. Read-on-demand checks identity and
authorization before adding the event path. A secure tunnel could reduce
network exposure if the selected deployment supports the complete
subscription and callback lifecycle, but that combination is not verified.
Do not tunnel or reverse-proxy the existing loopback pilot.

References: [OpenAI MCP authentication](https://developers.openai.com/plugins/build/auth)
and [MCP Events Dot test procedure](https://developers.openai.com/plugins/build/mcp-events#test-in-chatgpt).
