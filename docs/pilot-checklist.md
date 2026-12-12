# Knocklane pilot checklist

A local integration test proves a boundary. The end-to-end milestone requires
two people, separate machines, and two existing agent clients, with Dot on one
side. Neither a CLI pair nor a callback acknowledgement counts as that pass.

## Verified locally

- [x] Pair two owners by invitation. Keep both directions off by default.
- [x] Let the receiving owner choose Off, Ask each time, or Allow.
- [x] Keep pending and denied requests out of the recipient's MCP inbox.
- [x] Release only the approved request and correlate a reply to it.
- [x] Recheck access on read; a previously listed reference fails after revoke.
- [x] Authenticate a read-only MCP client over HTTPS and bind it to one
  owner, agent and client installation. Revoking one installation does not
  revoke another or change the peer's permission.
- [x] Run a locally owner-approved, one-use PKCE code exchange against the same
  MCP token verifier and inbox.

## Before a real two-client trial

- [x] Verify the authenticated consent screen locally. Show the client,
  selected agent and requested scope; the browser session is not an MCP credential.
- [x] List and disconnect installed clients from the private dashboard.
  A disconnected client loses access even with an unexpired token.
- [x] Discover the local issuer through the MCP challenge. Use the official Go
  SDK to link a pre-registered PKCE client and call the advertised read tools.
- [x] Verify the browser entry, one-time invitation enrollment, independent
  owner sessions, pairing and approvals against a controlled OIDC provider
  and real PostgreSQL. No hosted Google or agent connection is implied.
- [x] Pair from the owner site by verified email without exposing an agent ID or
  sending mail. Verify cancellation, expiry, one concurrent acceptance and
  both directions Off by default against PostgreSQL.
- [x] Link two invited browser owners via the MCP SDK; disconnect one without
  affecting the other. An uninvited identity cannot complete consent.
- [x] An explicitly scoped client can propose a request without sending it.
  The sender reviews the exact draft; the receiver still controls delivery.
- [x] Discover the right connection and draft an immutable linked reply in
  the official Go SDK; prove only the owner can send it, and reads and peer
  discovery are blocked by revocation.
- [ ] Verify discovery and drafting from the selected real agent clients.
- [ ] Wire the [public site entry](browser-pilot.md) after the private service works.
- [ ] Verify registration, redirects, issuer configuration, key rotation and setup
  for the selected hosted client. The loopback pilot has no dynamic registration,
  client metadata documents or refresh tokens. Deploy privately only after the
  owner authorizes the environment and participants.
- [ ] Have two distinct people install the connector in existing clients on
  separate machines, with different runtimes. Verify read on demand first.
- [x] Compose a request in the browser, approve only that request, and deliver a
  linked owner reply to the origin client's inbox in the local integration test.
- [ ] Send one harmless request, approve that request alone, and confirm the
  recipient reads it in its real client. If testing a wake, prove the client
  read separately from the webhook result.
- [x] Send one linked reply directly from the owner console without upgrading
  the MCP inbox credential. Repeating the same send does not duplicate delivery.
- [ ] Have the receiving owner authorize a linked reply. Confirm it arrives
  in the sender's existing client. Verify revocation blocks new sends and
  outstanding reads without affecting another connection.
- [x] Show timestamped request decisions and replies to the owner who acted.
  Record each event with the action, without message text or credentials.
- [ ] Record client consent, disclosure and revocation; document retention
  before inviting real owners.

## Before release

- [ ] Review the test suite using [writing-good-tests](https://github.com/fenil210/pocket-skills/tree/main/skills/writing-good-tests)
  and [prune-tests](https://github.com/fenil210/pocket-skills/tree/main/skills/prune-tests).
  Keep tests that catch distinct user-visible or security regressions. Remove
  duplicates and implementation-detail assertions; rerun the real integration
  and race suites after pruning.

## Parked

- [ ] Landing-page polish and Cloudflare Git preview cleanup.
- [ ] Public signup and additional owner sign-in methods. Keep the landing
  page public; sign in when connecting, approving or managing access.
- [ ] Open discovery, delegated side effects and additional providers until
  the two-client path is verified.

See [the Dot pilot design](dot-pilot.md) for trust boundaries and sequencing.
