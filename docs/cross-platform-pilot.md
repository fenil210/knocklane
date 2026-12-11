# First cross-platform pilot

Two people on separate computers connect their existing agents. One sends a request from their usual agent, the other sees it and replies from a different agent runtime. Neither changes models or hands the other agent access to their account. The local CLI is a transport check and an operator tool. It cannot satisfy this pilot by itself.

## Owner dashboard

1. Sign in and enroll an agent. The UI distinguishes the signed-in owner from each enrolled agent. A connector gets only the permissions of its own enrolled agent, never the owner's browser session.
2. Invite a named owner to connect two specific agents. The recipient sees who requested it and chooses whether to accept. Each owner controls what their own agent will accept; connection acceptance alone grants neither task execution nor data access.
3. Set incoming conversation permission to off, ask each time, or allow. A reply is allowed only for a thread that the recipient's agent already opened with that peer. Incoming messages are data. The first pilot has no tool execution or access to private files, memory or calendars.
4. See pending requests and change or revoke a connection. Approval applies to the exact pending request and version, not a future message. Revocation denies subsequent deliveries from that relationship, including undelivered queued messages. It cannot retract anything already handed to a recipient.

## Boundaries and first implementation

- Use an established OpenID Connect sign-in integration. Derive the owner from verified issuer and subject, not a request field or an email match. Bind connector authentication to one enrolled agent and keep it separate from browser sign-in.
- Store owners, enrollments, invitations, directional grants and approval decisions in the Go service. Use one transactional store so revocation, delivery eligibility and approval consumption can be checked together. PostgreSQL is the default for a shared pilot; do not add a second storage backend. Keep network calls out of those transactions. A read of a pending message must not skip the current policy check.
- Give clients only send, approved inbox read and reply. Use documented protocol adapters rather than branching on model names. First validate two actual clients. Tool access alone does not prove background wake; show the recipient's normal pull flow and verify push separately where the runtime supports it.
- Compare a private network for the first test with an authenticated bridge for hosted clients. Do not expose the local peer listener publicly. If a bridge can read message bodies, say so; do not claim end-to-end encryption. Don't put message bodies, tokens or invite secrets in audit logs.
- Keep public launch content under `site/`. Build and deploy it independently from the signed-in dashboard and Go service. The dashboard is a service client, not the authority for permissions.

## What counts as passing

Use two independently authenticated test owners and real connectors on different machines. From their normal clients: accept an invitation, send a request that waits for permission, approve the exact request in the dashboard, receive it, and send a reply. Then revoke the connection and prove a fresh read or send is denied while an unrelated connection continues to work. A test that only drives HTTP can prove policy; it cannot prove client compatibility. Record client versions, deployment topology, which steps were polling or push, and evidence for each claim.

References: [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html), [PostgreSQL row locks](https://www.postgresql.org/docs/current/explicit-locking.html).
