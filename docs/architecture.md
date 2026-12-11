# First release: one narrow permission across two owners

Alice's agent can connect to Bob's by invitation. Bob can let Alice request free slots on one calendar for a bounded window. Alice can't see titles or attendees. Booking requires Bob's approval for the exact immutable request. Disabling the relationship cuts off future work that hasn't been admitted; it cannot recall disclosed information.

## Where the rules live

The receiving node authenticates the peer before it looks up grants. A contact may request an operation; it doesn't confer a data grant. A grant can only authorize the typed free/busy operation. A booking approval binds to the operation ID, peer, resource, slot, and current contact generation. A reconnect never reuses a revoked generation.

The policy core has no network or database calls. It checks one contact and at most one grant or approval. That bounds evaluation work regardless of how many contacts exist. The core does not authenticate, enforce storage uniqueness, or make an authorization decision atomic with a side effect.

## What must be true before a node can serve traffic

- The store looks up the contact and operation by indexed keys. No scan through contacts, prompt construction, or LLM call on the authorization path.
- Revocation, exact approval consumption, and the durable booking intent serialize on the receiving side. A claim or queue lease does not authorize execution. Recheck the current contact before effect admission and before releasing a result. Document the cutover for in-flight responses and already-admitted external calls.
- Retries reuse the same operation ID and payload. Different payloads under the same ID are rejected. Calendar writes are retried only where the connector can provide idempotency or verify the prior outcome. Otherwise an ambiguous response requires reconciliation.
- A peer can neither reach owner-only approval routes nor choose its authenticated identity through request fields. Bound input size, time windows, concurrency, and outstanding requests per peer. Audit decisions without storing event titles, tokens, or full payloads.
- Demonstrate the flow on two isolated nodes using test calendars. Exercise concurrent retry, restart, approval expiry, and revocation racing effect admission. Benchmark policy separately from transport, storage, and provider latency. Report p95/p99, queue depth, and error rates under load before making capacity claims.

Start with one service and one transactional store per deployment; keep the wire adapter separate from policy and storage. One busy peer should not serialize work for everyone else. Evaluate A2A for interoperability and MCP for local runtime adapters; do not claim compatibility until exercised. The first release has no public directory, raw calendar sharing, or onward delegation.
