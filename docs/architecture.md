# Paired message exchange

## Trust boundary

Each node explicitly configures the other node's end-entity certificate. TLS 1.3 does mutual certificate verification, including ordinary host verification on the client; the verified leaf must also match the configured peer exactly. No discovery or public capability inventory. This pilot requires an operator to verify the peer certificate out of band before pairing. Never share a private key. Identity is not asserted by a request field.

Pairing in this baseline allows both directions. Stop the receiving process to revoke acceptance, then replace configuration before restarting. A running node does not reload trust, and revocation cannot recall information that already left it. No direct public listener, live key rotation, or managed enrollment yet.

## Wire contract (experimental)

Send a TLS-authenticated `POST /v0/messages` with `Content-Type: application/json`.

```json
{"id":"00112233445566778899aabbccddeeff","text":"Release handoff ready."}
```

IDs are 32 lowercase hexadecimal characters and the CLI generates them randomly. An optional `reply_to` has the same shape and references a previous message at the adapter level; the transport doesn't verify history or authorize replies separately. Text is nonblank UTF-8, at most 8 KiB. The JSON envelope and headers are separately bounded.

- `202`: accepted into the receiver's bounded in-memory inbox. No proof of durable delivery.
- `400`: malformed envelope. `413`: envelope exceeds byte limit. `415`: unsupported media type or encoding.
- `503`: receiver at its admission or inbox limit. The client does not retry.
- Certificate mismatch: TLS rejection before the message handler.

The CLI emits NDJSON to its local consumer. It never executes payload text. Treat an ambiguous send error as unknown delivery. The proof of connection is the real TLS exchange and receipt on the other node, not an LLM response.

## Owner permissions

The PostgreSQL relationship store is separate from the loopback CLI. An owner
can invite from their own agent; only the other owner can accept. Acceptance
allows neither side to initiate messages by default. Each owner can enable
incoming messages independently. Either owner can revoke the connection, and
a later invitation starts with a fresh ID and no inherited permissions.

This store is not wired to sign-in or delivery. Its permission read is useful
for displaying current state, not for authorizing a send outside the transaction
that admits or releases a message.

To run its integration test, set `KNOCKLANE_TEST_DATABASE_URL` to a disposable
PostgreSQL database and run `go test -race ./internal/relationships`. The test
creates and removes its own schema. CI runs it with PostgreSQL 17.

## Release gates

- Prove a paired exchange between two separately operated installs, including setup, a reply, and disconnect. The current smoke test runs both peers on one computer.
- Compare plain pairing with an owner-controlled reply-only policy. A paired peer should be able to answer a request without gaining the right to open a new conversation. `reply_to` alone is not that policy. Test whether a simple local policy suffices before adding an invitation protocol.
- Keep the launch site in `site/` when the core is ready. Its build and deployment should be independent of the Go module; serving the site must not expose a peer listener.

The earlier availability and booking policy remains internal, unused by the CLI, and out of the messaging release scope.
