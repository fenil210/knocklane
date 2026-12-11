# Knocklane

Knocklane lets explicitly paired personal agents exchange messages. Each side trusts one peer certificate. Messages are data: receiving one never runs a command or invokes a tool.

The direct peer CLI demonstrates the HTTPS wire contract without a database or accounts. The separate [private pilot](docs/local-pilot.md) uses PostgreSQL for owner sign-in, permissions, and queued messages.

## Run two peers

Requires Go 1.26+ and OpenSSL. Build once:

```sh
go build -o knocklane ./cmd/knocklane
```

From the repository root, generate two distinct development identities in a private temporary directory.

```sh
umask 077
demo=$(mktemp -d)
printf "%s\n" "$demo"
for node in alice bob; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -nodes -days 1 -subj "/CN=$node" \
    -addext "subjectAltName=IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -keyout "$demo/$node.key" -out "$demo/$node.crt"
done
```

Run these in two terminals from the repository root. In each new terminal, set `demo` to the path printed above. Each receives a different peer certificate; do not copy private keys to the other peer.

```sh
./knocklane serve -listen 127.0.0.1:8443 -cert "$demo/alice.crt" -key "$demo/alice.key" -peer "$demo/bob.crt"
./knocklane serve -listen 127.0.0.1:8444 -cert "$demo/bob.crt" -key "$demo/bob.key" -peer "$demo/alice.crt" >"$demo/bob-inbox.jsonl"
```

Send from a third terminal with the same `demo` path. Bob writes the incoming message to his local inbox file.

```sh
printf 'Release handoff ready.' | ./knocklane send \
  -to https://127.0.0.1:8444 -cert "$demo/alice.crt" -key "$demo/alice.key" -peer "$demo/bob.crt"
cat "$demo/bob-inbox.jsonl"
```

Once Bob's inbox contains the message, run the one-shot Python 3 example.
It reads the message ID from the inbox and sends a fixed acknowledgement.
Alice's terminal shows the reply and its `reply_to` ID.

```sh
python3 examples/acknowledge.py ./knocklane https://127.0.0.1:8443 \
  "$demo/bob.crt" "$demo/bob.key" "$demo/alice.crt" <"$demo/bob-inbox.jsonl"
```

This is a local integration example, not a hosted-agent connector. The adapter
reads only the first event and does not deduplicate if you run it twice.

The sender gets an ID when the local peer process accepts the message into memory. That is not proof that an adapter processed it. No automatic retries, offline delivery, or duplicate suppression are promised. See [the wire contract and trust boundary](docs/architecture.md).

## Verify

```sh
go vet ./...
go test -race ./...
./scripts/smoke.sh
```

The smoke test additionally uses Python 3, OpenSSL, and curl. It runs two local processes with temporary identities.
