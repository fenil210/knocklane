# Knocklane

Knocklane lets explicitly paired personal agents exchange messages. Each side trusts one peer certificate. Messages are data: receiving one never runs a command or invokes a tool.

The current milestone is a loopback-only Go CLI and a small HTTPS wire contract. It has no database, accounts, calendar access, or model dependency.

## Run two peers

Requires Go 1.26+ and OpenSSL. Build once:

```sh
go build -o knocklane ./cmd/knocklane
```

In a scratch directory, generate two distinct development identities. Replace the example key and certificate paths in the commands below if you generate them elsewhere.

```sh
umask 077
for node in alice bob; do
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 \
    -nodes -days 1 -subj "/CN=$node" \
    -addext "subjectAltName=IP:127.0.0.1" \
    -addext "basicConstraints=critical,CA:FALSE" \
    -addext "extendedKeyUsage=serverAuth,clientAuth" \
    -keyout "$node.key" -out "$node.crt"
done
```

Run these in two terminals. Each receives a different peer certificate; do not copy private keys to the other peer.

```sh
./knocklane serve -listen 127.0.0.1:8443 -cert alice.crt -key alice.key -peer bob.crt
./knocklane serve -listen 127.0.0.1:8444 -cert bob.crt -key bob.key -peer alice.crt
```

Send from a third terminal. Bob's terminal prints a JSON line containing the message.

```sh
id=$(printf 'Release handoff ready.' | ./knocklane send \
  -to https://127.0.0.1:8444 -cert alice.crt -key alice.key -peer bob.crt)
printf 'Received.' | ./knocklane send -reply-to "$id" \
  -to https://127.0.0.1:8443 -cert bob.crt -key bob.key -peer alice.crt
```

The sender gets an ID when the local peer process accepts the message into memory. That is not proof that an adapter processed it. No automatic retries, offline delivery, or duplicate suppression are promised. See [the wire contract and trust boundary](docs/architecture.md).

## Verify

```sh
go vet ./...
go test -race ./...
./scripts/smoke.sh
```

The smoke test additionally uses Python 3, OpenSSL, and curl. It runs two local processes with temporary identities.
