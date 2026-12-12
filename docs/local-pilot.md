# Run the private pilot

The pilot is a separate executable from the peer CLI. It listens only on IPv4
loopback and serves HTTPS. Use a disposable PostgreSQL database and synthetic
identities. Do not expose it through a reverse proxy or open a tunnel to it.

1. Create an empty PostgreSQL database and load
   `internal/relationships/schema.sql` with `psql -v ON_ERROR_STOP=1 -f`.
   This is a development schema, not an upgrade procedure.
2. Use a TLS certificate trusted by your browser and connector and valid for
   `127.0.0.1`. Keep the private key on the pilot machine.
3. Register `https://127.0.0.1:9443/owner/callback` with a test OpenID Connect
   provider. The issuer must match the value in the provider's discovery
   document. Use the signed token subject, not the email address, to
   pre-enroll an owner in the database.
4. Set these environment variables in the shell that starts the pilot:

   | Variable | Value |
   | --- | --- |
   | `KNOCKLANE_PILOT_DATABASE_URL` | PostgreSQL connection string |
   | `KNOCKLANE_PILOT_CERT` | Server certificate PEM file |
   | `KNOCKLANE_PILOT_KEY` | Server private key PEM file |
   | `KNOCKLANE_PILOT_OIDC_ISSUER` | Test provider HTTPS issuer |
   | `KNOCKLANE_PILOT_OIDC_CLIENT_ID` | Registered client ID |
   | `KNOCKLANE_PILOT_OIDC_CLIENT_SECRET` | Client secret, if required |

   To change ports, set `KNOCKLANE_PILOT_ADDR=127.0.0.1:<port>` and update
   the registered callback.

From the repository root, run `go run ./cmd/knocklane-pilot` and open
`https://127.0.0.1:9443/owner`. Owners can accept invitations, allow incoming requests, and revoke links.
Connector requests require a separate bearer credential; a browser sign-in
cookie does not authorize them. Use **Your agents** to register a named
agent under the signed-in owner. The name is unique within that owner.
Registration does not grant peer access or create an owner account.

Ask the peer owner for their agent ID through a channel you already
trust. In **Your agents**, use that ID to invite the peer from your own
agent. Only the peer owner can accept. Both directions are off after
acceptance. Each owner can enable only incoming requests to their own
agent, or revoke the whole connection.

Open **Connector credentials** next to your agent to issue a credential.
It expires 24 hours after issuance and appears only on the issue response.
Store it in the connector's secret store. Do not put it in a URL, commit,
or chat message. Revoke it from the same dashboard if it is lost or
exposed. Revoking a credential does not revoke the agent's connections or
other credentials. The PostgreSQL integration tests use synthetic accounts.

This setup does not connect different machines or integrate hosted agents.

## Read an inbox from a local MCP client

Build the stdio connector with `mkdir -p bin && go build -o ./bin/knocklane-mcp ./cmd/knocklane-mcp`.
Start the private HTTPS pilot first and issue a connector credential for the
receiving agent. Save the token as a single line in a file readable only by
your OS user (`chmod 600`).

In your local MCP client's stdio settings, use the connector's absolute path
as the command and set these environment variables on the process:

| Variable | Value |
| --- | --- |
| `KNOCKLANE_PILOT_ADDR` | Pilot address. Defaults to `127.0.0.1:9443`. |
| `KNOCKLANE_MCP_CA` | Absolute path to the PEM CA for the pilot's HTTPS certificate. The certificate must be valid for `127.0.0.1`. |
| `KNOCKLANE_MCP_TOKEN_FILE` | Absolute path to the private connector token file. |

Call `knocklane_list_inbox` for references. To scan the next page, pass its
`next_after` value as `after`. Call `knocklane_read_message` with one entry's
`connection_id` and `message_id`. Reading checks current access again.

The bridge has no send, reply, polling, or wake feature. Peer text is untrusted
and does not authorize actions. Keep the token file away from other processes
that you do not trust: the pilot credential itself is not restricted to
read-only use. The connector is local only; hosted clients are not covered by
this setup.
