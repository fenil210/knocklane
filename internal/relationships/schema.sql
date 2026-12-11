CREATE TABLE owners (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer text NOT NULL,
    subject text NOT NULL,
    UNIQUE (issuer, subject)
);

CREATE TABLE agents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id uuid NOT NULL REFERENCES owners (id),
    label text NOT NULL CHECK (char_length(label) BETWEEN 1 AND 64),
    UNIQUE (owner_id, label)
);

CREATE TABLE connections (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    inviter uuid NOT NULL REFERENCES agents (id),
    invitee uuid NOT NULL REFERENCES agents (id),
    accepted_at timestamptz,
    revoked_at timestamptz,
    accept_from_inviter boolean NOT NULL DEFAULT false,
    accept_from_invitee boolean NOT NULL DEFAULT false,
    CHECK (inviter <> invitee),
    CHECK (accepted_at IS NOT NULL OR NOT (accept_from_inviter OR accept_from_invitee))
);
CREATE UNIQUE INDEX one_open_connection_per_pair
    ON connections (LEAST(inviter, invitee), GREATEST(inviter, invitee))
    WHERE revoked_at IS NULL;

CREATE INDEX open_connections_by_inviter ON connections (inviter, id) WHERE revoked_at IS NULL;
CREATE INDEX open_connections_by_invitee ON connections (invitee, id) WHERE revoked_at IS NULL;

-- Rows are admitted, not released. No reader or delivery guarantee is implied.
CREATE TABLE admitted_messages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL REFERENCES connections (id),
    sender uuid NOT NULL REFERENCES agents (id),
    recipient uuid NOT NULL REFERENCES agents (id),
    request_key uuid NOT NULL,
    reply_to uuid REFERENCES admitted_messages (id),
    body text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
    UNIQUE (connection_id, sender, request_key)
);

CREATE UNIQUE INDEX one_reply_per_request ON admitted_messages (reply_to) WHERE reply_to IS NOT NULL;
CREATE INDEX admitted_messages_by_recipient ON admitted_messages (recipient, id);

CREATE TABLE connector_credentials (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid NOT NULL REFERENCES agents (id),
    digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE INDEX active_credentials_by_agent ON connector_credentials (agent_id, id) WHERE revoked_at IS NULL;

CREATE TABLE owner_login_attempts (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    nonce text NOT NULL,
    verifier text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE TABLE owner_sessions (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    owner_id uuid NOT NULL REFERENCES owners (id),
    expires_at timestamptz NOT NULL
);
