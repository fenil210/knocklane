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
    incoming_from_inviter text NOT NULL DEFAULT 'off' CHECK (incoming_from_inviter IN ('off', 'allow', 'ask')),
    incoming_from_invitee text NOT NULL DEFAULT 'off' CHECK (incoming_from_invitee IN ('off', 'allow', 'ask')),
    CHECK (inviter <> invitee),
    CHECK (accepted_at IS NOT NULL OR (incoming_from_inviter = 'off' AND incoming_from_invitee = 'off'))
);
CREATE UNIQUE INDEX one_open_connection_per_pair
    ON connections (LEAST(inviter, invitee), GREATEST(inviter, invitee))
    WHERE revoked_at IS NULL;

CREATE INDEX open_connections_by_inviter ON connections (inviter, id) WHERE revoked_at IS NULL;
CREATE INDEX open_connections_by_invitee ON connections (invitee, id) WHERE revoked_at IS NULL;

-- A stored request can be pending, denied, directly allowed, or individually approved.
CREATE TABLE admitted_messages (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL REFERENCES connections (id),
    sender uuid NOT NULL REFERENCES agents (id),
    recipient uuid NOT NULL REFERENCES agents (id),
    request_key uuid NOT NULL,
    reply_to uuid REFERENCES admitted_messages (id),
    decision text NOT NULL CHECK (decision IN ('direct', 'pending', 'approved', 'denied')),
    CHECK (reply_to IS NULL OR decision IN ('direct', 'approved')),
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
    return_path text NOT NULL DEFAULT '/owner',
    expires_at timestamptz NOT NULL
);

CREATE TABLE owner_sessions (
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    owner_id uuid NOT NULL REFERENCES owners (id),
    expires_at timestamptz NOT NULL,
    verified_email text NOT NULL DEFAULT '' CHECK (octet_length(verified_email) <= 254)
);

CREATE TABLE mcp_read_grants (
    drafts_allowed boolean NOT NULL DEFAULT false,
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_id uuid NOT NULL REFERENCES agents (id),
    client_id text NOT NULL CHECK (octet_length(client_id) BETWEEN 1 AND 255),
    granted_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    revoked_at timestamptz,
    refresh_generation bigint NOT NULL DEFAULT 0 CHECK (refresh_generation >= 0),
    refresh_expires_at timestamptz
);

CREATE INDEX active_mcp_read_grants_by_agent ON mcp_read_grants (agent_id, id) WHERE revoked_at IS NULL;

CREATE TABLE mcp_consent_codes (
    drafts_allowed boolean NOT NULL DEFAULT false,
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    owner_id uuid NOT NULL REFERENCES owners (id),
    agent_id uuid NOT NULL REFERENCES agents (id),
    client_id text NOT NULL CHECK (octet_length(client_id) BETWEEN 1 AND 255),
    redirect_uri text NOT NULL,
    resource text NOT NULL,
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    expires_at timestamptz NOT NULL
);


CREATE TABLE mcp_consent_attempts (
    wants_drafts boolean NOT NULL DEFAULT false,
    digest bytea PRIMARY KEY CHECK (octet_length(digest) = 32),
    owner_id uuid NOT NULL REFERENCES owners (id),
    client_id text NOT NULL,
    redirect_uri text NOT NULL,
    resource text NOT NULL,
    challenge bytea NOT NULL CHECK (octet_length(challenge) = 32),
    state text NOT NULL,
    expires_at timestamptz NOT NULL
);

CREATE TABLE mcp_request_drafts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    grant_id uuid NOT NULL REFERENCES mcp_read_grants(id),
    connection_id uuid NOT NULL REFERENCES connections(id),
    request_key uuid NOT NULL,
    body text NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '1 day'),
    sent_id uuid REFERENCES admitted_messages(id),
    reply_to uuid REFERENCES admitted_messages(id),
    UNIQUE (grant_id, request_key)
);

CREATE TABLE owner_message_events (
    owner_id uuid NOT NULL REFERENCES owners (id),
    message_id uuid NOT NULL REFERENCES admitted_messages (id),
    action text NOT NULL CHECK (action IN ('request_approved', 'request_denied', 'reply_sent', 'request_sent')),
    recorded_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (owner_id, message_id, action)
);

CREATE INDEX owner_message_events_recent ON owner_message_events (owner_id, recorded_at DESC, message_id DESC);

CREATE TABLE browser_pilot_invites (
    email text PRIMARY KEY CHECK (email <> '' AND email = lower(email) AND octet_length(email) <= 254),
    expires_at timestamptz NOT NULL
);

-- A browser invite is a private offer, not an open connection or credential.
CREATE TABLE browser_pairing_invites (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    from_agent uuid NOT NULL REFERENCES agents(id),
    from_email text NOT NULL CHECK (from_email <> '' AND octet_length(from_email) <= 254),
    to_email text NOT NULL CHECK (to_email <> '' AND octet_length(to_email) <= 254),
    expires_at timestamptz NOT NULL DEFAULT (statement_timestamp() + interval '1 day'),
    CHECK (from_email <> to_email),
    UNIQUE (from_agent, to_email)
);

CREATE INDEX browser_pairing_by_recipient ON browser_pairing_invites (to_email, expires_at, id);
CREATE INDEX browser_pairing_by_expiry ON browser_pairing_invites (expires_at);
