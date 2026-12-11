CREATE TABLE owners (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    issuer text NOT NULL,
    subject text NOT NULL,
    UNIQUE (issuer, subject)
);

CREATE TABLE agents (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id uuid NOT NULL REFERENCES owners (id)
);
CREATE INDEX agents_by_owner ON agents (owner_id);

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
