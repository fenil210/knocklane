-- Run from a dedicated maintenance job against the invited pilot database.
-- Each statement is bounded and skips rows currently in use. It must not
-- delete admitted messages, connections, owners, grants or audit events.
SET statement_timeout = '5s';
SET lock_timeout = '1s';

WITH expired AS (
    SELECT digest FROM owner_login_attempts WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM owner_login_attempts a USING expired e WHERE a.digest = e.digest;

WITH expired AS (
    SELECT digest FROM owner_sessions WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM owner_sessions s USING expired e WHERE s.digest = e.digest;

WITH expired AS (
    SELECT digest FROM mcp_consent_attempts WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM mcp_consent_attempts a USING expired e WHERE a.digest = e.digest;

WITH expired AS (
    SELECT digest FROM mcp_consent_codes WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM mcp_consent_codes c USING expired e WHERE c.digest = e.digest;

WITH expired AS (
    SELECT email FROM browser_pilot_invites WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM browser_pilot_invites i USING expired e WHERE i.email = e.email;

WITH expired AS (
    SELECT id FROM browser_pairing_invites WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM browser_pairing_invites i USING expired e WHERE i.id = e.id;

WITH expired AS (
    SELECT id FROM mcp_request_drafts WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM mcp_request_drafts d USING expired e WHERE d.id = e.id;
