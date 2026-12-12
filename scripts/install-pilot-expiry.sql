-- Run as pilot schema owner (not as the runtime or maintenance login).
BEGIN;
CREATE FUNCTION pilot.expire_pilot_data() RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $prune$
WITH expired AS (
    SELECT digest FROM pilot.owner_login_attempts WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.owner_login_attempts a USING expired e WHERE a.digest = e.digest;

WITH expired AS (
    SELECT digest FROM pilot.owner_sessions WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.owner_sessions s USING expired e WHERE s.digest = e.digest;

WITH expired AS (
    SELECT digest FROM pilot.mcp_consent_attempts WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.mcp_consent_attempts a USING expired e WHERE a.digest = e.digest;

WITH expired AS (
    SELECT digest FROM pilot.mcp_consent_codes WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.mcp_consent_codes c USING expired e WHERE c.digest = e.digest;

WITH expired AS (
    SELECT email FROM pilot.browser_pilot_invites WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.browser_pilot_invites i USING expired e WHERE i.email = e.email;

WITH expired AS (
    SELECT id FROM pilot.browser_pairing_invites WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.browser_pairing_invites i USING expired e WHERE i.id = e.id;

WITH expired AS (
    SELECT id FROM pilot.mcp_request_drafts WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at LIMIT 256 FOR UPDATE SKIP LOCKED
)
DELETE FROM pilot.mcp_request_drafts d USING expired e WHERE d.id = e.id;
$prune$;
REVOKE ALL ON FUNCTION pilot.expire_pilot_data() FROM PUBLIC;
COMMIT;
