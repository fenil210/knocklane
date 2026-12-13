-- Run as the pilot schema owner before upgrading the application.
BEGIN;
ALTER TABLE pilot.mcp_read_grants
    ADD COLUMN refresh_generation bigint NOT NULL DEFAULT 0 CHECK (refresh_generation >= 0),
    ADD COLUMN refresh_expires_at timestamptz;
COMMIT;
