-- audit-log/init/01_schema.sql
--
-- ZT-MicroSeg Trust Events schema — PostgreSQL init script.
-- This file is executed automatically by the postgres:15-alpine container
-- the first time the pgdata volume is initialised.
--
-- It is intentionally identical to policy-engine/src/db/schema.sql so that
-- both the Docker-managed database and any manually created database share
-- exactly the same structure.
--
-- Idempotent: safe to run multiple times (IF NOT EXISTS throughout).

-- ── Trust Events (hash-chained audit log) ─────────────────────────────────

CREATE TABLE IF NOT EXISTS trust_events (
  id           BIGSERIAL     PRIMARY KEY,
  timestamp    TIMESTAMPTZ   NOT NULL DEFAULT NOW(),
  device_id    VARCHAR(17)   NOT NULL,  -- MAC address (XX:XX:XX:XX:XX:XX)
  event_type   VARCHAR(50)   NOT NULL,  -- e.g. TRUST_SCORE_UPDATE, SEGMENT_TRANSITION
  old_value    JSONB,                   -- state before the event
  new_value    JSONB,                   -- state after the event
  prev_hash    CHAR(64),               -- SHA-256 of the previous record for this device
  record_hash  CHAR(64)      NOT NULL, -- SHA-256 of this record (chaining value)
  metadata     JSONB                   -- optional extra fields (actor, justification, etc.)
);

-- ── Indexes ───────────────────────────────────────────────────────────────

-- Primary access pattern: retrieve events for a specific device, newest first
CREATE INDEX IF NOT EXISTS idx_trust_events_device_time
  ON trust_events (device_id, timestamp DESC);

-- Secondary access pattern: global audit timeline (dashboards, SIEM exports)
CREATE INDEX IF NOT EXISTS idx_trust_events_timestamp
  ON trust_events (timestamp DESC);

-- Lookup by event type (anomaly filtering, reporting)
CREATE INDEX IF NOT EXISTS idx_trust_events_event_type
  ON trust_events (event_type);

-- ── Comments ──────────────────────────────────────────────────────────────

COMMENT ON TABLE trust_events IS
  'Hash-chained tamper-evident audit log for ZT-MicroSeg trust score events. '
  'Each row chains from the previous row for the same device via SHA-256 hashes.';

COMMENT ON COLUMN trust_events.record_hash IS
  'SHA-256( timestamp | device_id | event_type | JSON(old_value) | JSON(new_value) | prev_hash )';

COMMENT ON COLUMN trust_events.prev_hash IS
  'record_hash of the immediately preceding trust_events row for this device_id. '
  'NULL for the first record (chain anchor).';
