-- policy-engine/src/db/schema.sql
--
-- ZT-MicroSeg Trust Events schema.
-- Run this once against the ztmicroseg database to initialise the audit table.
-- Idempotent: uses IF NOT EXISTS throughout.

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
