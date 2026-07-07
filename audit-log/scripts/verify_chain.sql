-- audit-log/scripts/verify_chain.sql
--
-- Hash-chain integrity verification script for ZT-MicroSeg trust_events.
--
-- This script verifies that for every record in trust_events, its prev_hash
-- value matches the record_hash of the immediately preceding record (by
-- timestamp DESC, id DESC) for the same device_id.
--
-- A non-zero broken_links count indicates tampering or data corruption.
--
-- Usage:
--   psql -U postgres -d ztmicroseg -f scripts/verify_chain.sql
--
-- Expected output for a clean chain:
--   device_id | broken_links
--   ----------+-------------
--   (0 rows)
--
-- Or with the summary query at the bottom:
--   total_records | total_broken | status
--   -------------+-------------+--------
--           1234 |           0 | INTACT

-- ─────────────────────────────────────────────────────────────────────────────
-- Step 1: Number each row within its device partition by insertion order
--         (timestamp ASC, id ASC = chronological order)
-- ─────────────────────────────────────────────────────────────────────────────

WITH ordered AS (
  SELECT
    id,
    device_id,
    timestamp,
    prev_hash,
    record_hash,
    ROW_NUMBER() OVER (
      PARTITION BY device_id
      ORDER BY timestamp ASC, id ASC
    ) AS rn
  FROM trust_events
),

-- ─────────────────────────────────────────────────────────────────────────────
-- Step 2: Self-join each row with its predecessor within the same device
-- ─────────────────────────────────────────────────────────────────────────────

chained AS (
  SELECT
    cur.id            AS cur_id,
    cur.device_id,
    cur.timestamp     AS cur_ts,
    cur.prev_hash     AS cur_prev_hash,
    prev.record_hash  AS expected_prev_hash,
    cur.rn
  FROM ordered cur
  LEFT JOIN ordered prev
    ON  prev.device_id = cur.device_id
    AND prev.rn        = cur.rn - 1
),

-- ─────────────────────────────────────────────────────────────────────────────
-- Step 3: Identify broken links
--   - Row 1 (rn=1) is the chain anchor: prev_hash must be NULL
--   - All other rows: prev_hash must equal the previous row's record_hash
-- ─────────────────────────────────────────────────────────────────────────────

broken AS (
  SELECT
    cur_id,
    device_id,
    cur_ts,
    cur_prev_hash,
    expected_prev_hash,
    rn,
    CASE
      WHEN rn = 1 AND cur_prev_hash IS NOT NULL
        THEN 'ANCHOR_HAS_PREV_HASH'          -- first record should have NULL prev_hash
      WHEN rn > 1 AND cur_prev_hash IS DISTINCT FROM expected_prev_hash
        THEN 'HASH_MISMATCH'                 -- chain is broken at this record
      ELSE NULL
    END AS violation
  FROM chained
)

-- ─────────────────────────────────────────────────────────────────────────────
-- Report: show all broken links (should be empty for an intact chain)
-- ─────────────────────────────────────────────────────────────────────────────

SELECT
  cur_id          AS record_id,
  device_id,
  cur_ts          AS event_timestamp,
  rn              AS position_in_chain,
  violation,
  cur_prev_hash   AS stored_prev_hash,
  expected_prev_hash
FROM broken
WHERE violation IS NOT NULL
ORDER BY device_id, rn;

-- ─────────────────────────────────────────────────────────────────────────────
-- Summary: single-row health report
-- ─────────────────────────────────────────────────────────────────────────────

WITH ordered AS (
  SELECT
    id,
    device_id,
    timestamp,
    prev_hash,
    record_hash,
    ROW_NUMBER() OVER (
      PARTITION BY device_id
      ORDER BY timestamp ASC, id ASC
    ) AS rn
  FROM trust_events
),
chained AS (
  SELECT
    cur.id           AS cur_id,
    cur.device_id,
    cur.prev_hash    AS cur_prev_hash,
    prev.record_hash AS expected_prev_hash,
    cur.rn
  FROM ordered cur
  LEFT JOIN ordered prev
    ON  prev.device_id = cur.device_id
    AND prev.rn        = cur.rn - 1
),
broken AS (
  SELECT
    cur_id,
    CASE
      WHEN rn = 1 AND cur_prev_hash IS NOT NULL       THEN 1
      WHEN rn > 1 AND cur_prev_hash IS DISTINCT FROM expected_prev_hash THEN 1
      ELSE 0
    END AS is_broken
  FROM chained
)
SELECT
  COUNT(*)                       AS total_records,
  SUM(is_broken)                 AS total_broken,
  CASE WHEN SUM(is_broken) = 0
       THEN 'INTACT ✓'
       ELSE 'COMPROMISED ✗'
  END                            AS status
FROM broken;
