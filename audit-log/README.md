# Audit Log Service — ZT-MicroSeg

The **audit-log** service is a PostgreSQL 15 container that stores the
**hash-chained tamper-evident trust event log** for the ZT-MicroSeg system.

Audit events are written directly by the **policy-engine** via the
`auditLog.js` module. This service owns only the database; no application code
runs here.

---

## Architecture

```
policy-engine  ──(pg.Pool)──►  PostgreSQL 15
  auditLog.js                  trust_events table
                               (hash-chained rows)
```

Each row in `trust_events` contains:

| Column | Description |
|---|---|
| `id` | Auto-incrementing surrogate key |
| `timestamp` | Event wall-clock time (UTC) |
| `device_id` | MAC address of the device |
| `event_type` | `TRUST_SCORE_UPDATE`, `SEGMENT_TRANSITION`, `ADMIN_OVERRIDE`, … |
| `old_value` | JSONB snapshot of state **before** the event |
| `new_value` | JSONB snapshot of state **after** the event |
| `prev_hash` | SHA-256 of the **previous** record for this device (`NULL` = anchor) |
| `record_hash` | SHA-256 of this record — forms the chain |
| `metadata` | Optional extra context (actor, justification, etc.) |

### Hash formula

```
record_hash = SHA-256(
  timestamp | device_id | event_type |
  JSON(old_value) | JSON(new_value) | prev_hash
)
```

Tamper detection: modifying **any** past record breaks the `prev_hash` →
`record_hash` linkage for all subsequent records for that device.

---

## How to start

```bash
# From the audit-log/ directory
docker compose up -d

# Verify the container is healthy
docker compose ps
```

The schema is applied automatically from `init/01_schema.sql` on first start.

---

## Connecting manually

```bash
docker exec -it ztmicroseg-postgres \
  psql -U postgres -d ztmicroseg
```

---

## Useful queries

### View the latest 20 events for a device

```sql
SELECT id, timestamp, event_type, trust_score_new, old_value, new_value
FROM   trust_events
WHERE  device_id = 'AA:BB:CC:DD:EE:FF'
ORDER  BY timestamp DESC
LIMIT  20;
```

### Count events by type

```sql
SELECT event_type, COUNT(*) AS total
FROM   trust_events
GROUP  BY event_type
ORDER  BY total DESC;
```

### Run the integrity check

```bash
psql -U postgres -d ztmicroseg -f scripts/verify_chain.sql
```

A result of `0 broken_links` means the audit chain is intact. Any non-zero
value indicates tampering or data corruption.

---

## Stopping & cleanup

```bash
# Stop without deleting data
docker compose down

# Stop AND delete all audit data (irreversible)
docker compose down -v
```
