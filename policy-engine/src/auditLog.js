'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const registry = require('./deviceRegistry');
const logger = require('./logger');
const { pool } = require('./db/pool');

// Keep this format compatible with existing trust_events rows and verify_chain.sql.
function computeHash(timestamp, deviceId, eventType, oldValue, newValue, prevHash) {
  const input = [
    timestamp,
    deviceId,
    eventType,
    JSON.stringify(oldValue ?? null),
    JSON.stringify(newValue ?? null),
    prevHash ?? '',
  ].join('|');

  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

async function restoreDeviceState() {
  // Existing PostgreSQL volumes do not rerun their container init scripts.
  const schema = fs.readFileSync(path.join(__dirname, 'db', 'deviceState.sql'), 'utf8');
  await pool.query(schema);
  const { rows } = await pool.query('SELECT device_id, snapshot FROM device_state');
  for (const row of rows) {
    registry.set(row.device_id, row.snapshot);
  }
  logger.info('Policy state restored from PostgreSQL', { devices: rows.length });
}

async function saveDeviceState(device, events, { registration = false } = {}) {
  const client = await pool.connect();
  let rollbackError;
  try {
    await client.query('BEGIN');
    if (registration) {
      await client.query(
        'INSERT INTO device_state (device_id, snapshot) VALUES ($1, $2)',
        [device.device_id, JSON.stringify(device)],
      );
    }

    const { rows } = await client.query(
      'SELECT timestamp, record_hash FROM trust_events WHERE device_id = $1 ORDER BY timestamp DESC, id DESC LIMIT 1',
      [device.device_id],
    );
    let prevHash = rows[0]?.record_hash ?? null;
    // Preserve chain order when the clock moves backwards. IDs break time ties.
    const timestamp = new Date(Math.max(Date.now(), rows[0]?.timestamp.getTime() ?? 0)).toISOString();

    for (const { type, oldValue, newValue } of events) {
      const recordHash = computeHash(timestamp, device.device_id, type, oldValue, newValue, prevHash);
      await client.query(
        'INSERT INTO trust_events (timestamp, device_id, event_type, old_value, new_value, prev_hash, record_hash) VALUES ($1, $2, $3, $4, $5, $6, $7)',
        [timestamp, device.device_id, type, JSON.stringify(oldValue), JSON.stringify(newValue), prevHash, recordHash],
      );
      prevHash = recordHash;
    }

    const snapshot = { ...device, audit_hash: prevHash };
    const result = await client.query(
      'UPDATE device_state SET snapshot = $2 WHERE device_id = $1',
      [device.device_id, JSON.stringify(snapshot)],
    );
    if (result.rowCount !== 1) throw new Error('Device snapshot is missing');
    await client.query('COMMIT');
    return snapshot;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch (error) {
      rollbackError = error;
    }
    throw err;
  } finally {
    client.release(rollbackError);
  }
}

module.exports = { computeHash, restoreDeviceState, saveDeviceState };
