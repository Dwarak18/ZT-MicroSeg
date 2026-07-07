'use strict';

/**
 * policy-engine/src/auditLog.js
 *
 * Hash-chained audit log writer.
 *
 * Every event is inserted into the `trust_events` PostgreSQL table with a
 * SHA-256 record_hash that chains from the previous record for the same
 * device.  This makes the log tamper-evident: any modification to a past
 * record breaks the chain and can be detected by verify_chain.sql.
 *
 * Hash input (concatenated as a UTF-8 string):
 *   timestamp + device_id + event_type + JSON(old_value) + JSON(new_value) + prev_hash
 */

const crypto = require('crypto');
const logger = require('./logger');
const { query } = require('./db/pool');

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

/**
 * Fetch the record_hash of the most recent trust_events row for a device.
 * Returns null if no previous record exists (chain anchor).
 *
 * @param {string} device_id
 * @returns {Promise<string|null>}
 */
async function fetchPrevHash(device_id) {
  const sql = `
    SELECT record_hash
    FROM   trust_events
    WHERE  device_id = $1
    ORDER  BY timestamp DESC, id DESC
    LIMIT  1
  `;
  try {
    const result = await query(sql, [device_id]);
    return result.rows.length > 0 ? result.rows[0].record_hash : null;
  } catch (err) {
    logger.error('Failed to fetch prev_hash from trust_events', {
      device_id,
      error: err.message,
    });
    return null; // Degrade gracefully — chain becomes unanchored but doesn't crash
  }
}

/**
 * Compute the SHA-256 record hash.
 *
 * @param {string} timestamp  — ISO-8601 string
 * @param {string} device_id
 * @param {string} event_type
 * @param {any}    old_value
 * @param {any}    new_value
 * @param {string|null} prev_hash
 * @returns {string} 64-character hex digest
 */
function computeHash(timestamp, device_id, event_type, old_value, new_value, prev_hash) {
  const input = [
    timestamp,
    device_id,
    event_type,
    JSON.stringify(old_value ?? null),
    JSON.stringify(new_value ?? null),
    prev_hash ?? '',
  ].join('|');

  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Write a tamper-evident audit event to the trust_events table.
 *
 * @param {object}      device      — DeviceRecord (needs device_id)
 * @param {string}      event_type  — e.g. 'TRUST_SCORE_UPDATE', 'SEGMENT_TRANSITION'
 * @param {any}         old_value   — Previous state (JSON-serialisable)
 * @param {any}         new_value   — New state (JSON-serialisable)
 * @param {object}      [metadata]  — Optional extra fields
 * @returns {Promise<void>}
 */
async function writeAuditEvent(device, event_type, old_value, new_value, metadata = {}) {
  const timestamp = new Date().toISOString();
  const device_id = device.device_id;

  // Fetch the previous hash to form the chain
  const prev_hash = await fetchPrevHash(device_id);

  // Compute the new record hash
  const record_hash = computeHash(timestamp, device_id, event_type, old_value, new_value, prev_hash);

  const sql = `
    INSERT INTO trust_events
      (timestamp, device_id, event_type, old_value, new_value, prev_hash, record_hash, metadata)
    VALUES
      ($1, $2, $3, $4, $5, $6, $7, $8)
    RETURNING id
  `;

  const params = [
    timestamp,
    device_id,
    event_type,
    old_value !== undefined ? JSON.stringify(old_value) : null,
    new_value !== undefined ? JSON.stringify(new_value) : null,
    prev_hash,
    record_hash,
    Object.keys(metadata).length > 0 ? JSON.stringify(metadata) : null,
  ];

  try {
    const result = await query(sql, params);
    const insertedId = result.rows[0]?.id;

    // Update the device's audit_hash so other modules can track it
    device.audit_hash = record_hash;

    logger.debug('Audit event written', {
      id: insertedId,
      device_id,
      event_type,
      record_hash: record_hash.slice(0, 12) + '…',
    });
  } catch (err) {
    // Audit failures are serious but must not crash the engine
    logger.error('Failed to write audit event to trust_events', {
      device_id,
      event_type,
      error: err.message,
      stack: err.stack,
    });
  }
}

module.exports = { writeAuditEvent, computeHash };
