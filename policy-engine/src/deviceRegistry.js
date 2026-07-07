'use strict';

/**
 * policy-engine/src/deviceRegistry.js
 *
 * In-memory device registry backed by a plain JavaScript Map.
 *
 * DeviceRecord shape:
 * {
 *   device_id              : string  — MAC address (primary key)
 *   ip_address             : string  — current IPv4 address
 *   device_type            : string  — e.g. 'iot_camera', 'employee_laptop'
 *   segment_id             : string  — current micro-segment name
 *   trust_score            : number  — [0.0, 1.0]
 *   score_ceiling          : number  — max trust for current segment
 *   classification_confidence : number — ML confidence from classifier
 *   first_seen             : Date    — when device was first registered
 *   last_seen              : Date    — last event timestamp
 *   last_score_update      : Date    — timestamp of last trust score change
 *   baseline               : object  — behavioural baseline features (opaque)
 *   state                  : string  — 'active' | 'quarantined' | 'blocked'
 *   audit_hash             : string  — SHA-256 of the last audit log record
 * }
 */

/** @type {Map<string, object>} */
const _registry = new Map();

/**
 * Retrieve a device record by device_id.
 * @param {string} device_id
 * @returns {object|undefined}
 */
function get(device_id) {
  return _registry.get(device_id);
}

/**
 * Insert or update a device record.
 * @param {string} device_id
 * @param {object} record — full DeviceRecord or partial update merged over existing
 */
function set(device_id, record) {
  const existing = _registry.get(device_id);
  if (existing) {
    // Merge: only supplied fields overwrite existing ones
    _registry.set(device_id, { ...existing, ...record, device_id });
  } else {
    _registry.set(device_id, { ...record, device_id });
  }
}

/**
 * Return all device records as an array.
 * @returns {object[]}
 */
function getAll() {
  return Array.from(_registry.values());
}

/**
 * Remove a device from the registry.
 * @param {string} device_id
 * @returns {boolean} true if the device existed
 */
function remove(device_id) {
  return _registry.delete(device_id);
}

/**
 * Check whether a device is registered.
 * @param {string} device_id
 * @returns {boolean}
 */
function has(device_id) {
  return _registry.has(device_id);
}

/**
 * Return the current count of registered devices.
 * @returns {number}
 */
function size() {
  return _registry.size;
}

module.exports = { get, set, getAll, delete: remove, has, size };
