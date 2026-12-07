'use strict';

/**
 * policy-engine/src/segmentCatalog.js
 *
 * Authoritative catalog of all micro-segments in the ZT-MicroSeg system.
 *
 * Each segment entry defines:
 *   allowed_protocols       — L4 protocols permitted within the segment
 *   allowed_destinations    — destination CIDRs / hostnames this segment may reach
 *   denied_destinations     — explicit deny list (takes precedence over allowed)
 *   score_ceiling           — maximum trust score achievable in this segment
 *   score_floor             — minimum trust score that keeps device in this segment
 *   inter_segment_allowed   — which other segments this segment may communicate with
 */

const SEGMENTS = {
  // ── IoT Camera segment ────────────────────────────────────────────────────
  iot_camera: {
    id: 'iot_camera',
    display_name: 'IoT Camera',
    allowed_protocols: ['RTSP', 'HTTP', 'HTTPS', 'NTP', 'DNS'],
    allowed_destinations: [
      '10.10.20.0/24', // camera NVR subnet
      '10.0.0.1/32',   // default gateway
      '8.8.8.8/32',    // Google DNS (NTP fallback)
    ],
    denied_destinations: [
      '10.10.30.0/24', // employee workstation subnet — strict deny
      '10.10.40.0/24', // server subnet
      '0.0.0.0/0',     // catch-all internet deny (allowlist model)
    ],
    score_ceiling: 0.65,
    score_floor: 0.35,
    inter_segment_allowed: [],
  },

  // ── IoT Sensor segment ────────────────────────────────────────────────────
  iot_sensor: {
    id: 'iot_sensor',
    display_name: 'IoT Sensor',
    allowed_protocols: ['MQTT', 'CoAP', 'HTTP', 'HTTPS', 'NTP', 'DNS'],
    allowed_destinations: [
      '10.10.21.0/24', // MQTT broker subnet
      '10.0.0.1/32',
    ],
    denied_destinations: [
      '10.10.30.0/24',
      '10.10.40.0/24',
      '0.0.0.0/0',
    ],
    score_ceiling: 0.80,
    score_floor: 0.50,
    inter_segment_allowed: [],
  },

  // ── Employee Laptop segment ───────────────────────────────────────────────
  employee_laptop: {
    id: 'employee_laptop',
    display_name: 'Employee Laptop',
    allowed_protocols: ['HTTP', 'HTTPS', 'SSH', 'DNS', 'NTP', 'SMB', 'RDP'],
    allowed_destinations: [
      '10.10.30.0/24',  // workstation VLAN
      '10.10.40.0/24',  // server VLAN (read access)
      '10.0.0.1/32',    // lab gateway
    ],
    denied_destinations: [
      '10.10.20.0/24',  // camera VLAN
      '10.10.21.0/24',  // sensor VLAN
      '192.168.99.0/24', // quarantine VLAN
    ],
    score_ceiling: 0.95,
    score_floor: 0.65,
    inter_segment_allowed: ['server'],
  },

  // ── Server segment ────────────────────────────────────────────────────────
  server: {
    id: 'server',
    display_name: 'Server',
    allowed_protocols: ['HTTP', 'HTTPS', 'SSH', 'DNS', 'NTP', 'PostgreSQL', 'gRPC'],
    allowed_destinations: [
      '10.10.40.0/24',  // server VLAN
      '10.0.0.1/32',
    ],
    denied_destinations: [
      '10.10.20.0/24',
      '10.10.21.0/24',
      '192.168.99.0/24',
      '0.0.0.0/0',      // no unrestricted internet egress
    ],
    score_ceiling: 1.00,
    score_floor: 0.80,
    inter_segment_allowed: ['employee_laptop'],
  },

  // ── Quarantine segment ────────────────────────────────────────────────────
  quarantine: {
    id: 'quarantine',
    display_name: 'Quarantine',
    allowed_protocols: ['HTTP', 'HTTPS', 'DNS'],
    allowed_destinations: [
      '192.168.99.0/24', // quarantine VLAN only
      '10.0.0.50/32',    // remediation server
    ],
    denied_destinations: [
      '10.10.20.0/24',
      '10.10.21.0/24',
      '10.10.30.0/24',
      '10.10.40.0/24',
      '0.0.0.0/0',
    ],
    score_ceiling: 0.35,
    score_floor: 0.20,
    inter_segment_allowed: [],
  },

  // ── Blocked segment ───────────────────────────────────────────────────────
  blocked: {
    id: 'blocked',
    display_name: 'Blocked',
    allowed_protocols: [],
    allowed_destinations: [],
    denied_destinations: ['0.0.0.0/0'],
    score_ceiling: 0.20,
    score_floor: 0.00,
    inter_segment_allowed: [],
  },
};

// ---------------------------------------------------------------------------
// Device-type → default segment mapping
// ---------------------------------------------------------------------------

const DEVICE_TYPE_DEFAULTS = {
  iot_camera: 'iot_camera',
  ip_camera: 'iot_camera',
  camera: 'iot_camera',
  iot_sensor: 'iot_sensor',
  sensor: 'iot_sensor',
  thermostat: 'iot_sensor',
  smart_plug: 'iot_sensor',
  employee_laptop: 'employee_laptop',
  windows_laptop: 'employee_laptop',
  laptop: 'employee_laptop',
  workstation: 'employee_laptop',
  desktop: 'employee_laptop',
  server: 'server',
  linux_server: 'server',
  web_server: 'server',
  database_server: 'server',
  // These classes have no dedicated network policy yet. Keep them isolated.
  android_phone: 'quarantine',
  ios_device: 'quarantine',
  raspberry_pi: 'quarantine',
  voip_phone: 'quarantine',
  unknown: 'quarantine',
};

/**
 * Return the default segment id for a given device type string.
 * Falls back to 'quarantine' for unrecognised types (zero-trust default).
 *
 * @param {string} device_type
 * @returns {string} segment_id
 */
function getDefaultSegment(device_type) {
  const normalised = (device_type || '').toLowerCase().trim().replace(/[- ]/g, '_');
  return Object.hasOwn(DEVICE_TYPE_DEFAULTS, normalised) ? DEVICE_TYPE_DEFAULTS[normalised] : 'quarantine';
}

/**
 * Return the full policy object for a given segment.
 * Throws if the segment is unknown.
 *
 * @param {string} segment_id
 * @returns {object}
 */
function getSegmentPolicy(segment_id) {
  const policy = SEGMENTS[segment_id];
  if (!policy) {
    throw new Error(`Unknown segment_id: "${segment_id}"`);
  }
  return policy;
}

/**
 * Return all segment ids.
 * @returns {string[]}
 */
function listSegments() {
  return Object.keys(SEGMENTS);
}

module.exports = {
  SEGMENTS,
  getDefaultSegment,
  getSegmentPolicy,
  listSegments,
};
