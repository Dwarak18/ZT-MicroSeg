'use strict';

/**
 * policy-engine/src/enforcement.js
 *
 * OpenFlow enforcement interface via the Ryu SDN REST API.
 *
 * Ryu exposes a REST northbound API that accepts OpenFlow flow-mod commands as
 * JSON.  This module builds well-formed flow-mod objects from DeviceRecords and
 * POSTs them to the Ryu controller.
 *
 * Error handling strategy:
 *   All errors are logged at WARN / ERROR level.  A Ryu connectivity failure
 *   NEVER propagates to the caller — the policy engine continues operating
 *   and will retry on the next relevant event.
 *
 * Reference: https://ryu.readthedocs.io/en/latest/app/ofctl_rest.html
 */

const http = require('http');
const https = require('https');
const { URL } = require('url');

const logger = require('./logger');
const { getSegmentPolicy } = require('./segmentCatalog');

// Base URL of the Ryu REST API, e.g. "http://localhost:8080"
const RYU_REST_URL = process.env.RYU_REST_URL || 'http://localhost:8080';

// OpenFlow datapath ID (default; override via env for multi-switch setups)
const DPID = process.env.OF_DPID || '1';

// Flow priority levels
const PRIORITY_ALLOW = 200;
const PRIORITY_DENY = 100;
const IDLE_TIMEOUT_S = 300; // 5 minutes

// ---------------------------------------------------------------------------
// Internal HTTP helper
// ---------------------------------------------------------------------------

/**
 * Perform a simple JSON POST to the Ryu REST API.
 * Returns a Promise that resolves to the response body string.
 * Rejects on network failures and non-2xx responses.
 *
 * @param {string} path — URL path, e.g. '/stats/flowentry/add'
 * @param {object} body — JSON-serialisable object
 * @returns {Promise<string>}
 */
function ryuPost(path, body) {
  return new Promise((resolve, reject) => {
    const baseUrl = new URL(RYU_REST_URL);
    const isHttps = baseUrl.protocol === 'https:';
    const options = {
      hostname: baseUrl.hostname,
      port: baseUrl.port || (isHttps ? 443 : 80),
      path,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      timeout: 5000, // 5 s connection timeout
    };

    const transport = isHttps ? https : http;
    const payload = JSON.stringify(body);

    const req = transport.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => { data += chunk; });
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(new Error(`Ryu returned ${res.statusCode} for ${path}: ${data.slice(0, 200)}`));
          return;
        }
        resolve(data);
      });
    });

    req.on('timeout', () => {
      req.destroy();
      reject(new Error(`Ryu REST request timed out: POST ${path}`));
    });

    req.on('error', (err) => {
      reject(err);
    });

    req.write(payload);
    req.end();
  });
}

// ---------------------------------------------------------------------------
// Flow-mod builder
// ---------------------------------------------------------------------------

/**
 * Build an OpenFlow flow-mod JSON object from a DeviceRecord.
 *
 * The flow-mod matches a source MAC. Quarantined and blocked devices drop;
 * the other classes currently receive a broad NORMAL forwarding action.
 *
 * For the quarantine and blocked segments the default action is DROP all.
 *
 * @param {object} device — DeviceRecord
 * @returns {object} OpenFlow 1.3 flow-mod JSON (Ryu format)
 */
function buildFlowMod(device) {
  const policy = getSegmentPolicy(device.segment_id);
  const isDenyAll = device.segment_id === 'blocked' || device.segment_id === 'quarantine';

  // Base flow-mod structure (OpenFlow 1.3 via Ryu)
  const flowMod = {
    dpid: DPID,
    cookie: _deviceCookie(device.device_id),
    cookie_mask: 0xffffffff,
    table_id: 0,
    idle_timeout: IDLE_TIMEOUT_S,
    hard_timeout: 0,
    priority: isDenyAll ? PRIORITY_DENY : PRIORITY_ALLOW,
    flags: 1, // OFPFF_SEND_FLOW_REM
    match: {
      dl_src: device.device_id.toLowerCase(), // Ethernet source MAC
    },
    actions: isDenyAll ? [] : _buildActions(policy),
  };

  return flowMod;
}

/**
 * Derive a stable 32-bit cookie from a MAC address for flow identification.
 * @param {string} mac
 * @returns {number}
 */
function _deviceCookie(mac) {
  // Simple hash: XOR each byte pair of the MAC
  const bytes = mac.replace(/:/g, '');
  let hash = 0;
  for (let i = 0; i < bytes.length; i += 2) {
    hash = ((hash << 5) - hash + parseInt(bytes.slice(i, i + 2), 16)) | 0;
  }
  return Math.abs(hash);
}

/**
 * Build OpenFlow actions for a given segment policy.
 * For allowed destinations we output them; denied destinations get explicit
 * DROP rules (modelled as separate flows in production, simplified here).
 *
 * @param {object} policy — segment policy object
 * @returns {object[]} Ryu action objects
 */
function _buildActions(policy) {
  // In a real deployment you would install per-destination rules; here we
  // emit a simple NORMAL action (pass to normal L2 pipeline) for allowed
  // segments as a representative flow-mod.
  return [
    { type: 'OUTPUT', port: 'NORMAL' },
  ];
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Apply a flow-mod to the SDN controller for the given device.
 *
 * @param {object} device — DeviceRecord
 * @param {'ADD'|'MODIFY'|'DELETE'} action
 * @returns {Promise<void>} Always resolves; errors are logged and swallowed.
 */
async function applyFlowMod(device, action = 'ADD') {
  const flowMod = buildFlowMod(device);

  // Ryu REST paths
  const pathMap = {
    ADD: '/stats/flowentry/add',
    MODIFY: '/stats/flowentry/modify',
    DELETE: '/stats/flowentry/delete',
  };

  const path = pathMap[action] || pathMap.ADD;

  logger.info('Applying OpenFlow flow-mod', {
    device_id: device.device_id,
    segment_id: device.segment_id,
    action,
    dpid: DPID,
    priority: flowMod.priority,
    actions: flowMod.actions,
  });

  try {
    if (action === 'MODIFY' || action === 'DELETE') {
      // A changed priority will not replace the old flow in OpenFlow. Delete
      // every flow for this MAC first, then add its current policy if needed.
      await ryuPost(pathMap.DELETE, {
        dpid: DPID,
        table_id: 0,
        match: { dl_src: device.device_id.toLowerCase() },
      });
    }
    if (action === 'DELETE') return;
    const response = await ryuPost(pathMap.ADD, flowMod);
    logger.debug('Ryu REST response', {
      device_id: device.device_id,
      action: action === 'MODIFY' ? 'REPLACE' : action,
      response: response.slice(0, 200),
    });
  } catch (err) {
    // Log but DO NOT re-throw — Ryu connectivity issues must not crash the engine.
    logger.error('Failed to send flow-mod to Ryu controller', {
      device_id: device.device_id,
      action,
      ryu_url: RYU_REST_URL,
      error: err.message,
    });
  }
}

module.exports = { applyFlowMod, buildFlowMod };
