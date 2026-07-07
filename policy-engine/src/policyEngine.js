'use strict';

/**
 * policy-engine/src/policyEngine.js
 *
 * The central policy decision module.
 *
 * Responsibilities:
 *   - onNewDevice()         — register a newly classified device, assign segment & initial trust
 *   - onBehavioralEvent()   — process an incoming behavioural event for an existing device
 *   - checkSegmentTransition() — determine whether a device should move segments
 *   - broadcastUpdate()     — push device state to all WebSocket clients
 */

const crypto = require('crypto');

const logger = require('./logger');
const registry = require('./deviceRegistry');
const { updateTrustScore, scoreToSegment, segmentCeiling } = require('./trustScore');
const { getDefaultSegment, getSegmentPolicy } = require('./segmentCatalog');
const { applyFlowMod } = require('./enforcement');
const { writeAuditEvent } = require('./auditLog');
const { broadcast } = require('./websocket');

// ---------------------------------------------------------------------------
// Confidence-tier → initial trust score mapping
// ---------------------------------------------------------------------------

/**
 * Return the initial trust score based on the ML classifier's confidence.
 *
 * Tiers:
 *   high   (>= 0.85) → 0.70
 *   medium (>= 0.60) → 0.55
 *   low    (< 0.60)  → 0.40
 *
 * @param {number} confidence ∈ [0.0, 1.0]
 * @returns {number} initial trust score
 */
function initialTrustFromConfidence(confidence) {
  if (confidence >= 0.85) return 0.70;
  if (confidence >= 0.60) return 0.55;
  return 0.40;
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Register a newly classified device and assign it to an appropriate segment.
 *
 * @param {object} classificationResult
 *   {
 *     device_id              : string   — MAC address
 *     ip_address             : string
 *     device_type            : string
 *     classification_confidence : number
 *     baseline               : object   — optional behavioural baseline
 *   }
 * @returns {object} The newly created DeviceRecord
 */
async function onNewDevice(classificationResult) {
  const {
    device_id,
    ip_address,
    device_type,
    classification_confidence = 0.50,
    baseline = {},
  } = classificationResult;

  // Determine initial segment from device type
  const segment_id = getDefaultSegment(device_type);
  const policy = getSegmentPolicy(segment_id);
  const score_ceiling = policy.score_ceiling;
  const trust_score = Math.min(
    initialTrustFromConfidence(classification_confidence),
    score_ceiling,
  );

  const now = new Date().toISOString();

  const record = {
    device_id,
    ip_address,
    device_type,
    segment_id,
    trust_score,
    score_ceiling,
    classification_confidence,
    first_seen: now,
    last_seen: now,
    last_score_update: now,
    baseline,
    state: segment_id === 'blocked' ? 'blocked' : segment_id === 'quarantine' ? 'quarantined' : 'active',
    audit_hash: null,
  };

  registry.set(device_id, record);

  logger.info('New device registered', {
    device_id,
    device_type,
    segment_id,
    trust_score: trust_score.toFixed(4),
    confidence: classification_confidence,
  });

  // Write initial audit record
  try {
    await writeAuditEvent(record, 'DEVICE_REGISTERED', null, {
      segment_id,
      trust_score,
      device_type,
    });
  } catch (err) {
    logger.error('Failed to write DEVICE_REGISTERED audit event', { error: err.message });
  }

  // Push flow-mod to SDN controller
  try {
    await applyFlowMod(record, 'ADD');
  } catch (err) {
    logger.error('Failed to apply initial flow-mod', { device_id, error: err.message });
  }

  // Notify WebSocket clients
  broadcastUpdate(record);

  return { ...record };
}

/**
 * Process a behavioural event for an existing device.
 *
 * @param {string} device_id
 * @param {object} event — { event_type, severity, metadata }
 * @returns {object} Updated DeviceRecord
 * @throws {Error} if device is not in registry
 */
async function onBehavioralEvent(device_id, event) {
  const device = registry.get(device_id);
  if (!device) {
    throw new Error(`Device not found in registry: ${device_id}`);
  }

  const oldScore = device.trust_score;
  const oldSegment = device.segment_id;

  // 1. Run O(1) trust score update (mutates device in place)
  const scoreResult = updateTrustScore(device, event);

  // 2. Update timestamps
  device.last_seen = new Date().toISOString();

  // 3. Persist back to registry
  registry.set(device_id, device);

  logger.info('Behavioural event processed', {
    device_id,
    event_type: event.event_type,
    old_score: oldScore.toFixed(4),
    new_score: device.trust_score.toFixed(4),
    delta: scoreResult.delta.toFixed(4),
    delta_t_s: scoreResult.deltaT.toFixed(1),
  });

  // 4. Write audit log
  try {
    await writeAuditEvent(device, 'TRUST_SCORE_UPDATE', { trust_score: oldScore }, {
      trust_score: device.trust_score,
      event_type: event.event_type,
      severity: event.severity,
    });
  } catch (err) {
    logger.error('Failed to write TRUST_SCORE_UPDATE audit event', { error: err.message });
  }

  // 5. Check for segment transition
  const transition = checkSegmentTransition(device);
  if (transition.changed) {
    logger.info('Segment transition triggered', {
      device_id,
      old_segment: transition.oldSegment,
      new_segment: transition.newSegment,
    });

    const prevSegment = device.segment_id;

    // Update segment and ceiling on the device record
    device.segment_id = transition.newSegment;
    device.score_ceiling = segmentCeiling(transition.newSegment);
    device.state = transition.newSegment === 'blocked'
      ? 'blocked'
      : transition.newSegment === 'quarantine'
        ? 'quarantined'
        : 'active';

    registry.set(device_id, device);

    // Audit the transition
    try {
      await writeAuditEvent(device, 'SEGMENT_TRANSITION', { segment_id: prevSegment }, {
        segment_id: transition.newSegment,
        trust_score: device.trust_score,
      });
    } catch (err) {
      logger.error('Failed to write SEGMENT_TRANSITION audit event', { error: err.message });
    }

    // Re-enforce on the SDN controller
    try {
      await applyFlowMod(device, 'MODIFY');
    } catch (err) {
      logger.error('Failed to apply flow-mod after segment transition', { device_id, error: err.message });
    }
  }

  // 6. Broadcast to WebSocket clients
  broadcastUpdate(device);

  return { ...device };
}

/**
 * Determine whether a device's current trust score warrants a segment change.
 *
 * The target segment is computed by scoreToSegment(). If it differs from the
 * device's current segment, a transition is signalled.
 *
 * @param {object} device — DeviceRecord
 * @returns {{ changed: boolean, oldSegment: string, newSegment: string }}
 */
function checkSegmentTransition(device) {
  const newSegment = scoreToSegment(device.trust_score);
  const oldSegment = device.segment_id;
  return {
    changed: newSegment !== oldSegment,
    oldSegment,
    newSegment,
  };
}

/**
 * Broadcast the current state of a device to all connected WebSocket clients.
 * Payload type: 'DEVICE_UPDATE'
 *
 * @param {object} device — DeviceRecord
 */
function broadcastUpdate(device) {
  const payload = {
    type: 'DEVICE_UPDATE',
    ts: new Date().toISOString(),
    data: {
      device_id: device.device_id,
      ip_address: device.ip_address,
      device_type: device.device_type,
      segment_id: device.segment_id,
      trust_score: device.trust_score,
      state: device.state,
      last_seen: device.last_seen,
    },
  };
  broadcast(payload);
}

/**
 * Apply an admin override to a device's segment / trust score.
 *
 * @param {string} device_id
 * @param {object} override — { segment_id?, trust_score?, justification }
 * @returns {object} Updated DeviceRecord
 */
async function applyAdminOverride(device_id, override) {
  const device = registry.get(device_id);
  if (!device) {
    throw new Error(`Device not found: ${device_id}`);
  }

  const oldSnapshot = {
    segment_id: device.segment_id,
    trust_score: device.trust_score,
    state: device.state,
  };

  if (override.segment_id) {
    device.segment_id = override.segment_id;
    device.score_ceiling = segmentCeiling(override.segment_id);
    device.state = override.segment_id === 'blocked'
      ? 'blocked'
      : override.segment_id === 'quarantine'
        ? 'quarantined'
        : 'active';
  }
  if (typeof override.trust_score === 'number') {
    device.trust_score = Math.min(Math.max(override.trust_score, 0.0), 1.0);
    device.last_score_update = new Date().toISOString();
  }
  device.last_seen = new Date().toISOString();

  registry.set(device_id, device);

  logger.warn('Admin override applied', {
    device_id,
    override,
    actor: override.actor || 'admin',
  });

  try {
    await writeAuditEvent(device, 'ADMIN_OVERRIDE', oldSnapshot, {
      segment_id: device.segment_id,
      trust_score: device.trust_score,
      justification: override.justification,
      actor: override.actor || 'admin',
    });
  } catch (err) {
    logger.error('Failed to write ADMIN_OVERRIDE audit event', { error: err.message });
  }

  try {
    await applyFlowMod(device, 'MODIFY');
  } catch (err) {
    logger.error('Failed to apply flow-mod after admin override', { device_id, error: err.message });
  }

  broadcastUpdate(device);
  return { ...device };
}

module.exports = {
  onNewDevice,
  onBehavioralEvent,
  checkSegmentTransition,
  broadcastUpdate,
  applyAdminOverride,
};
