'use strict';

const logger = require('./logger');
const registry = require('./deviceRegistry');
const { updateTrustScore, segmentCeiling } = require('./trustScore');
const { getDefaultSegment, getSegmentPolicy } = require('./segmentCatalog');
const { checkSegmentTransition } = require('./segmentDecision');
const { applyFlowMod, getSubmittedFlows, hasSubmittedPolicy } = require('./enforcement');
const { saveDeviceState } = require('./auditLog');
const { broadcast } = require('./websocket');

const pendingDecisions = new Map();
const enforcementStatus = new Map();

async function withDeviceDecision(deviceId, decide) {
  // Keep database writes and controller updates ordered for each device.
  const previous = pendingDecisions.get(deviceId) ?? Promise.resolve();
  const result = previous.catch(() => {}).then(decide);
  pendingDecisions.set(deviceId, result);
  try {
    return await result;
  } finally {
    if (pendingDecisions.get(deviceId) === result) pendingDecisions.delete(deviceId);
  }
}

function initialTrustFromConfidence(confidence) {
  if (confidence >= 0.85) return 0.70;
  if (confidence >= 0.60) return 0.55;
  return 0.40;
}

function setSegment(device, segmentId) {
  device.segment_id = segmentId;
  device.state = segmentId === 'blocked' ? 'blocked'
    : segmentId === 'quarantine' ? 'quarantined' : 'active';
  device.score_ceiling = segmentCeiling(
    segmentId === 'quarantine' ? getDefaultSegment(device.device_type) : segmentId,
  );
}

async function publishDecision(device, events, flowAction) {
  const snapshot = await saveDeviceState(device, events, { registration: flowAction === 'ADD' });
  registry.set(snapshot.device_id, snapshot);
  if (flowAction) {
    enforcementStatus.set(snapshot.device_id, 'pending');
    enforcementStatus.set(snapshot.device_id, await applyFlowMod(snapshot, flowAction));
  }
  broadcastUpdate(snapshot);
  return describeDevice(snapshot);
}

function describeDevice(device) {
  return { ...device, enforcement_status: enforcementStatus.get(device.device_id) ?? 'pending' };
}

async function reconcileEnforcement() {
  const devices = registry.getAll();
  if (devices.length === 0) return;

  let flows;
  try {
    flows = await getSubmittedFlows();
  } catch {
    // A missing controller or datapath is an enforcement failure, even
    // while the policy API and its database are healthy.
    for (const device of devices) {
      if (pendingDecisions.has(device.device_id) || registry.get(device.device_id) !== device) continue;
      if (enforcementStatus.get(device.device_id) === 'failed') continue;
      enforcementStatus.set(device.device_id, 'failed');
      broadcastUpdate(device);
    }
    return;
  }

  for (const device of devices) {
    const id = device.device_id;
    if (pendingDecisions.has(id) || registry.get(id) !== device) continue;
    await withDeviceDecision(id, async () => {
      const before = enforcementStatus.get(id);
      const status = hasSubmittedPolicy(device, flows) ? 'submitted' : await applyFlowMod(device, 'MODIFY');
      enforcementStatus.set(id, status);
      if (before !== status) broadcastUpdate(device);
    });
  }
}

async function onNewDevice(classificationResult) {
  const { device_id, ip_address, device_type, classification_confidence = 0.50, baseline = {} } =
    classificationResult;

  return withDeviceDecision(device_id, async () => {
    const classSegment = getDefaultSegment(device_type);
    const policy = getSegmentPolicy(classSegment);
    const trustScore = Math.min(initialTrustFromConfidence(classification_confidence), policy.score_ceiling);
    const segmentId = trustScore < policy.score_floor ? 'quarantine' : classSegment;
    const now = new Date().toISOString();
    const device = {
      device_id,
      ip_address,
      device_type,
      classification_confidence,
      first_seen: now,
      last_seen: now,
      last_score_update: now,
      trust_score: trustScore,
      baseline,
    };
    setSegment(device, segmentId);

    return publishDecision(device, [{
      type: 'DEVICE_REGISTERED',
      oldValue: null,
      newValue: { segment_id: segmentId, trust_score: trustScore, device_type },
    }], 'ADD');
  });
}

async function onBehavioralEvent(deviceId, event) {
  return withDeviceDecision(deviceId, async () => {
    const current = registry.get(deviceId);
    if (!current) throw new Error('Device not found in registry: ' + deviceId);

    const device = { ...current };
    updateTrustScore(device, event);
    device.last_seen = device.last_score_update;

    const events = [{
      type: 'TRUST_SCORE_UPDATE',
      oldValue: { trust_score: current.trust_score },
      newValue: {
        trust_score: device.trust_score,
        event_type: event.event_type,
        severity: event.severity,
      },
    }];

    const transition = checkSegmentTransition(device);
    if (transition.changed) {
      setSegment(device, transition.newSegment);
      events.push({
        type: 'SEGMENT_TRANSITION',
        oldValue: { segment_id: current.segment_id },
        newValue: { segment_id: device.segment_id, trust_score: device.trust_score },
      });
      logger.info('Segment transition triggered', {
        device_id: deviceId,
        old_segment: current.segment_id,
        new_segment: device.segment_id,
      });
    }

    return publishDecision(device, events, transition.changed ? 'MODIFY' : undefined);
  });
}

function broadcastUpdate(device) {
  broadcast({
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
      enforcement_status: describeDevice(device).enforcement_status,
    },
  });
}

async function applyAdminOverride(deviceId, override) {
  return withDeviceDecision(deviceId, async () => {
    const current = registry.get(deviceId);
    if (!current) throw new Error('Device not found: ' + deviceId);

    const device = { ...current, last_seen: new Date().toISOString() };
    if (override.segment_id) setSegment(device, override.segment_id);
    if (typeof override.trust_score === 'number') {
      device.trust_score = Math.min(Math.max(override.trust_score, 0), 1);
      device.last_score_update = device.last_seen;
    }

    return publishDecision(device, [{
      type: 'ADMIN_OVERRIDE',
      oldValue: {
        segment_id: current.segment_id,
        trust_score: current.trust_score,
        state: current.state,
      },
      newValue: {
        segment_id: device.segment_id,
        trust_score: device.trust_score,
        justification: override.justification,
        actor: override.actor || 'admin',
      },
    }], 'MODIFY');
  });
}

module.exports = {
  onNewDevice,
  onBehavioralEvent,
  checkSegmentTransition,
  broadcastUpdate,
  applyAdminOverride,
  describeDevice,
  reconcileEnforcement,
};
