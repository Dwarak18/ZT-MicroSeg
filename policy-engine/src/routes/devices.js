'use strict';

/**
 * policy-engine/src/routes/devices.js
 *
 * Express router — device management REST API.
 *
 * Endpoints:
 *   POST   /devices/classify        — Register & classify a new device
 *   POST   /devices/:id/events      — Submit a behavioural event for a device
 *   GET    /devices/:id/state       — Retrieve current device state
 *   GET    /devices                 — List all registered devices
 *   POST   /devices/:id/override    — Admin override (requires justification)
 */

const { Router } = require('express');
const Joi = require('joi');

const logger = require('../logger');
const registry = require('../deviceRegistry');
const {
  onNewDevice,
  onBehavioralEvent,
  applyAdminOverride,
  describeDevice,
} = require('../policyEngine');

const router = Router();

// ---------------------------------------------------------------------------
// Validation schemas
// ---------------------------------------------------------------------------

const MAC_RE = /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/;

const classifySchema = Joi.object({
  device_id: Joi.string().pattern(MAC_RE).required().messages({
    'string.pattern.base': 'device_id must be a valid MAC address (XX:XX:XX:XX:XX:XX)',
  }),
  ip_address: Joi.string().ip({ version: ['ipv4', 'ipv6'] }).required(),
  device_type: Joi.string().max(64).required(),
  classification_confidence: Joi.number().min(0).max(1).default(0.50),
  baseline: Joi.object().default({}),
});

const eventSchema = Joi.object({
  event_type: Joi.string().valid('anomaly', 'normal').required(),
  severity: Joi.number().min(0).max(1).when('event_type', {
    is: 'anomaly',
    then: Joi.number().default(1.0),
    otherwise: Joi.forbidden(),
  }),
  metadata: Joi.object().default({}),
});

const overrideSchema = Joi.object({
  justification: Joi.string().min(10).max(500).required(),
  segment_id: Joi.string().valid(
    'iot_camera', 'iot_sensor', 'employee_laptop', 'server', 'quarantine', 'blocked'
  ),
  trust_score: Joi.number().min(0).max(1),
  actor: Joi.string().max(64).default('admin'),
}).or('segment_id', 'trust_score');

// ---------------------------------------------------------------------------
// Helper: validate and short-circuit on error
// ---------------------------------------------------------------------------

function validate(schema, data, res) {
  const { error, value } = schema.validate(data, { abortEarly: false, stripUnknown: true });
  if (error) {
    res.status(400).json({
      error: 'Validation failed',
      details: error.details.map((d) => d.message),
    });
    return { valid: false };
  }
  return { valid: true, value };
}

// ---------------------------------------------------------------------------
// POST /devices/classify
// ---------------------------------------------------------------------------

router.post('/classify', async (req, res) => {
  const { valid, value } = validate(classifySchema, req.body, res);
  if (!valid) return;

  value.device_id = value.device_id.toLowerCase();
  try {
    const record = await onNewDevice(value);
    logger.info('POST /devices/classify — device registered', { device_id: value.device_id });
    return res.status(201).json({ status: 'registered', device: record });
  } catch (err) {
    if (err.code === '23505' && err.constraint === 'device_state_pkey') {
      return res.status(409).json({
        error: 'Device already registered',
        device_id: value.device_id,
        hint: 'Use POST /devices/:id/override to update an existing device',
      });
    }
    logger.error('POST /devices/classify error', { error: err.message });
    return res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// POST /devices/:id/events
// ---------------------------------------------------------------------------

router.post('/:id/events', async (req, res) => {
  const device_id = req.params.id.toLowerCase();

  if (!MAC_RE.test(device_id)) {
    return res.status(400).json({ error: 'Invalid device_id format (must be MAC address)' });
  }

  if (!registry.has(device_id)) {
    return res.status(404).json({ error: 'Device not found', device_id });
  }

  const { valid, value } = validate(eventSchema, req.body, res);
  if (!valid) return;

  try {
    const updated = await onBehavioralEvent(device_id, value);
    return res.json({
      status: 'processed',
      device_id,
      trust_score: updated.trust_score,
      segment_id: updated.segment_id,
      state: updated.state,
      enforcement_status: updated.enforcement_status,
    });
  } catch (err) {
    logger.error('POST /devices/:id/events error', { device_id, error: err.message });
    return res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// GET /devices/:id/state
// ---------------------------------------------------------------------------

router.get('/:id/state', (req, res) => {
  const device_id = req.params.id.toLowerCase();

  if (!MAC_RE.test(device_id)) {
    return res.status(400).json({ error: 'Invalid device_id format' });
  }

  const device = registry.get(device_id);
  if (!device) {
    return res.status(404).json({ error: 'Device not found', device_id });
  }

  return res.json(describeDevice(device));
});

// ---------------------------------------------------------------------------
// GET /devices
// ---------------------------------------------------------------------------

router.get('/', (req, res) => {
  const devices = registry.getAll();

  // Support basic filtering via query params
  const { segment_id, state, device_type } = req.query;
  let filtered = devices;

  if (segment_id) filtered = filtered.filter((d) => d.segment_id === segment_id);
  if (state) filtered = filtered.filter((d) => d.state === state);
  if (device_type) filtered = filtered.filter((d) => d.device_type === device_type);

  return res.json({
    total: filtered.length,
    devices: filtered.map(describeDevice),
  });
});

// ---------------------------------------------------------------------------
// POST /devices/:id/override
// ---------------------------------------------------------------------------

router.post('/:id/override', async (req, res) => {
  const device_id = req.params.id.toLowerCase();

  if (!MAC_RE.test(device_id)) {
    return res.status(400).json({ error: 'Invalid device_id format' });
  }

  if (!registry.has(device_id)) {
    return res.status(404).json({ error: 'Device not found', device_id });
  }

  const { valid, value } = validate(overrideSchema, req.body, res);
  if (!valid) return;

  try {
    const updated = await applyAdminOverride(device_id, value);
    logger.warn('Admin override applied via REST', { device_id, override: value });
    return res.json({
      status: 'override_applied',
      device_id,
      segment_id: updated.segment_id,
      trust_score: updated.trust_score,
      state: updated.state,
      enforcement_status: updated.enforcement_status,
    });
  } catch (err) {
    logger.error('POST /devices/:id/override error', { device_id, error: err.message });
    return res.status(500).json({ error: err.message });
  }
});

module.exports = router;
