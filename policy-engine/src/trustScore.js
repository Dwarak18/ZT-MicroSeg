'use strict';

/**
 * policy-engine/src/trustScore.js
 *
 * O(1) trust-score update engine using a continuous decay + recovery model.
 *
 * Model equations
 * ---------------
 * Let T  = current trust score  ∈ [0.0, 1.0]
 * Let C  = score ceiling        ∈ [0.0, 1.0]
 * Let Δt = seconds since last update
 *
 * 1. Time-based passive recovery (always applied first):
 *      T += β × (C − T) × Δt
 *
 * 2a. Anomaly event (trust penalty):
 *      T ×= α ^ severity         (severity ∈ [0.0, 1.0]; default = 1.0)
 *
 * 2b. Normal / benign event (trust reinforcement):
 *      T += γ × (C − T)
 *
 * 3. Clamp result to [0.0, 1.0]
 *
 * Constants
 * ---------
 *   α (DECAY_ALPHA)     = 0.85  — multiplicative penalty base per anomaly
 *   β (RECOVERY_BETA)   = 0.01  — recovery rate per second toward ceiling
 *   γ (REINFORCE_GAMMA) = 0.02  — reinforcement pull toward ceiling on benign event
 */

const logger = require('./logger');

// ---------------------------------------------------------------------------
// Model constants
// ---------------------------------------------------------------------------

const DECAY_ALPHA = 0.85;
const RECOVERY_BETA = 0.01;
const REINFORCE_GAMMA = 0.02;

// ---------------------------------------------------------------------------
// Segment name → trust-score threshold mapping
// ---------------------------------------------------------------------------

/**
 * Map a raw trust score to a segment name.
 * The boundaries match the segmentCatalog score floors.
 *
 * @param {number} score — value in [0.0, 1.0]
 * @returns {string} segment name
 */
function scoreToSegment(score) {
  if (score >= 0.80) return 'server';         // highest-trust internal hosts
  if (score >= 0.65) return 'employee_laptop';
  if (score >= 0.50) return 'iot_sensor';
  if (score >= 0.35) return 'iot_camera';
  if (score >= 0.20) return 'quarantine';
  return 'blocked';
}

/**
 * Return the score ceiling for a given segment.
 * @param {string} segmentName
 * @returns {number}
 */
function segmentCeiling(segmentName) {
  const ceilings = {
    server: 1.00,
    employee_laptop: 0.95,
    iot_sensor: 0.80,
    iot_camera: 0.65,
    quarantine: 0.35,
    blocked: 0.20,
  };
  return ceilings[segmentName] ?? 0.50;
}

// ---------------------------------------------------------------------------
// Core update function — O(1) time & space
// ---------------------------------------------------------------------------

/**
 * Update the trust score of a device in place based on an incoming event.
 *
 * @param {object} device  — DeviceRecord (mutated in place)
 * @param {object} event   — behavioural event payload:
 *   {
 *     event_type : 'anomaly' | 'normal'   (required)
 *     severity   : number ∈ [0.0, 1.0]   (optional; default 1.0 for anomaly)
 *   }
 * @returns {object} { oldScore, newScore, delta, deltaT }
 */
function updateTrustScore(device, event) {
  const now = Date.now();
  const lastUpdate = device.last_score_update
    ? new Date(device.last_score_update).getTime()
    : now;

  // Δt in seconds (capped at 3600 s to prevent huge jumps after long gaps)
  const deltaT = Math.min((now - lastUpdate) / 1000, 3600);

  const ceiling = device.score_ceiling ?? segmentCeiling(device.segment_id ?? 'quarantine');
  let T = device.trust_score ?? 0.50;
  const oldScore = T;

  // ── Step 1: Time-based passive recovery ──────────────────────────────────
  T += RECOVERY_BETA * (ceiling - T) * deltaT;

  // ── Step 2: Event delta ───────────────────────────────────────────────────
  const eventType = (event.event_type || '').toLowerCase();

  if (eventType === 'anomaly') {
    const severity = typeof event.severity === 'number'
      ? Math.min(Math.max(event.severity, 0.0), 1.0)
      : 1.0;
    T *= Math.pow(DECAY_ALPHA, severity);

    logger.debug('Trust score anomaly penalty applied', {
      device_id: device.device_id,
      severity,
      before: oldScore.toFixed(4),
      after: T.toFixed(4),
    });
  } else {
    // 'normal', 'benign', or any other non-anomaly event
    T += REINFORCE_GAMMA * (ceiling - T);

    logger.debug('Trust score benign reinforcement applied', {
      device_id: device.device_id,
      before: oldScore.toFixed(4),
      after: T.toFixed(4),
    });
  }

  // ── Step 3: Clamp ─────────────────────────────────────────────────────────
  T = Math.min(Math.max(T, 0.0), 1.0);

  // ── Mutate device in place ────────────────────────────────────────────────
  device.trust_score = T;
  device.last_score_update = new Date(now).toISOString();

  return { oldScore, newScore: T, delta: T - oldScore, deltaT };
}

module.exports = {
  DECAY_ALPHA,
  RECOVERY_BETA,
  REINFORCE_GAMMA,
  updateTrustScore,
  scoreToSegment,
  segmentCeiling,
};
