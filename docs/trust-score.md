# 📊 Trust Score Model — ZT-MicroSeg

> The mathematical model behind continuous, decaying device trust in ZT-MicroSeg.

---

## Table of Contents

- [Philosophy](#philosophy)
- [Trust Score Definition](#trust-score-definition)
- [State Machine](#state-machine)
- [Decay & Recovery Formula](#decay--recovery-formula)
- [Event Table](#event-table)
- [Implementation](#implementation)
- [Performance Note](#performance-note)

---

## Philosophy

Trust in ZT-MicroSeg is **not binary**. A device isn't "trusted" or "untrusted" — it has a **continuous score between 0.0 and 1.0** that:

- **Decays** when the device exhibits anomalous behavior
- **Recovers** gradually when the device maintains consistent normal behavior
- **Determines** which micro-segment the device is placed in

This avoids the **binary flip-flop problem** that naive systems have:
> Device gets flagged once → permanently locked out → generates support tickets → security team disables the system

---

## Trust Score Definition

```
Trust Score: T ∈ [0.0, 1.0]
  1.0 = Fully trusted (established normal baseline)
  0.7 = Default new device (no history)
  0.4 = Review/grace state (anomalies detected)
  0.2 = Quarantined (persistent anomalous behavior)
  0.0 = Blocked
```

### Segment Thresholds

| Trust Score Range | Micro-Segment | Access Level |
|---|---|---|
| `0.85 – 1.0` | **Trusted** | Full access per device class policy |
| `0.60 – 0.85` | **Standard** | Normal operations, monitored |
| `0.40 – 0.60` | **Review** | Limited access; alert generated; human review queued |
| `0.20 – 0.40` | **Quarantine** | Internet-only or NVR-only; no lateral movement |
| `0.0 – 0.20` | **Blocked** | No network access |

---

## State Machine

```
                         ┌─────────────────────────────────────────┐
                         │                                         │
        New Device       ▼                                         │
            │      ┌──────────┐   sustained normal behavior        │
            │      │ STANDARD │ ────────────────────────────────► TRUSTED
            ▼      │  (0.6)   │                                     │
      ┌──────────┐ └────┬─────┘                                     │
      │  (0.7)   │      │ anomaly detected                          │
      │  Initial │      ▼                                           │
      └────┬─────┘ ┌──────────┐   sustained anomalies              │
           │       │  REVIEW  │ ──────────────────────────► QUARANTINE
           │       │  (0.45)  │                                     │
           │       └────┬─────┘   cleared / human approved          │
           │            │ ──────────────────────────────────────────┘
           │            ▼ persistent / severe
           │      ┌──────────┐
           └─────►│QUARANTINE│
                  │  (0.25)  │
                  └────┬─────┘
                       │ critical violation
                       ▼
                  ┌──────────┐
                  │ BLOCKED  │ ← Requires manual admin override to exit
                  │  (0.05)  │
                  └──────────┘
```

---

## Decay & Recovery Formula

### O(1) Incremental Update

The trust score is updated **per event** using an incremental formula — never a full recompute over history.

#### Decay (on anomalous event):

```
T_new = T_old × α^severity

where:
  α      = decay_base = 0.85   (configurable)
  severity ∈ {1, 2, 3}        (minor, major, critical)

Examples:
  Minor anomaly (severity=1):   T_new = T_old × 0.85
  Major anomaly (severity=2):   T_new = T_old × 0.85² = T_old × 0.7225
  Critical anomaly (severity=3): T_new = T_old × 0.85³ = T_old × 0.6141
```

#### Recovery (on normal behavior, time-based):

```
T_new = T_old + β × (T_max - T_old) × Δt

where:
  β    = recovery_rate = 0.01  (per second, configurable)
  T_max = segment ceiling (e.g., 1.0 for Trusted segment)
  Δt   = time since last event (seconds)
```

This is an **exponential approach** toward the ceiling — recovery slows as it nears the ceiling, preventing overshoot.

#### Composite formula (event + time recovery):

```
On each event:
  1. Apply time-based recovery since last update:
     T = T + β × (T_max - T) × Δt

  2. Apply event delta:
     if anomaly:  T = T × α^severity
     if normal:   T = T + γ × (T_max - T)    [γ = positive reinforcement, 0.02]

  3. Clamp:
     T = max(0.0, min(1.0, T))
```

---

## Event Table

### Anomaly Events (Decay)

| Event | Severity | Description |
|---|---|---|
| Port scan detected | 3 (Critical) | Device scanning internal hosts |
| Protocol violation | 2 (Major) | Unexpected protocol for device class |
| New destination IP (outside class baseline) | 1 (Minor) | First connection to unusual destination |
| Traffic volume spike (>5σ from baseline) | 2 (Major) | Unusual data exfiltration pattern |
| DNS query to known malicious domain | 3 (Critical) | C2 communication indicator |
| New external connection | 1 (Minor) | IoT device connecting to new cloud endpoint |
| Failed authentication (repeated) | 2 (Major) | Credential brute force indicator |

### Normal Behavior Events (Recovery)

| Event | Reinforcement | Description |
|---|---|---|
| Expected protocol flow | +γ | Device using expected protocols |
| Expected destination contacted | +γ | Known-good destination for device class |
| Consistent traffic cadence | +γ | Regular heartbeat matches device class |
| Session within normal duration | +γ | Flow duration within baseline range |
| Passed behavioral check (hourly) | +γ×2 | Passed automated behavioral audit |

---

## Implementation

### Data Structure (Policy Engine)

```javascript
// Device record in policy engine
{
  device_id: "aa:bb:cc:dd:ee:ff",
  device_type: "ip_camera",
  segment: "QUARANTINE",
  trust_score: 0.34,
  score_ceiling: 0.60,       // current segment ceiling
  last_updated: 1720385000,  // Unix timestamp
  baseline: {
    avg_bytes_per_flow: 1200000,
    top_destinations: ["192.168.1.100"],   // NVR IP
    expected_protocols: ["RTSP", "HTTP"],
    flow_rate_per_min: 2.3
  },
  event_history_hash: "sha256:abc123..."  // hash of last audit log entry
}
```

### Score Update (Node.js)

```javascript
function updateTrustScore(device, event) {
  const now = Date.now() / 1000;
  const Δt = now - device.last_updated;

  // Step 1: Time-based recovery
  const β = 0.01;
  device.trust_score += β * (device.score_ceiling - device.trust_score) * Δt;

  // Step 2: Event delta
  const α = 0.85;
  const γ = 0.02;
  if (event.type === 'anomaly') {
    device.trust_score *= Math.pow(α, event.severity);
  } else if (event.type === 'normal') {
    device.trust_score += γ * (device.score_ceiling - device.trust_score);
  }

  // Step 3: Clamp
  device.trust_score = Math.max(0.0, Math.min(1.0, device.trust_score));
  device.last_updated = now;

  // Step 4: Check segment transition
  checkSegmentTransition(device);
}
```

### Segment Transition

```javascript
function checkSegmentTransition(device) {
  const newSegment = scoreToSegment(device.trust_score);
  if (newSegment !== device.segment) {
    device.segment = newSegment;
    device.score_ceiling = segmentCeiling(newSegment);
    emitOpenFlowUpdate(device);   // push enforcement update
    writeAuditLog(device, 'segment_change');
  }
}
```

---

## Performance Note

> **Deliberate design decision: O(1) per event.**

Trust score recalculation is an **incremental update, not a recompute over history**. The formula requires only:
- Current score (`T_old`)
- Current timestamp (for `Δt`)
- Event type and severity

No historical replay. No database read. Constant-time operation.

Mention this explicitly in your report as a deliberate engineering trade-off chosen for scalability — the same pattern used in streaming systems (EWMA, Bloom filters, HyperLogLog) where approximation with bounded memory beats exact computation with unbounded cost.
