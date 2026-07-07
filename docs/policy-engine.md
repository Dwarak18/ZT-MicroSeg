# ⚙️ Policy Engine — ZT-MicroSeg

> Segment assignment logic, data model, and enforcement interface for the ZT-MicroSeg policy engine.

---

## Table of Contents

- [Overview](#overview)
- [Data Model](#data-model)
- [Segment Catalog](#segment-catalog)
- [Assignment Logic](#assignment-logic)
- [Trust Score Integration](#trust-score-integration)
- [Enforcement Interface](#enforcement-interface)
- [REST API Reference](#rest-api-reference)
- [Performance Design](#performance-design)

---

## Overview

The **Policy Engine** is the central decision point of ZT-MicroSeg. It:

1. Receives device classifications from the Classification Service
2. Assigns devices to micro-segments using least-privilege defaults
3. Manages per-device trust scores (see [trust-score.md](trust-score.md))
4. Emits enforcement rules to the SDN simulation layer
5. Serves real-time state to the dashboard via WebSocket

---

## Data Model

### Device Record

```typescript
interface DeviceRecord {
  device_id: string;          // MAC address (primary key)
  ip_address: string;         // Current DHCP-assigned IP
  device_type: DeviceType;    // Classified device type
  segment_id: string;         // Current micro-segment
  trust_score: number;        // Float [0.0 - 1.0]
  score_ceiling: number;      // Max score allowed in current segment
  classification_confidence: number;  // [0.0 - 1.0] from classifier
  first_seen: Date;
  last_seen: Date;
  last_score_update: Date;
  baseline: BehavioralBaseline;
  state: DeviceState;
  audit_hash: string;         // Hash of last audit log entry
}
```

### Behavioral Baseline

```typescript
interface BehavioralBaseline {
  avg_bytes_per_flow: number;
  avg_flows_per_minute: number;
  top_destination_ips: string[];     // Top 10 by frequency
  top_destination_ports: number[];
  expected_protocols: string[];
  avg_flow_duration_seconds: number;
  traffic_cadence_pattern: 'periodic' | 'bursty' | 'streaming' | 'interactive';
  baseline_established: boolean;     // False until enough data collected
  baseline_window_start: Date;
}
```

### Device State

```typescript
type DeviceState =
  | 'INITIALIZING'    // Just joined, no baseline yet
  | 'LEARNING'        // Building behavioral baseline
  | 'MONITORING'      // Normal operation
  | 'REVIEW'          // Anomalies detected, human review queued
  | 'QUARANTINED'     // Severely anomalous, heavily restricted
  | 'BLOCKED'         // Denied all access
  | 'APPROVED';       // Human manually approved after review
```

---

## Segment Catalog

Segments are pre-defined based on **device class**. Each segment has:
- **Allowed protocols** — whitelist of Layer 4 protocols and ports
- **Allowed destinations** — whitelist of IP ranges/specific hosts
- **Score floor** — devices below this score trigger downgrade
- **Score ceiling** — max trust score achievable in this segment

### Default Segment Definitions

```yaml
segments:
  iot_camera:
    description: "IP cameras and video surveillance devices"
    allowed_protocols: [RTSP, HTTP, HTTPS]
    allowed_destinations:
      - "192.168.1.100/32"   # NVR server only
    denied_destinations:
      - "0.0.0.0/0"          # Everything else blocked
    score_ceiling: 0.85
    score_floor: 0.30
    inter_segment_allowed: []

  iot_sensor:
    description: "IoT sensors (temperature, motion, etc.)"
    allowed_protocols: [MQTT, CoAP, HTTP]
    allowed_destinations:
      - "10.0.0.1/32"        # MQTT broker only
    score_ceiling: 0.80
    score_floor: 0.25
    inter_segment_allowed: []

  employee_laptop:
    description: "Corporate employee laptops"
    allowed_protocols: [HTTPS, HTTP, SSH, DNS, SMTP, IMAP]
    allowed_destinations:
      - "0.0.0.0/0"          # Internet allowed
    denied_destinations:
      - "10.0.0.0/8"         # No direct access to server segment
    score_ceiling: 1.0
    score_floor: 0.50
    inter_segment_allowed: ["shared_printer"]

  server:
    description: "Internal application servers"
    allowed_protocols: [HTTPS, HTTP, SSH, DB_PROTOCOLS]
    allowed_destinations:
      - "10.0.0.0/8"         # Internal only
    score_ceiling: 1.0
    score_floor: 0.70
    inter_segment_allowed: ["employee_laptop", "db_server"]

  quarantine:
    description: "Devices with anomalous behavior"
    allowed_protocols: [DNS, HTTP, HTTPS]
    allowed_destinations:
      - "8.8.8.8/32"         # DNS only
      - "0.0.0.0/0"          # HTTP/HTTPS to internet allowed (for updates)
    denied_destinations:
      - "10.0.0.0/8"         # No internal access at all
    score_ceiling: 0.45
    score_floor: 0.0
    inter_segment_allowed: []

  blocked:
    description: "Fully blocked devices"
    allowed_protocols: []
    allowed_destinations: []
    score_ceiling: 0.20
    score_floor: 0.0
    inter_segment_allowed: []
```

---

## Assignment Logic

### New Device Assignment

```
1. Receive classification: { device_id, device_type, confidence }

2. Look up default segment for device_type:
     segment = SEGMENT_CATALOG[device_type]

3. Set initial trust score based on confidence:
     if confidence >= 0.85: trust_score = 0.70   (Standard range)
     if confidence >= 0.60: trust_score = 0.55   (Review range - more monitoring)
     if confidence < 0.60:  trust_score = 0.40   (Review range - low confidence)
     
4. Set state = LEARNING (collect behavioral baseline before full enforcement)

5. Emit OpenFlow rules for initial segment

6. Write audit log entry (genesis record)
```

### Segment Transition Rules

```
TRUSTED (score ≥ 0.85)
  → STANDARD: score drops below 0.85 (anomaly detected)

STANDARD (0.60 ≤ score < 0.85)
  → TRUSTED: score rises above 0.85 (sustained normal behavior)
  → REVIEW: score drops below 0.60 (anomalies detected)

REVIEW (0.40 ≤ score < 0.60)
  → STANDARD: score rises above 0.60 (cleared automatically)
  → QUARANTINE: score drops below 0.40 OR human escalation
  → Alert generated; human review queued

QUARANTINE (0.20 ≤ score < 0.40)
  → REVIEW: manual admin override + score raised
  → BLOCKED: score drops below 0.20 OR critical violation

BLOCKED (score < 0.20)
  → QUARANTINE: ONLY via manual admin override with justification
```

---

## Trust Score Integration

The Policy Engine delegates trust score math to the trust score module (see [trust-score.md](trust-score.md)).

**Integration points:**

```javascript
// On behavioral event from fingerprint-agent
policyEngine.onBehavioralEvent(device_id, event) {
  const device = deviceRegistry.get(device_id);
  trustScoreModule.update(device, event);   // O(1) incremental update
  
  const transition = checkSegmentTransition(device);
  if (transition) {
    enforcementLayer.applyFlowMod(device);  // update SDN rules
    auditLog.write(device, 'segment_change', transition);
    dashboard.broadcast(device);            // real-time update
  }
}
```

---

## Enforcement Interface

The policy engine communicates segment rules to the enforcement layer (Mininet/Ryu) via **OpenFlow flow-mod messages**.

### Flow Mod Schema

```json
{
  "command": "ADD | DELETE | MODIFY",
  "match": {
    "in_port": 3,
    "eth_src": "aa:bb:cc:dd:ee:ff",
    "dl_type": 2048
  },
  "actions": [
    { "type": "OUTPUT", "port": 5 }
  ],
  "priority": 100,
  "idle_timeout": 300,
  "hard_timeout": 0,
  "cookie": 12345
}
```

### Flow-level Caching

> **Key performance decision:** Policy decisions are cached **per flow** (5-tuple: src_ip, dst_ip, src_port, dst_port, protocol), not per packet.

- First packet of a new flow → Policy Engine lookup → cache decision for flow lifetime
- Subsequent packets of same flow → forwarded by switch without consulting Policy Engine
- Flow table timeout: 300 seconds (idle) — re-evaluated on next flow

This prevents the policy engine from becoming a per-packet bottleneck.

---

## REST API Reference

### POST `/devices/classify`
Register a newly classified device.

**Request:**
```json
{
  "device_id": "aa:bb:cc:dd:ee:ff",
  "device_type": "ip_camera",
  "confidence": 0.87,
  "features": { ... }
}
```

**Response:**
```json
{
  "device_id": "aa:bb:cc:dd:ee:ff",
  "segment": "iot_camera",
  "trust_score": 0.70,
  "state": "LEARNING"
}
```

---

### POST `/devices/:id/events`
Submit a behavioral event for trust score update.

**Request:**
```json
{
  "event_type": "anomaly",
  "severity": 2,
  "description": "Protocol violation: unexpected SSH connection",
  "flow": {
    "src_ip": "192.168.1.50",
    "dst_ip": "192.168.1.5",
    "dst_port": 22,
    "protocol": "TCP"
  }
}
```

---

### GET `/devices/:id/state`
Get current device state, segment, and trust score.

### GET `/devices`
List all registered devices with current state.

### POST `/devices/:id/override`
Admin override — manually set segment or unblock device (requires audit justification).

### WebSocket `/ws`
Subscribe to real-time device state updates for dashboard.

---

## Performance Design

| Concern | Solution |
|---|---|
| Per-packet policy lookup | Flow-level caching in OpenFlow switch |
| Trust score recompute cost | O(1) incremental formula (no history replay) |
| Device registry read latency | In-memory registry; PostgreSQL only for persistence/audit |
| Dashboard update volume | WebSocket broadcast only on state changes (not polling) |
| Segment rule update latency | Async OpenFlow flow-mod; non-blocking to event loop |
