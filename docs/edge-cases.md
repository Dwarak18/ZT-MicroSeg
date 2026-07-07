# 🔥 Edge Cases — ZT-MicroSeg

> Explicit analysis of failure modes, adversarial scenarios, and design mitigations.

---

## Table of Contents

- [Fingerprint Spoofing](#1-fingerprint-spoofing)
- [Legitimate Behavior Drift](#2-legitimate-behavior-drift)
- [Policy Engine Bottleneck](#3-policy-engine-bottleneck)
- [Cold Start Problem](#4-cold-start-problem)
- [MAC Address Spoofing](#5-mac-address-spoofing)
- [Classifier Low Confidence](#6-classifier-low-confidence)
- [Hash Chain Tampering](#7-hash-chain-tampering)
- [Mininet / SDN Limitations](#8-mininet--sdn-limitations)
- [Summary Table](#summary-table)

---

## 1. Fingerprint Spoofing

### Threat
An attacker device **clones a known trusted device's fingerprint** — DHCP Option 55, TLS JA3, TCP/IP parameters — to be classified as a trusted device type (e.g., mimics a known printer to get into the printer micro-segment).

### Why It's Realistic
DHCP options are trivially configurable. JA3 can be spoofed by using a different TLS library. TCP/IP parameters can be adjusted via kernel settings. An attacker with basic knowledge can replicate most fingerprint signals.

### What ZT-MicroSeg Does

**Fingerprint alone does not determine access.** Even a perfect fingerprint clone will be caught by the behavioral layer:

```
Attacker clones printer fingerprint
        │
        ▼
Classified as: "office_printer" ✓ (spoofing works)
        │
        ▼
Assigned to: printer segment (restricted)
        │
        ▼
Behavioral monitoring starts...
        │
  Attacker behavior ≠ printer baseline:
  ├── Port scanning → CRITICAL anomaly → T × 0.85³
  ├── SSH connections → MAJOR anomaly
  ├── High destination diversity → MINOR anomaly
  └── DNS query bursts → MINOR anomaly
        │
        ▼
Trust score drops rapidly → QUARANTINE within minutes
```

**Key principle:** *Spoofing the identity doesn't spoof the behavior.*

### Remaining Gap
A sophisticated attacker who **also mimics the behavioral pattern** (e.g., sending only RTSP-like traffic to the NVR IP) could evade detection for longer. This is an **acknowledged limitation** of behavioral fingerprinting — it's an arms race.

**Mitigation:** Combine fingerprint + behavior + cryptographic device identity (certificates) in a production system.

---

## 2. Legitimate Behavior Drift

### Threat
A trusted device **legitimately changes its behavior** — a laptop starts using a new SaaS tool, a camera firmware update changes its TLS fingerprint, an IoT sensor starts sending to a new cloud endpoint. The system incorrectly flags this as an anomaly and quarantines a legitimate device.

### Why It Hurts
False positives that quarantine legitimate devices:
- Create user frustration and support tickets
- Cause security teams to disable the system ("alert fatigue")
- This is why binary trust systems fail in production

### What ZT-MicroSeg Does

**Three-layer mitigation:**

#### Layer 1: Grace/Review State (Not Instant Lockout)
```
Normal anomaly detection:
  Score drops to REVIEW range (0.40–0.60)
  → Device gets LIMITED access, not zero access
  → Alert generated for human review
  → 24-hour review window before escalation to QUARANTINE

NOT:
  Anomaly detected → immediate QUARANTINE (causes false positive pain)
```

#### Layer 2: Slow Decay for First N Anomalies
```
For first 3 anomaly events in a 24-hour window:
  Decay applied at 50% strength (α_reduced = 0.92 instead of 0.85)
  
For anomaly events 4+:
  Full decay applied (α = 0.85)
```
This gives the device a chance to demonstrate the anomaly is transient.

#### Layer 3: Baseline Adaptation
```
If device consistently shows new behavior for > 72 hours without critical anomalies:
  Baseline update triggered (requires human approval in REVIEW state)
  New behavior incorporated into behavioral profile
```

### Remaining Gap
The 72-hour baseline adaptation window creates a **72-hour exploitation window** for a sophisticated attacker doing slow behavioral migration. This is an accepted trade-off — configurable per security policy.

---

## 3. Policy Engine Bottleneck

### Threat
Every network packet consults the policy engine, creating a **single point of failure and performance bottleneck** that slows the entire network.

### Why It's a Real Risk
A naive implementation that evaluates policy per-packet would:
- Add milliseconds of latency to every packet
- Create a CPU bottleneck that scales with traffic volume
- Become an attractive DoS target (overwhelm with traffic → deny network service)

### What ZT-MicroSeg Does

**Two-layer solution:**

#### Layer 1: Flow-Level Enforcement Caching
```
OpenFlow switch behavior:
  New flow (first packet):
    → Flow table MISS → consult Policy Engine (Ryu controller)
    → Policy Engine decision: ALLOW or DENY
    → Flow rule installed in switch with idle_timeout=300s
  
  Subsequent packets (same 5-tuple):
    → Flow table HIT → forwarded/dropped by switch hardware
    → Policy Engine NOT consulted
    → O(1) switch forwarding, NOT O(n) policy evaluation
```

#### Layer 2: In-Memory Device Registry
```
Policy Engine maintains device state in-memory (not per-query DB reads):
  - Device registry: HashMap<device_id, DeviceRecord>
  - Segment rules: loaded into memory at startup
  - DB writes: async, only for audit log persistence
  
New flow lookup:
  1. Extract src_mac from packet → O(1) HashMap lookup
  2. Get device segment from DeviceRecord
  3. Check segment rules (in-memory) → O(1)
  4. Install flow rule → async
  Total: sub-millisecond
```

#### Mitigation for DoS via Flow Table Exhaustion
```
Per-device flow rate limit:
  Max 100 new flows/second per device
  Exceeded → device flagged as anomalous (port scan behavior)
  Circuit breaker: device temporarily rate-limited at OpenFlow level
```

---

## 4. Cold Start Problem

### Threat
A **new device has no behavioral baseline**. The system cannot distinguish a legitimate new device from a malicious new device. Assigning "trusted" status immediately would be insecure; assigning "quarantine" would block all new devices.

### What ZT-MicroSeg Does

**Learning state with time-bound access:**

```
New device joins:
  State: LEARNING
  Trust score: 0.70 (if classifier confidence ≥ 0.85)
              0.55 (if classifier confidence 0.60–0.85)
              0.40 (if classifier confidence < 0.60)
  
  Access: Segment policy applies, but enforcement is PERMISSIVE:
    - Allowed list is honored
    - Denied list is NOT yet enforced (device learning normal patterns)
    - Anomaly events ARE scored but at 25% weight
  
  After 1 hour of data collection (configurable):
    Baseline is established
    State transitions to MONITORING
    Full enforcement begins
    Anomaly scoring at 100% weight
```

### Risk Acknowledgment
The 1-hour learning window creates an exploitation window for attackers who join the network and immediately act. Configurable trade-off: shorter window = weaker baseline = more false positives.

---

## 5. MAC Address Spoofing

### Threat
An attacker **spoofs a known-good device's MAC address** to inherit its trust score and segment assignment.

### What ZT-MicroSeg Does

**MAC is not the sole identity anchor:**

```
Device identity = MAC + Fingerprint + Behavioral baseline

If MAC spoofed:
  ├── Fingerprint mismatch → classification confidence drops → lower initial trust
  ├── Behavioral mismatch → same as fingerprint spoofing scenario (Section 1)
  └── Duplicate MAC alert → two devices with same MAC seen simultaneously → CRITICAL anomaly
```

**Duplicate MAC detection:**
```
DHCP server sees DISCOVER from MAC aa:bb:cc:dd:ee:ff
  → Already active lease exists for this MAC
  → ALERT: possible MAC spoofing
  → Both devices scored with anomaly events
  → Human review triggered
```

### Remaining Gap
If the legitimate device goes offline before the attacker joins, there's no duplicate MAC conflict. The attacker still has to match behavioral baseline.

---

## 6. Classifier Low Confidence

### Threat
The ML classifier returns a **low-confidence classification** (e.g., 0.45 confidence that a device is an IoT sensor). Incorrect segment assignment from bad classification puts the device in the wrong trust boundary.

### What ZT-MicroSeg Does

```
Confidence-based initial trust score:
  confidence ≥ 0.85 → trust_score = 0.70 (standard range)
  confidence 0.60–0.85 → trust_score = 0.55 (review range, human notified)
  confidence < 0.60 → trust_score = 0.40 (review range, admin must approve)

Low confidence → assignment to more restrictive segment:
  Confidence < 0.60 → assign MOST RESTRICTIVE segment for that device class
                      regardless of what classification says
```

**Alert generated for all low-confidence classifications.**

---

## 7. Hash Chain Tampering

### Threat
An attacker with database access **modifies the audit log** to erase evidence of a compromise (covering tracks).

### What ZT-MicroSeg Does

**Hash-chained audit records:**

```
Record N:
  { timestamp, device_id, event, old_value, new_value, prev_hash: hash(N-1) }
  record_hash = SHA-256(timestamp + device_id + event + old_value + new_value + prev_hash)

If Record M is tampered:
  record_hash(M) changes
  prev_hash reference in Record M+1 no longer matches
  All subsequent records in the chain are invalidated
  → Chain integrity check fails → tampering detected
```

**Chain integrity verification:**
- Automated hourly integrity check
- Alert if any break in hash chain detected

### Remaining Gap
An attacker with DB access who **re-hashes the entire chain from the tampered point forward** can successfully tamper. Mitigation requires an external hash anchor (e.g., writing the chain tip hash to an external immutable ledger) — out of scope for this PoC.

---

## 8. Mininet / SDN Limitations

### Threat
Mininet is a **simulation** — it does not represent real hardware switch behavior. The enforcement layer is the least realistic part of the system.

### Acknowledged Limitations

| Limitation | Impact |
|---|---|
| Mininet uses software switching (OvS) | Performance profiles differ from real ASIC-based switches |
| No real VLAN/802.1Q hardware | Real enforcement would require hardware SDN switches or firewall APIs |
| Single-host topology | Real networks have multiple physical switches, VLANs, routers |
| OpenFlow 1.3 only | Many real switches use vendor-specific APIs |

### Honest Framing for Report
> "The enforcement simulation demonstrates the **control plane logic** — segment assignment, flow rule generation, and dynamic re-segmentation. The enforcement layer itself is implemented in Mininet/OpenFlow as a simulation vehicle, not a production deployment. Real deployment would target hardware SDN controllers (e.g., Cisco APIC, VMware NSX) or would apply rules via firewall APIs (iptables, nftables, cloud security groups)."

---

## Summary Table

| Edge Case | Detection Method | Response | Gap / Trade-off |
|---|---|---|---|
| Fingerprint spoofing | Behavioral baseline mismatch | Trust score decay → quarantine | Slow behavioral mimicry evades longer |
| Legitimate behavior drift | Grace/review state + baseline adaptation | 24-hour review window; human approval | 72-hour exploitation window during adaptation |
| Policy engine bottleneck | Flow-level caching + in-memory registry | Sub-millisecond lookup per new flow | Flow table exhaustion DoS still possible |
| Cold start | Learning state with permissive enforcement | 1-hour baseline collection window | 1-hour exploitation window |
| MAC spoofing | Duplicate MAC detection + fingerprint cross-check | CRITICAL anomaly; both devices penalized | Offline legitimate device = no duplicate detection |
| Low classifier confidence | Confidence-based trust score + restrictive default | Human review required for low-confidence | ML classifier is weakest link overall |
| Hash chain tampering | Hourly integrity check | Alert on chain break | Full re-hash by DB admin evades detection |
| SDN enforcement gaps | N/A (acknowledged PoC limitation) | Explicit scoping in documentation | Not suitable for production without hardware |
