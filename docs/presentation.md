# ZT-MicroSeg Presentation
### Zero Trust Micro-Segmentation Engine with Behavioral Device Fingerprinting

---

## Slide 1: Title

# ZT-MicroSeg
### *Zero Trust Micro-Segmentation Engine with Behavioral Device Fingerprinting*

**Presenter:** [Your Name]
**Date:** July 2026

> **Speaker Notes:** Welcome everyone. Today I'll walk you through ZT-MicroSeg — a system that enforces Zero Trust network access control for every device on your network, including IoT devices that can't run agents, using only passive packet observation and continuous behavioral scoring.

---

## Slide 2: The Problem — Perimeter Security is Dead

### The Castle-and-Moat Model Fails

- 🏰 **Old assumption:** Harden the border → trust everything inside
- 💀 **Reality:** Attackers are already inside — via phishing, supply chains, compromised IoT

### Modern Network Realities

| Threat Vector | Example |
|--------------|---------|
| IoT devices | IP cameras, HVAC controllers, smart locks — can't run agents |
| BYOD | Employee iPhones, personal laptops — unmanaged, untrusted |
| Lateral movement | Ransomware pivoting across flat internal networks |
| Insider threat | Legitimate credential, malicious intent |

### The Numbers
- **82%** of breaches involve a compromised endpoint inside the perimeter *(Verizon DBIR 2023)*
- Average lateral movement dwell time: **204 days** before detection

> **Speaker Notes:** Emphasize that the perimeter isn't gone — but it can no longer be the *only* line of defense. A single compromised IoT camera or BYOD laptop can pivot freely on a flat network. We need to assume the attacker is already inside and enforce least-privilege everywhere.

---

## Slide 3: Why Not IDS? — Positioning ZT-MicroSeg

### IDS/IPS: Detection After the Fact

| Capability | IDS/IPS | ZT-MicroSeg |
|-----------|---------|-------------|
| Detect known attack signatures | ✅ | ❌ (not the goal) |
| Identify *who* a device is | ❌ | ✅ Passive fingerprinting |
| Continuously re-assess trust | ❌ | ✅ Decay + recovery model |
| Block at flow level | ❌ (alert only) | ✅ OpenFlow enforcement |
| Work without endpoint agents | ⚠️ Limited | ✅ 100% passive |
| Prevent lateral movement | ❌ | ✅ Micro-segmentation |

### ZT-MicroSeg is **Preventive**, not just Detective

> **Speaker Notes:** IDS projects are valuable but reactive. ZT-MicroSeg prevents lateral movement *before* it happens by ensuring that even if a device is on the network, it can only reach what its trust score permits. We're not competing with Snort — we're the enforcement layer that Snort would alert against.

---

## Slide 4: Zero Trust Principles

### "Never Trust, Always Verify"

1. **Verify Explicitly** — Use all available signals (fingerprint + behavior + history)
2. **Least Privilege Access** — Each device gets the minimum segment it needs
3. **Assume Breach** — Design as if the attacker is already inside

### ZT-MicroSeg Operationalises ZTA for *Devices*

- Most ZTA products focus on **human identity** (SSO, MFA, IAM)
- ZT-MicroSeg extends ZTA to **machine identity** — including IoT with no credentials
- Per-device trust is **continuous**, not a one-time login check
- Trust can **decay** (anomaly detected) or **recover** (sustained good behavior)

### NIST SP 800-207 Alignment

- ✅ Policy Decision Point (policy-engine)
- ✅ Policy Enforcement Point (Ryu/OpenFlow)
- ✅ Continuous diagnostics and monitoring (fingerprint-agent + audit-log)

> **Speaker Notes:** NIST SP 800-207 formalizes Zero Trust Architecture. Our system maps directly to its PDP/PEP model. The key differentiator: we provide machine-centric ZTA, not just user-centric.

---

## Slide 5: System Architecture

```
  Network Traffic (passive tap — no probes sent)
         │
         ▼
  ┌─────────────────┐    Feature Vector    ┌──────────────────────┐
  │ fingerprint-    │ ──────────────────► │ classification-      │
  │ agent           │                     │ service              │
  │ Python / Scapy  │ ◄────────────────── │ FastAPI / sklearn RF │
  └─────────────────┘   Device Profile    └──────────────────────┘
                                                    │
                                          Device Type + Confidence
                                                    │
                                                    ▼
                                         ┌──────────────────────┐
                                         │  policy-engine       │
                                         │  Node.js / Express   │
                                         │  Trust Score Store   │
                                         └──────┬───────────────┘
                                                │
              ┌─────────────────────────────────┼──────────────────┐
              ▼                                 ▼                  ▼
   ┌──────────────────┐            ┌────────────────────┐  ┌──────────────┐
   │ enforcement-sim  │            │ audit-log          │  │ dashboard    │
   │ Mininet / Ryu    │            │ PostgreSQL +       │  │ React /      │
   │ OpenFlow rules   │            │ hash-chain         │  │ Tailwind     │
   └──────────────────┘            └────────────────────┘  └──────────────┘
```

**6 Services. 3 Languages. 1 Coherent System.**

> **Speaker Notes:** Walk through the data flow left to right, top to bottom. Emphasize the passive tap — we never inject packets. The fingerprint-agent feeds the classifier; the classifier feeds the policy engine; the policy engine drives enforcement, audit, and the dashboard simultaneously.

---

## Slide 6: Data Flow — 7-Step Pipeline

| Step | Actor | Action |
|------|-------|--------|
| **1** | Network traffic | DHCP / TLS / TCP packets traverse the tap |
| **2** | fingerprint-agent | Scapy captures packets; extracts 4 signal categories |
| **3** | fingerprint-agent → classification-service | Feature vector POSTed to `/classify` |
| **4** | classification-service | RF classifier returns `device_type` + `confidence` |
| **5** | classification-service → policy-engine | Device profile + anomaly events sent to `/event` |
| **6** | policy-engine | Trust score updated; segment assigned; OpenFlow rules pushed to Ryu |
| **7** | audit-log + dashboard | Every decision written to hash-chained DB; operator sees live view |

### Key Performance Properties
- **O(1) trust update** — single multiply or add; no database read
- **Flow-level caching** — subsequent packets bypass controller
- **Sub-second enforcement** — trust change → OpenFlow rule → packet drop within one RTT

> **Speaker Notes:** The 7-step pipeline makes the system's latency characteristics clear. The cold path (step 1–6, first packet) is measured in hundreds of milliseconds. The hot path (cached flows, steps 1 and 6b only) is wire-speed.

---

## Slide 7: Passive Fingerprinting — Deep Dive

### Four Signal Categories (No Probes Sent)

#### 🔵 DHCP Signals
| Field | What it reveals | Example |
|-------|----------------|---------|
| Option 55 (PRL) | OS family ordering | Windows: `1,15,3,6,44,46,47,31,33,121,249` |
| Option 60 (VCI) | OS/firmware string | `MSFT 5.0`, `udhcpc 1.29.3` |
| Option 12 (Hostname) | Device name | `DESKTOP-ABC123`, `Nest-Cam-A4F2` |

#### 🟠 TLS JA3 Hash
- Hashes TLS ClientHello fields: version + ciphers + extensions + curves
- Chrome 108: `aaa59a3b36a2a7e...` | Firefox 108: `37f463bf4616ecd...`

#### 🟢 IP/TCP Stack
- Initial TTL: `64` (Linux) · `128` (Windows) · `255` (Embedded/Cisco)
- Window size, MSS, SACK, DF bit, TCP option ordering

#### 🟣 Behavioral Cadence (60-second rolling window)
- Inter-packet interval mean/σ, DNS query rate, distinct dst ports, HTTP/S rate
- IoT sensor: highly regular, 1 endpoint; Laptop: variable, many endpoints

> **Speaker Notes:** The magic of passive fingerprinting is that devices reveal themselves just by operating normally. The behavioral cadence features are especially hard to spoof because they reflect the device's actual communication patterns over time.

---

## Slide 8: Trust Score Model

### Continuous Float: T ∈ [0.0, 1.0]

#### Initialization
- New device (unknown): **T₀ = 0.50** → Quarantine segment
- Known profile match: **T₀ = 0.70** → Standard segment

#### Decay on Anomaly (O(1))
```
T_new = T_old × 0.85^severity
```
| Severity | Trigger | Single-Event Impact |
|----------|---------|-------------------|
| s = 1 | Minor behavioral drift | −15% |
| s = 2 | Fingerprint component mismatch | −28% |
| s = 3 | Identity conflict (MAC clone, JA3 swap) | −39% |

#### Recovery During Clean Behavior
```
T_new = T_old + 0.01 × (T_max − T_old) × Δt
```
- Recovery slows as T → T_max (asymptotic — no overshoot)
- ~400 minutes of clean behavior to recover from Quarantine → Trusted

#### Segment Thresholds
| Segment    | T Range     | Access |
|------------|-------------|--------|
| Trusted    | 0.85 – 1.00 | Full internal access |
| Standard   | 0.60 – 0.85 | Typical user services |
| Review     | 0.40 – 0.60 | Limited; operator alerted |
| Quarantine | 0.20 – 0.40 | DNS + NTP only |
| Blocked    | 0.00 – 0.20 | All flows dropped |

> **Speaker Notes:** The asymmetric decay (fast down, slow up) is intentional and mirrors real-world risk intuition. A device that briefly misbehaves should not quickly regain full trust. The formulas are O(1) — no DB reads, no loops — making the policy engine horizontally scalable.

---

## Slide 9: Policy Engine Logic

### Segment Catalog & Rules

| Segment    | VLAN | Allowed Destinations | Denied |
|------------|------|---------------------|--------|
| Trusted    | 10   | Any internal host; any internet | Nothing |
| Standard   | 20   | User services (web, email, file shares) | Management planes, prod DBs |
| Review     | 30   | Whitelisted internal services only | Most internal + all lateral |
| Quarantine | 40   | DNS (53), NTP (123) only | Everything else |
| Blocked    | 50   | Nothing | All traffic |

### Assignment Rules
1. **Default-deny** — unknown device → Blocked immediately
2. **Cold-start exception** — new device → LEARNING → Quarantine (DNS/NTP allowed for classification)
3. **Transition is immediate** — trust change → OpenFlow rule pushed in same synchronous call
4. **Flow caching** — 5-tuple permitted flows cached for 300s; `FlowMod DELETE` on trust change

### Policy Files Are Hot-Reloadable
- JSON ACL templates; operator edits without service restart
- Segment rules versioned in Git for audit trail

> **Speaker Notes:** The default-deny posture is the cornerstone of Zero Trust. Even a device in the Quarantine segment can resolve DNS (needed for classification) but cannot reach any other host. Policy files being hot-reloadable means operators can respond to incidents without downtime.

---

## Slide 10: Edge Cases

| Edge Case | Mitigation | Residual Gap |
|-----------|-----------|--------------|
| **Fingerprint Spoofing** | Behavioral cadence mismatch catches static-only spoof → s=2 event | Full traffic replay by sophisticated attacker may suppress divergence briefly |
| **Legitimate Device Drift** (OS update) | 72h adaptation grace in REVIEW state; operator alert | Automated adaptation without review creates bypass claim window |
| **Policy Bottleneck** (high flow rate) | Flow-level caching; controller only sees first packet per 5-tuple | Stale cache entries if trust changes between cache refresh cycles |
| **Cold Start** (new device) | LEARNING state; Quarantine during classification (~60–120s) | Device cannot communicate during classification window |
| **MAC Spoofing** | Duplicate MAC on two switch ports → s=3 event | If attacker silences the real device (deauth), duplicate detection may not fire |
| **JA3 Hash Collision** | JA3 is 1 of ~25 features; RF not single-feature dependent | Very similar devices with collision may be misclassified |
| **Trust Score Gaming** | ~400 min recovery time is a high patience bar; attack at exploitation triggers instant decay | Determined, patient attacker may be willing to wait |

> **Speaker Notes:** No security system is perfect. The honest answer is that each mitigation has a residual gap. The value of ZT-MicroSeg is raising the cost of attack significantly — an attacker needs to sustain clean behavioral mimicry for 400 minutes to reach Trusted status, which is a very high bar.

---

## Slide 11: Key Design Decisions

| Decision | Rationale | Tradeoff |
|----------|-----------|----------|
| **Passive-only fingerprinting** | Works for IoT/embedded devices; no network disruption | Cannot probe devices; less data than active scanning |
| **O(1) trust update** | Scalable to thousands of devices; no per-update DB read | Cannot use complex features that require historical aggregation |
| **Exponential decay, not linear** | Single severe event should have outsized impact | May be too aggressive for high-variance devices (laptops) |
| **Flow-level caching (not per-packet)** | Controller-bypass at hardware speed for active flows | Cache staleness window (up to 300s) after trust change |
| **Default-deny posture** | No unknown device gets access by accident | Cold-start causes connectivity gap (60–120s) |
| **Hash-chained audit log** | Tamper-evidence without external dependency | Not externally notarized; DBA with write access can re-chain |
| **Mininet + Ryu for enforcement** | Reproducible, free, open-source testbed | Not representative of hardware ASIC forwarding constraints |

> **Speaker Notes:** Every design decision is a tradeoff. We made these choices consciously to prioritize security-by-default and scalability. The Mininet limitation is the most significant for production readiness — hardware validation is explicitly called out as future work.

---

## Slide 12: Demo / Implementation

### 6 Services, Deployed Together

```
docker-compose up  →  All 6 services start in <30 seconds
```

| Service | Stack | Port |
|---------|-------|------|
| fingerprint-agent | Python 3.11 + Scapy | — (passive capture) |
| classification-service | FastAPI + scikit-learn RF | :8001 |
| policy-engine | Node.js 20 + Express + Redis | :3000 |
| enforcement-sim | Python + Mininet + Ryu | :8080 |
| audit-log | FastAPI + PostgreSQL 15 | :8002 |
| dashboard | React 18 + Tailwind + Vite | :5173 |

### What You Can Demo
- 🔵 Plug in a new device → watch it appear in Quarantine
- 🟠 Simulate an OS update → observe REVIEW state + operator alert
- 🔴 Simulate MAC clone → watch trust drop to Blocked in real time
- 📊 Dashboard shows live trust score timeline + chain-hash verification

> **Speaker Notes:** The system is fully containerized. The demo scenario most impressive for audiences is the MAC spoofing detection — you can watch the attacker's trust score hit zero in real time while the dashboard flags the duplicate MAC event in the audit log.

---

## Slide 13: Honest Limitations

> *"We build better systems when we're honest about what they don't do."*

### What ZT-MicroSeg Does NOT Fully Solve

| Limitation | Impact | Honest Assessment |
|------------|--------|------------------|
| **Small training dataset** (~2,000 samples, 12 classes) | Classifier may misidentify novel device types | Production accuracy will degrade; needs continuous retraining |
| **Mininet ≠ real hardware** | Flow table size effectively unbounded in OVS | Hardware switches have 1,000–4,000 flow entries; caching strategy needs revision |
| **No external audit notarization** | DBA with write access can truncate + re-chain log | Hash chain alone is not non-repudiation; needs Trillian/blockchain anchor |
| **JA3 vulnerable to ECH** | TLS 1.3 Encrypted Client Hello hides ClientHello fields | JA3 will stop working as ECH adoption grows; JA4 migration needed |
| **Behavioral model assumes stable patterns** | Laptops have highly variable cadence (user-dependent) | High false-anomaly rate for general-purpose devices; IoT works well |

### What This Means for Production
- ✅ **Viable research prototype** demonstrating the concept
- ⚠️ **Needs hardware validation** before production deployment
- ⚠️ **Needs larger training corpus** from production traffic
- ❌ **Not a replacement** for mature NAC products today — a research contribution

> **Speaker Notes:** I'd rather tell you these limitations now than have you discover them in production. This is honest research. The system proves the concept and provides a solid foundation; these limitations define the roadmap.

---

## Slide 14: Future Work

### Near-Term (6–12 months)
- 🔄 **Federated learning** — train across deployments without sharing raw packets
- 📡 **Hardware validation** — deploy on Pica8 / Edgecore OpenFlow switches
- 🔐 **External audit anchoring** — Trillian transparency log integration
- 📊 **JA4 fingerprinting** — replace JA3 ahead of ECH rollout

### Medium-Term (1–2 years)
- 🌊 **Streaming / online ML** — continuous model adaptation (RIVER framework, Hoeffding Trees)
- 🎯 **MITRE ATT&CK integration** — map anomaly events to ATT&CK techniques for SOC context
- 🏭 **OT/ICS extension** — Modbus, DNP3, BACnet protocol fingerprinting
- 🤖 **Automated policy generation** — LLM-assisted ACL template creation from device type + role

### Long-Term Vision
- A **self-calibrating, federated ZTA fabric** where trust scores are informed by global threat intelligence while enforcement remains fully local

> **Speaker Notes:** The federated learning roadmap is particularly exciting — imagine 100 enterprises sharing fingerprint model improvements without ever sharing packet data. That's privacy-preserving collective defense.

---

## Slide 15: Q&A / Thank You

# Thank You

### ZT-MicroSeg at a Glance
- ✅ **Passive** — no agents, no probes, no enrollment
- ✅ **Continuous** — trust decays and recovers in real time
- ✅ **Proportional** — 5 tiers, not binary allow/deny
- ✅ **Honest** — limitations documented, not hidden
- ✅ **Open** — fully reproducible in Mininet

---

### Key Formulas
**Decay:** `T_new = T_old × 0.85^severity`

**Recovery:** `T_new = T_old + 0.01 × (T_max − T_old) × Δt`

---

### Repository
`github.com/[username]/ZT-MicroSeg`

**Questions?**

> **Speaker Notes:** Leave time for questions. Likely questions: (1) How does this compare to Cisco ISE? — ISE requires 802.1X; we work without it. (2) What's the false positive rate? — Honest answer: in lab, very low; in production with diverse endpoints, unknown — it's on the future work list. (3) Is the code open source? — Yes, full repo available.
