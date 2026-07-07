# 🛡️ ZT-MicroSeg — Zero Trust Micro-Segmentation Engine with Behavioral Device Fingerprinting

> **Dynamic, identity-based network micro-segmentation that adapts as devices behave — because perimeter security is dead.**

---

## 📖 Table of Contents

- [Overview](#overview)
- [Problem Statement](#problem-statement)
- [Architecture](#architecture)
- [Data Flow](#data-flow)
- [Key Design Decisions](#key-design-decisions)
- [Project Structure](#project-structure)
- [Components](#components)
- [Edge Cases](#edge-cases)
- [Documentation Index](#documentation-index)

---

## Overview

ZT-MicroSeg is a proof-of-concept **Zero Trust micro-segmentation engine** that combines passive device fingerprinting with behavioral analysis to dynamically assign and enforce network micro-segments. Unlike traditional NAC systems that rely on static VLANs and manual classification, ZT-MicroSeg treats trust as a **continuous, decaying value** — not a one-time binary decision.

> **Why this matters:** Every college project does intrusion detection. Nobody builds enforcement infrastructure for Zero Trust — and that's exactly where the industry is moving. This is a 3–5 year relevant problem, not a solved one.

---

## Problem Statement

Traditional networks **trust anything once it's inside the perimeter**. This creates a critical lateral movement risk:

- A **compromised IoT camera** can reach your database server
- A **rogue employee laptop** can probe internal services freely
- **Static VLAN segmentation** doesn't scale — you can't manually classify every device
- **BYOD and IoT** make perimeter-based trust assumptions completely invalid

**Solution:** Dynamic, identity-based micro-segmentation that continuously evaluates device behavior and adjusts trust scores and segment assignments in real time.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        ZT-MicroSeg Platform                     │
│                                                                 │
│  ┌──────────────────┐     ┌────────────────────┐               │
│  │ Fingerprint Agent│────▶│ Classification Svc  │               │
│  │  (Python/Scapy)  │     │  (FastAPI + ML)     │               │
│  └──────────────────┘     └────────┬───────────┘               │
│                                    │                            │
│                           ┌────────▼───────────┐               │
│                           │   Policy Engine     │               │
│                           │ (Node.js/Express)   │               │
│                           └────────┬───────────┘               │
│                                    │                            │
│              ┌─────────────────────┴──────────────────┐        │
│              │                                         │        │
│   ┌──────────▼──────────┐             ┌───────────────▼──────┐ │
│   │  Enforcement Sim    │             │    Audit Log          │ │
│   │  (Mininet/OpenFlow) │             │  (PostgreSQL)         │ │
│   └─────────────────────┘             └──────────────────────┘ │
│                                                                 │
│              ┌──────────────────────────────────┐              │
│              │      Dashboard (React + Tailwind) │              │
│              │  Live segment map + trust timeline│              │
│              └──────────────────────────────────┘              │
└─────────────────────────────────────────────────────────────────┘
```

---

## Data Flow

```
Device joins network
        │
        ▼
Passive Fingerprinting
  ├── DHCP options (Option 55 parameter request list)
  ├── TLS ClientHello metadata (cipher suites, extensions)
  └── Traffic timing & cadence patterns
        │
        ▼
Identity Classification
  ├── Rule-based matching (known DHCP fingerprint databases)
  └── Lightweight ML classifier (device type prediction)
        │
        ▼
Policy Engine
  ├── Assigns micro-segment (least-privilege default)
  └── Sets initial trust score (decay baseline)
        │
        ▼
Continuous Behavioral Monitoring
  ├── Flow-level anomaly detection
  └── Baseline drift analysis
        │
        ▼
Trust Score Recalculation (per session, O(1) incremental)
        │
        ▼
Dynamic Re-segmentation (if behavior deviates from baseline)
```

---

## Key Design Decisions

| Decision | Rationale |
|---|---|
| **Passive fingerprinting only** | No noise; mirrors real NAC systems (Cisco ISE). Active probing is detectable and disruptive on production networks. |
| **Decaying trust score** | A device isn't "trusted" or "untrusted" — it has a score that decays with anomalous behavior and recovers with consistent normal behavior. Avoids binary flip-flop. |
| **Default-deny microsegments** | Every new device class gets the most restrictive policy first. Widening requires manual approval or sustained good behavior. |
| **O(1) trust score recalculation** | Incremental update per event, not full recompute over history. Deliberate performance decision. |
| **Flow-level enforcement caching** | Policy decisions cached per flow, not per packet. Avoids the policy engine becoming a bottleneck. |

---

## Project Structure

```
/zt-microseg
├── fingerprint-agent/        # Python, passive pcap analysis (dpkt/scapy)
├── classification-service/   # FastAPI, rule-based + lightweight ML classifier
├── policy-engine/            # Node.js/Express, segment assignment + trust scoring
├── enforcement-sim/          # Mininet + OpenFlow (simulated SDN)
├── audit-log/                # PostgreSQL, hash-chained trust score history
├── dashboard/                # React + Tailwind — live segment map, trust timeline
└── docs/
    ├── README.md             ← You are here
    ├── architecture.md       # Deep-dive architecture & component design
    ├── fingerprinting.md     # Passive fingerprinting techniques
    ├── trust-score.md        # Trust score decay/recovery model
    ├── policy-engine.md      # Policy engine data model & segment assignment
    ├── edge-cases.md         # Edge case handling strategies
    └── stack.md              # Technology stack rationale
```

---

## Components

| Component | Language/Framework | Role |
|---|---|---|
| `fingerprint-agent` | Python, Scapy, dpkt | Passive pcap capture & feature extraction |
| `classification-service` | FastAPI, scikit-learn | Device type classification |
| `policy-engine` | Node.js, Express | Segment assignment & trust scoring |
| `enforcement-sim` | Mininet, OpenFlow (Ryu) | Simulated SDN enforcement |
| `audit-log` | PostgreSQL | Hash-chained trust score history |
| `dashboard` | React, Tailwind CSS | Real-time visualization |

---

## Edge Cases

| Edge Case | Mitigation Strategy |
|---|---|
| **Fingerprint spoofing** | Combine fingerprint + behavioral baseline — spoofed identity ≠ spoofed behavior |
| **Legitimate behavior drift** | Grace/review state between "trusted" and "contained"; no instant lockout |
| **Policy engine bottleneck** | Per-flow decision caching; enforcement at segment/flow level |

> See [edge-cases.md](edge-cases.md) for full detail.

---

## ⚠️ Brutal Honesty

The fingerprinting classifier will be the **weakest link** with limited data. Don't oversell ML accuracy. Be upfront in your report that this is a proof-of-concept classifier trained on a small synthetic/lab dataset — not production-grade device fingerprinting (that's a multi-year problem real vendors work on).

---

## Documentation Index

| Document | Description |
|---|---|
| [architecture.md](architecture.md) | System architecture, component interactions, design rationale |
| [fingerprinting.md](fingerprinting.md) | Passive fingerprinting techniques (DHCP, TLS, traffic patterns) |
| [trust-score.md](trust-score.md) | Trust score decay/recovery formula and state machine |
| [policy-engine.md](policy-engine.md) | Policy engine data model, segment assignment logic |
| [edge-cases.md](edge-cases.md) | Edge case analysis and mitigation strategies |
| [stack.md](stack.md) | Technology stack choices and rationale |
