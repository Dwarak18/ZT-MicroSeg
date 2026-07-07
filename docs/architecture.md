# 🏗️ Architecture — ZT-MicroSeg

> Deep-dive into the system architecture, component interactions, and design rationale.

---

## Table of Contents

- [System Overview](#system-overview)
- [Component Responsibilities](#component-responsibilities)
- [Inter-Component Communication](#inter-component-communication)
- [Security Boundaries](#security-boundaries)
- [Deployment Topology](#deployment-topology)
- [Design Rationale](#design-rationale)

---

## System Overview

ZT-MicroSeg is composed of **six loosely coupled components** that together implement the Zero Trust enforcement pipeline:

```
[Network Traffic]
      │
      ▼
┌─────────────────────┐
│   Fingerprint Agent │  ← Passive listener (Python/Scapy)
│  (fingerprint-agent)│    Extracts DHCP, TLS, flow features
└──────────┬──────────┘
           │ HTTP POST /classify  (JSON feature vector)
           ▼
┌─────────────────────┐
│ Classification Svc  │  ← Device type classifier (FastAPI)
│(classification-svc) │    Rule-based + ML ensemble
└──────────┬──────────┘
           │ HTTP POST /assign   (device_id, device_type, features)
           ▼
┌─────────────────────┐
│   Policy Engine     │  ← Segment assignment + trust scoring
│  (policy-engine)    │    Central decision point
└──────┬──────┬───────┘
       │      │
       │      │ Event stream (trust score updates)
       │      ▼
       │  ┌──────────────────┐
       │  │   Audit Log      │  ← Hash-chained immutable record
       │  │  (PostgreSQL)    │    (audit-log service)
       │  └──────────────────┘
       │
       │ OpenFlow rules (flow mod messages)
       ▼
┌─────────────────────┐
│  Enforcement Sim    │  ← Simulated SDN switches
│ (Mininet/OpenFlow)  │    Enforces segment isolation
└─────────────────────┘

┌─────────────────────┐
│     Dashboard       │  ← Reads from Policy Engine + Audit Log
│  (React/Tailwind)   │    WebSocket for live updates
└─────────────────────┘
```

---

## Component Responsibilities

### 1. `fingerprint-agent` (Python / Scapy / dpkt)

**Responsibility:** Passive network traffic capture and feature extraction.

- Listens on a network interface in **promiscuous mode** (or reads from pcap files)
- Extracts fingerprinting signals from:
  - **DHCP** — Option 55 (parameter request list), vendor class ID (Option 60), hostname
  - **TLS** — ClientHello cipher suites, extension list, supported groups (GREASE filtering)
  - **IP/TCP** — TTL, window size, IP options (p0f-style OS fingerprinting)
  - **Traffic cadence** — inter-packet timing, flow duration, bytes/packets ratio
- Emits a **feature vector** to the Classification Service via HTTP

**Does NOT:** Actively probe, scan, or send any packets.

---

### 2. `classification-service` (FastAPI / scikit-learn)

**Responsibility:** Map raw feature vectors to device type labels.

- **Layer 1 — Rule-based matching:** Lookup against known fingerprint databases (e.g., Fingerbank, p0f DB). If confidence ≥ threshold, bypass ML.
- **Layer 2 — ML classifier:** Random Forest or gradient-boosted tree (scikit-learn) trained on synthetic/lab device fingerprint dataset.
- Returns: `{ device_id, device_type, confidence, features_hash }`

**Known limitation:** Classifier is trained on limited lab data. Confidence scores should be treated skeptically. See [fingerprinting.md](fingerprinting.md) for details.

---

### 3. `policy-engine` (Node.js / Express)

**Responsibility:** Central decision point — assigns micro-segments and manages trust scores.

- Maintains the **device registry** (device_id → device_type → segment → trust_score)
- On new device classification: assigns least-privilege default segment
- On behavioral event: performs **O(1) incremental trust score update**
- Emits **OpenFlow flow-mod messages** to the enforcement layer when segment changes
- Exposes REST API + WebSocket for dashboard consumption

See [policy-engine.md](policy-engine.md) for data model details.

---

### 4. `enforcement-sim` (Mininet / OpenFlow / Ryu)

**Responsibility:** Enforce segment isolation at the network level.

- Simulates a **multi-switch SDN topology** using Mininet
- Ryu controller receives flow-mod commands from the Policy Engine
- Implements **segment isolation rules**: devices in different micro-segments cannot communicate unless explicitly permitted
- Enforcement at the **flow level** (not per-packet policy lookup)

> **Scope note:** This simulates enforcement — it does not integrate with real hardware switches. Be explicit about this in any report.

---

### 5. `audit-log` (PostgreSQL)

**Responsibility:** Immutable, hash-chained audit trail of all trust score changes and segment assignments.

- Each record contains: `(timestamp, device_id, event_type, old_value, new_value, prev_hash, record_hash)`
- `record_hash = SHA-256(timestamp + device_id + event_type + old_value + new_value + prev_hash)`
- Enables **tamper-evident history** — modifying any historical record breaks the hash chain
- Used by the dashboard for trust score timelines

---

### 6. `dashboard` (React / Tailwind CSS)

**Responsibility:** Real-time visualization of network state.

- **Live segment map** — visual topology of devices grouped by micro-segment
- **Trust score timeline** — per-device graph of trust score over time
- **Alert feed** — real-time anomaly and re-segmentation events
- Connects to Policy Engine via WebSocket for live updates

---

## Inter-Component Communication

| From | To | Protocol | Payload |
|---|---|---|---|
| fingerprint-agent | classification-service | HTTP REST | JSON feature vector |
| classification-service | policy-engine | HTTP REST | Device type + confidence |
| policy-engine | enforcement-sim | OpenFlow (via Ryu) | Flow-mod rules |
| policy-engine | audit-log | PostgreSQL | Trust score events |
| policy-engine | dashboard | WebSocket | Live state updates |
| dashboard | policy-engine | HTTP REST | Read-only queries |

---

## Security Boundaries

```
[Untrusted Network]
        │
        │  (passive tap only, no traffic sent)
        ▼
[fingerprint-agent]  ─────────────────────────────────────────────┐
                                                                   │
[classification-service]  ◀─── internal network only ─────────────┤
                                                                   │
[policy-engine]  ◀─────── internal network only ──────────────────┤
        │                                                          │
        ├── [enforcement-sim]  (local Mininet, isolated)           │
        └── [audit-log]  (PostgreSQL, localhost only)              │
                                                                   │
[dashboard]  ──────── serves UI on localhost:3000 ────────────────┘
```

**Key principle:** The fingerprint agent is the **only component that touches the untrusted network**, and it only listens — it never transmits.

---

## Deployment Topology

For the proof-of-concept, all components run on a **single Linux host**:

```
Host Machine (Linux)
├── fingerprint-agent    (process / Docker container)
├── classification-svc   (process / Docker container, port 8001)
├── policy-engine        (process / Docker container, port 8000)
├── audit-log            (PostgreSQL, port 5432)
├── dashboard            (React dev server, port 3000)
└── enforcement-sim      (Mininet VM or root namespace, OpenFlow port 6653)
```

Docker Compose is used to orchestrate all services except Mininet (which requires root/kernel network namespaces).

---

## Design Rationale

### Why Passive-Only Fingerprinting?

Active probing (nmap-style) is:
- **Noisy** — generates traffic that alerts security systems
- **Detectable** — adversaries can identify and evade scanners
- **Disruptive** — probing on production networks can cause device instability

Passive analysis of DHCP fingerprints, TLS handshake metadata, and traffic cadence is **how real NAC systems like Cisco ISE actually work**. This is the defensible design choice.

### Why a Decaying Trust Score?

Binary trust (trusted/untrusted) causes **flip-flop problems**:
- Device gets flagged once → permanently locked out → generates support tickets
- Or: device gets trusted once → trusted forever → security theater

A decaying score:
- Rewards **consistent normal behavior** (score recovers over time)
- Penalizes **anomalous behavior** (score decays on each anomaly)
- Creates a natural **grace period** for legitimate drift

### Why O(1) Trust Score Updates?

Trust score recalculation must be:
- `score_new = score_old + Δ(event)`
- **Not** a full recompute over all historical events

This is a deliberate **performance decision** — mention it explicitly in your report.
