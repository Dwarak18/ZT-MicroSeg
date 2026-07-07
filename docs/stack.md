# 🧱 Technology Stack — ZT-MicroSeg

> Technology choices, rationale, and trade-offs for every component.

---

## Table of Contents

- [Stack Overview](#stack-overview)
- [Component Breakdown](#component-breakdown)
  - [Fingerprint Agent](#fingerprint-agent-python--scapy--dpkt)
  - [Classification Service](#classification-service-fastapi--scikit-learn)
  - [Policy Engine](#policy-engine-nodejs--express)
  - [Enforcement Simulation](#enforcement-simulation-mininet--openflow--ryu)
  - [Audit Log](#audit-log-postgresql)
  - [Dashboard](#dashboard-react--tailwind-css)
- [Alternative Choices Considered](#alternative-choices-considered)
- [Development Environment](#development-environment)

---

## Stack Overview

```
Component               │ Language       │ Framework/Library      │ Role
────────────────────────┼────────────────┼────────────────────────┼──────────────────────────────
fingerprint-agent       │ Python 3.11+   │ Scapy, dpkt            │ Passive pcap analysis
classification-service  │ Python 3.11+   │ FastAPI, scikit-learn  │ Device type classification
policy-engine           │ Node.js 20+    │ Express, ws            │ Segment assignment, trust scoring
enforcement-sim         │ Python 3.11+   │ Mininet, Ryu, OpenFlow │ SDN enforcement simulation
audit-log               │ SQL            │ PostgreSQL 15+         │ Hash-chained audit trail
dashboard               │ JavaScript     │ React 18, Tailwind CSS │ Real-time visualization
```

---

## Component Breakdown

### Fingerprint Agent (Python + Scapy + dpkt)

#### Why Python?
- **Scapy** is the de-facto standard for Python packet manipulation — rich DHCP, TLS, and IP/TCP parsing
- **dpkt** provides lightweight, fast pcap reading for offline analysis
- Python's ecosystem has mature libraries for all fingerprinting tasks (p0f integration, JA3 computation)

#### Key Libraries

| Library | Version | Purpose |
|---|---|---|
| `scapy` | 2.5+ | Packet capture, DHCP/TLS dissection |
| `dpkt` | 1.9+ | Fast pcap file parsing |
| `python-pcap` / `libpcap` | — | Raw packet capture on Linux |
| `cryptography` | 41+ | SHA-256 for feature vector hashing |
| `httpx` | 0.25+ | Async HTTP client for classification service calls |

#### Why Scapy Over Raw Sockets?
Scapy handles protocol dissection automatically — no manual byte-offset parsing. It has built-in support for DHCP option parsing, TLS record dissection, and IP/TCP header fields. Raw sockets would require implementing all this manually.

#### Why dpkt for Offline Analysis?
dpkt is significantly faster than Scapy for reading large pcap files (used in testing with pre-recorded traffic). Scapy is used for live capture; dpkt for batch processing.

---

### Classification Service (FastAPI + scikit-learn)

#### Why FastAPI?
- **Automatic OpenAPI docs** — useful for development and debugging
- **Pydantic validation** — enforces feature vector schema at the API boundary
- **Async-first** — handles concurrent classification requests without blocking
- **Fast** — Starlette-based ASGI framework, competitive with Go for I/O-bound services

#### Why scikit-learn (not TensorFlow/PyTorch)?
- The classification problem is **tabular data** (feature vector of ~30 numeric/categorical features)
- Tree-based models (Random Forest, XGBoost) consistently outperform neural networks on tabular data with small datasets
- scikit-learn is simpler to deploy — no GPU, no framework overhead
- Inference is CPU-bound and fast for tree models (~0.1ms per prediction)
- **Honest:** With a small lab dataset, simpler models generalize better anyway

#### Model Choice: Random Forest + Rule-Based Ensemble

```
Classification pipeline:
  1. Rule-based lookup (Fingerbank DB match):
       if match_confidence ≥ 0.90: return result (skip ML)
  
  2. Random Forest classifier:
       Input: 30-feature vector (DHCP options, JA3, TCP/IP params, behavioral features)
       Output: device_type probabilities
       n_estimators: 100, max_depth: 15
  
  3. Confidence calibration:
       Raw probabilities → Platt scaling calibration
       Returns well-calibrated confidence scores
```

#### Key Libraries

| Library | Version | Purpose |
|---|---|---|
| `fastapi` | 0.104+ | REST API framework |
| `pydantic` | 2.4+ | Request/response validation |
| `scikit-learn` | 1.3+ | ML classifier |
| `pandas` | 2.1+ | Feature preprocessing |
| `uvicorn` | 0.24+ | ASGI server |
| `joblib` | 1.3+ | Model serialization |

---

### Policy Engine (Node.js + Express)

#### Why Node.js?
- **Event-driven I/O** — the policy engine is primarily I/O-bound (database writes, WebSocket broadcasts, HTTP requests)
- **WebSocket native support** — `ws` library for real-time dashboard updates
- **Fast JSON processing** — V8 is highly optimized for JSON serialization/deserialization (the primary data format between services)
- **Express ecosystem** — mature middleware, easy REST API development

#### Why Not Python Like the Other Services?
The policy engine has a different workload profile:
- High concurrency of incoming events (many devices simultaneously)
- Heavy I/O (database, WebSocket, OpenFlow)
- Minimal CPU computation (O(1) trust score math)

Node.js's event loop is better suited than Python's GIL-bound threading for this pattern.

#### Key Libraries

| Library | Version | Purpose |
|---|---|---|
| `express` | 4.18+ | REST API framework |
| `ws` | 8.14+ | WebSocket server for dashboard |
| `pg` | 8.11+ | PostgreSQL client |
| `node-openflow` | custom | OpenFlow flow-mod message generation |
| `winston` | 3.11+ | Structured logging |
| `joi` | 17.11+ | Request validation |

---

### Enforcement Simulation (Mininet + OpenFlow + Ryu)

#### Why Mininet?
- **De facto standard** for SDN research and education
- Creates realistic network topologies using Linux network namespaces (real TCP/IP stacks, not simulation)
- Supports OpenFlow switches (Open vSwitch) that behave like real hardware SDN switches
- Used in academic research, Google, and real SDN deployments for prototyping

#### Why Ryu?
- Lightweight, Python-based OpenFlow controller
- Full OpenFlow 1.3 support
- Easy to program with Python — same language as fingerprint-agent
- REST API for receiving flow-mod commands from the policy engine

#### Why Not Real Hardware?
> **"Don't oversell real hardware integration."** — Prompt.md

Real hardware SDN switches cost thousands of dollars and require physical network infrastructure. Mininet simulates the control plane correctly — the logic is valid, only the performance profile differs.

#### Topology

```
                    [Ryu Controller]
                         │ (OpenFlow 1.3, port 6653)
                         │
              ┌──────────┴──────────┐
              │                     │
         [Core Switch]         [Quarantine Switch]
         /    │    \               │
        /     │     \             [Quarantined devices]
[IoT Seg] [Laptop] [Server]
   │        │         │
[cameras] [laptops] [servers]
[sensors]
```

---

### Audit Log (PostgreSQL)

#### Why PostgreSQL?
- **ACID transactions** — guaranteed consistency for hash chain writes
- **JSONB support** — flexible schema for event details
- **Indexing** — efficient time-range queries for dashboard timeline
- **Mature, reliable** — production-proven for audit logging workloads

#### Schema

```sql
CREATE TABLE trust_events (
    id              BIGSERIAL PRIMARY KEY,
    timestamp       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    device_id       VARCHAR(17) NOT NULL,   -- MAC address
    event_type      VARCHAR(50) NOT NULL,
    old_value       JSONB,
    new_value       JSONB,
    prev_hash       CHAR(64),               -- SHA-256 hex of previous record
    record_hash     CHAR(64) NOT NULL,      -- SHA-256 of this record
    metadata        JSONB
);

CREATE INDEX idx_trust_events_device_time 
    ON trust_events(device_id, timestamp DESC);
CREATE INDEX idx_trust_events_timestamp 
    ON trust_events(timestamp DESC);
```

#### Why Not a Blockchain or Distributed Ledger?
For a PoC, PostgreSQL with hash chaining provides the tamper-evidence property without the operational complexity of a distributed ledger. Be honest in your report that a production deployment might use an external notarization service for the chain tip.

---

### Dashboard (React + Tailwind CSS)

#### Why React?
- **Component model** fits the dashboard structure (device cards, timeline charts, alert feed)
- **Real-time updates** via WebSocket are well-handled with React state + `useEffect`
- Large ecosystem — Recharts for trust score timelines, Cytoscape.js or D3 for segment topology map

#### Why Tailwind CSS?
As specified in the original prompt — Tailwind's utility classes accelerate UI development and produce consistent designs.

#### Key Libraries

| Library | Version | Purpose |
|---|---|---|
| `react` | 18+ | UI framework |
| `tailwindcss` | 3+ | Utility-first CSS |
| `recharts` | 2+ | Trust score timeline charts |
| `cytoscape` | 3+ | Network topology graph |
| `react-query` | 5+ | REST API data fetching + caching |
| `zustand` | 4+ | Lightweight state management |

---

## Alternative Choices Considered

| Component | Alternative | Why Not Chosen |
|---|---|---|
| Fingerprinting | nmap/Zeek | Active scanning (nmap) is against design principle; Zeek is heavier than needed |
| Classification | TensorFlow/PyTorch | Overkill for tabular data; worse on small datasets; harder to deploy |
| Policy Engine | Python/FastAPI | Node.js better suited for high-concurrency I/O-bound workloads |
| Policy Engine | Go | Faster but less familiar ecosystem; lower development velocity for PoC |
| Enforcement | iptables/nftables | No centralized control plane; can't simulate topology cleanly |
| Audit Log | MongoDB | ACID transactions more important than flexible schema for audit logs |
| Audit Log | Cassandra | Overkill for PoC scale; operational complexity not justified |
| Dashboard | Vue/Angular | React has richer ecosystem for data visualization |

---

## Development Environment

### Requirements

| Tool | Version | Purpose |
|---|---|---|
| Python | 3.11+ | fingerprint-agent, classification-service |
| Node.js | 20 LTS | policy-engine |
| Docker | 24+ | Container orchestration |
| Docker Compose | 2.2+ | Multi-service orchestration |
| PostgreSQL | 15+ | Audit log (via Docker) |
| Mininet | 2.3+ | SDN simulation (Linux only) |
| Open vSwitch | 2.17+ | Virtual SDN switches (Linux only) |

### Platform Note
> **Mininet requires Linux.** If developing on macOS or Windows, use a Linux VM (VirtualBox/Hyper-V) or WSL2 for the enforcement-sim component. All other components run cross-platform via Docker.

### Ports

| Service | Port |
|---|---|
| classification-service | 8001 |
| policy-engine | 8000 |
| policy-engine WebSocket | 8000/ws |
| dashboard | 3000 |
| PostgreSQL | 5432 |
| Ryu OpenFlow | 6653 |
| Ryu REST API | 8080 |
