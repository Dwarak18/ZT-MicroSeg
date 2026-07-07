# ZT-MicroSeg — Zero Trust Micro-Segmentation Engine with Behavioral Device Fingerprinting

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Node.js](https://img.shields.io/badge/Node.js-20%2B-339933?logo=node.js&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.110%2B-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15-4169E1?logo=postgresql&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

> A proof-of-concept **Zero Trust micro-segmentation engine** that passively fingerprints
> network devices and continuously evaluates behavioural trust — dynamically assigning and
> enforcing least-privilege network segments without any active probing.

---

## Table of Contents

- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [Services](#services)
- [Development Guide](#development-guide)
- [Platform Requirements](#platform-requirements)
- [Project Structure](#project-structure)
- [Documentation](#documentation)
- [License](#license)

---

## Quick Start

> **Prerequisites:** Docker Desktop (or Docker Engine + Compose v2), Git.  
> For `fingerprint-agent` and `enforcement-sim` see [Platform Requirements](#platform-requirements).

```bash
# 1. Clone the repository
git clone https://github.com/your-org/zt-microseg.git
cd zt-microseg

# 2. Create your local environment file
cp .env.example .env          # then open .env and review the defaults

# 3. Start all core services
make up
```

| Service              | URL                         |
|----------------------|-----------------------------|
| Dashboard            | http://localhost:3000       |
| Policy Engine REST   | http://localhost:8000       |
| Classification API   | http://localhost:8001       |
| PostgreSQL           | localhost:5432              |

Stop everything: `make down`  
Tail logs: `make logs`  
Destroy all data: `make clean`

---

## Architecture

```
  ┌─────────────────────────────────────────────────────────────────┐
  │                        NETWORK LAYER                            │
  │  Devices join →  fingerprint-agent (passive, promiscuous)       │
  │                  [Linux only — raw socket / Scapy / dpkt]       │
  └──────────────────────────┬──────────────────────────────────────┘
                             │  HTTP POST /classify
                             ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │             classification-service  :8001                        │
  │   Layer 1: Rule-based Fingerbank/p0f lookup (conf ≥ 0.90)       │
  │   Layer 2: Random Forest (n=100, depth=15) + Platt calibration  │
  │   Returns: { device_type, confidence }                           │
  └──────────────────────────┬───────────────────────────────────────┘
                             │  REST / WebSocket
                             ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │                  policy-engine  :8000                            │
  │   • Device registry (in-memory, O(1) trust score updates)        │
  │   • Trust score model: decay T_new = T_old × α^severity         │
  │   • Segment assignment: Trusted / Standard / Review /            │
  │     Quarantine / Blocked                                         │
  │   • Emits OpenFlow flow-mod commands on segment change           │
  │   • Persists hash-chained audit records to PostgreSQL            │
  └──────────┬─────────────────────────────┬────────────────────────┘
             │  psql                       │  WebSocket / REST
             ▼                             ▼
  ┌──────────────────────┐      ┌──────────────────────────────────┐
  │  PostgreSQL :5432    │      │        dashboard  :3000          │
  │  Hash-chained audit  │      │  React 18 + Tailwind + Recharts  │
  │  SHA-256 chain       │      │  Live topology map, trust        │
  │  ACID transactions   │      │  timeline, alert feed            │
  └──────────────────────┘      └──────────────────────────────────┘
             
  ┌──────────────────────────────────────────────────────────────────┐
  │  enforcement-sim  (Linux only — Mininet + Ryu + OpenFlow 1.3)   │
  │  Simulated: Core Switch, Quarantine Switch, OVS bridges          │
  │  Receives flow-mod commands from policy-engine via Ryu REST API  │
  └──────────────────────────────────────────────────────────────────┘
```

---

## Services

| Component               | Stack                              | Port  | Role                                                        |
|-------------------------|------------------------------------|-------|-------------------------------------------------------------|
| `fingerprint-agent`     | Python 3.11, Scapy, dpkt           | —     | Passive traffic capture → feature vector → classify         |
| `classification-service`| FastAPI, scikit-learn              | 8001  | Two-layer device classification (rules → ML)                |
| `policy-engine`         | Node.js 20, Express, ws, pg        | 8000  | Trust scoring, segment assignment, REST + WebSocket API     |
| `postgres`              | PostgreSQL 15-alpine               | 5432  | Hash-chained immutable audit log, device/policy persistence |
| `dashboard`             | React 18, Tailwind CSS, Recharts   | 3000  | Real-time topology map, trust timeline, alert feed          |
| `enforcement-sim`       | Mininet, Ryu, OpenFlow 1.3         | —     | Simulated SDN topology enforcing segment isolation          |

### Trust Score Segments

| Segment      | Score Range | Access Level                              |
|--------------|-------------|-------------------------------------------|
| Trusted      | 0.85 – 1.00 | Full access per device class policy       |
| Standard     | 0.60 – 0.85 | Normal, monitored                         |
| Review       | 0.40 – 0.60 | Limited; alert + human review queued      |
| Quarantine   | 0.20 – 0.40 | Internet/NVR-only; no lateral movement    |
| Blocked      | 0.00 – 0.20 | No network access                         |

---

## Development Guide

### classification-service (Python / FastAPI)

```bash
cd classification-service
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Run dev server (auto-reload)
uvicorn app.main:app --reload --port 8001

# Train the classifier
make train-classifier
```

### policy-engine (Node.js / Express)

```bash
cd policy-engine
npm install

# Requires a running PostgreSQL instance (use Docker or native)
cp ../.env.example ../.env         # already done if you ran make setup

# Run dev server (nodemon auto-reload)
npm run dev
```

### dashboard (React / Vite)

```bash
cd dashboard
npm install

# Dev server with HMR — points at policy-engine on :8000
npm run dev
# → http://localhost:5173

# Production build (output → dist/)
npm run build
```

### fingerprint-agent (Python / Scapy) — Linux only

```bash
cd fingerprint-agent
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Live capture (root required for raw sockets)
sudo python main.py --interface eth0

# Offline pcap replay
python main.py --pcap-file path/to/capture.pcap
```

### enforcement-sim (Mininet / Ryu) — Linux only

```bash
# Install dependencies (Ubuntu/Debian)
sudo apt-get install -y mininet python3-ryu

cd enforcement-sim

# Terminal 1 — start Ryu controller
ryu-manager ryu_app.py --ofp-tcp-listen-port 6633

# Terminal 2 — launch Mininet topology
sudo python topology.py
```

---

## Platform Requirements

| Component             | Linux | macOS | Windows |
|-----------------------|:-----:|:-----:|:-------:|
| postgres              |  ✅   |  ✅   |  ✅     |
| classification-service|  ✅   |  ✅   |  ✅     |
| policy-engine         |  ✅   |  ✅   |  ✅     |
| dashboard             |  ✅   |  ✅   |  ✅     |
| **fingerprint-agent** |  ✅   |  ⚠¹  |  ❌     |
| **enforcement-sim**   |  ✅   |  ❌   |  ❌     |

> ¹ Scapy on macOS works with elevated privileges but Mininet requires Linux netns.

`fingerprint-agent` and `enforcement-sim` **require a Linux host** (bare-metal or VM) due
to raw-socket promiscuous capture and Mininet kernel module dependencies. These services are
**intentionally excluded from `docker-compose.yml`**. Use `make fingerprint-live` or
`make topology` on your Linux machine.

---

## Project Structure

```
zt-microseg/
├── classification-service/  # FastAPI ML classifier
│   ├── app/
│   ├── classifier/
│   ├── models/              # .joblib files — git-ignored
│   └── requirements.txt
├── policy-engine/           # Node.js decision point
│   ├── src/
│   ├── db/                  # schema.sql, seed.sql, verify_chain.sql
│   └── package.json
├── fingerprint-agent/       # Python passive capture (Linux)
│   ├── extractors/
│   ├── main.py
│   └── requirements.txt
├── enforcement-sim/         # Mininet + Ryu SDN sim (Linux)
│   ├── topology.py
│   └── ryu_app.py
├── dashboard/               # React 18 SPA
│   ├── src/
│   └── package.json
├── docs/                    # Architecture diagrams, design notes
├── docker-compose.yml       # Core service orchestration
├── .env.example             # Environment variable template
├── Makefile                 # Developer workflow shortcuts
└── README.md
```

---

## Documentation

Extended documentation is in the [`docs/`](./docs/) folder:

- `docs/architecture.md` — Detailed component interaction diagrams
- `docs/trust-score-model.md` — Decay/recovery formulas, thresholds, rationale
- `docs/fingerprinting-signals.md` — DHCP, TLS JA3, TCP/IP, behavioural signals
- `docs/api-reference.md` — REST and WebSocket API specification
- `docs/audit-log.md` — Hash-chain schema and verification procedure
- `docs/limitations.md` — Honest scope limitations and known gaps

---

## Honest Limitations

This is a **proof-of-concept**, not a production system:

- The ML classifier is trained on a small synthetic/lab dataset — accuracy on rare device
  types is low and intentionally disclosed.
- `enforcement-sim` demonstrates control-plane logic only; real deployments would target
  hardware SDN (Cisco APIC, VMware NSX) or firewall APIs.
- The audit log's tamper-evidence lacks external notarization (a production system would
  notarise hashes to an append-only external store or blockchain).
- O(1) trust score updates and flow-level caching are deliberate engineering trade-offs for
  scalability, not oversights.

---

## License

MIT © 2025 — see [LICENSE](./LICENSE) for full text.
