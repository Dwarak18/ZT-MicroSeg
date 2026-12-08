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

Start with the [shared project brief](docs/project-brief.md) for the purpose, intended users, comparisons, and gaps. Use [local setup](docs/setup.md) for Windows verification, the [project overview](docs/project-overview.md) to navigate the code, and the [roadmap](docs/roadmap.md) for implementation priorities.

> **Prerequisites:** Docker Desktop (or Docker Engine + Compose v2), Git.  
> For `fingerprint-agent` and `enforcement-sim` see [Platform Requirements](#platform-requirements).

```bash
# 1. Clone the repository
git clone https://github.com/Dwarak18/zt-microseg.git
cd zt-microseg

# 2. Create your local environment file
cp .env.example .env          # then open .env and review the defaults

# 3. Start the four core services (Docker Desktop must be running)
docker compose up -d --build
```

| Service              | URL                         |
|----------------------|-----------------------------|
| Dashboard            | http://localhost:3000       |
| Policy Engine REST   | http://localhost:8000       |
| Classification API   | http://localhost:8001       |
| PostgreSQL           | localhost:5432              |

### Show this computer's recently seen network addresses

On Windows, start the local observer on the **same computer as the dashboard
browser**:

```powershell
python scripts/local_network_observer.py
```

Open or refresh http://localhost:3000. The "Devices seen on local network"
panel reads this computer's Wi-Fi ARP cache every 15 seconds. It shows IP/MAC
addresses, the router, and an approximate total that includes this laptop.
The observer binds only to `127.0.0.1:8765` and accepts the local dashboard
origin. It performs no packet interception or active scan. An ARP entry may be
stale or wired, and quiet devices may be missing; the router's connected-device
page is the source for a current Wi-Fi-only count. These observations stay
separate from classified devices and never change trust scores or enforcement.

Stop everything: `docker compose down`

Tail logs: `docker compose logs -f`

Destroy the demo database: `docker compose down -v`

### Run the end-to-end demo

The offline demo works on Windows, macOS, or Linux; live interface capture and
Mininet enforcement still require Linux. With the core containers healthy, run:

```bash
python -m pip install -r fingerprint-agent/requirements.txt
python scripts/demo_flow.py
```

The script creates a temporary sample packet capture, replays it through the
fingerprint agent, checks that a Windows laptop was registered, then sends an
anomaly that should move it to quarantine. In an interactive terminal, it waits
for you to open http://localhost:3000 and select the printed MAC address before
sending the anomaly. The dashboard shows
the current trust score and segment; its timeline starts when you open it.

To validate the local logic without Docker, run `npm test` in `policy-engine`
and `python -m unittest discover -s tests` in `fingerprint-agent`.
The Ryu/Mininet switch test requires a separate Linux host and the commands in
[`enforcement-sim/README.md`](enforcement-sim/README.md).

On Windows, this repository's long folder name can exceed the path limit of
some Python scientific packages and Vite's local development server. Docker
avoids those native path issues. For local development, map the checkout to an
unused short drive letter in PowerShell (`subst R: "$PWD"`), then work from `R:\`.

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
  │   • PostgreSQL device state with an in-memory read cache        │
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
  │  Simulated: Dedicated Open vSwitch bridge and Mininet hosts      │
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
| `postgres`              | PostgreSQL 15-alpine               | 5432  | Hash-chained audit log and persisted device policy state   |
| `dashboard`             | React 18, Tailwind CSS, Recharts   | 3000  | Real-time topology map, trust timeline, alert feed          |
| `enforcement-sim`       | Mininet, Ryu, OpenFlow 1.3         | —     | Simulated SDN topology enforcing segment isolation          |

### Trust Score and Segments

A known device stays in its class segment while its score meets that class's
floor. Below that floor it moves to quarantine; below 0.20 it is blocked.
Blocked devices require an administrator override to leave that state.

| Device class segment | Trust floor |
|----------------------|-------------|
| Server               | 0.80        |
| Employee laptop      | 0.65        |
| IoT sensor           | 0.50        |
| IoT camera           | 0.35        |

Device labels without a dedicated policy, including phones and VoIP devices,
start in quarantine. The lab switch requires an allowed IPv4 destination and
service port. For rule precedence and the isolation checks, see the
[OpenFlow lab guide](enforcement-sim/README.md).

---

## Development Guide

### classification-service (Python / FastAPI)

```bash
cd classification-service
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt

# Run dev server (auto-reload)
uvicorn main:app --reload --port 8001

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
# → http://localhost:3000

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

Use the [OpenFlow lab guide](enforcement-sim/README.md) to install Ryu and Mininet,
start the dedicated switch, and verify forwarding before and after quarantine.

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

Live packet capture and `enforcement-sim` **require a Linux host** (bare-metal or VM)
due to raw-socket and Mininet kernel dependencies. Offline `.pcap` replay can
run on Windows or macOS with Scapy installed. These components are excluded
from `docker-compose.yml` and run on the host.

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
- `docs/trust-score.md` — Decay/recovery formulas, thresholds, rationale
- `docs/fingerprinting.md` — DHCP, TLS JA3, TCP/IP, behavioural signals
- `docs/policy-engine.md` — Policy model and API behavior
- `audit-log/README.md` — Hash-chain schema and verification procedure
- `docs/edge-cases.md` — Scope limitations and failure modes

---

## Honest Limitations

This is a **proof-of-concept**, not a production system:

- The ML classifier is trained on a small synthetic/lab dataset — accuracy on rare device
  types is low and intentionally disclosed.
- The OpenFlow lab covers stateless IPv4 rules on one virtual switch.
  Stateful and multi-switch enforcement require additional validation and design.
- The audit log's tamper-evidence lacks external notarization (a production system would
  notarise hashes to an append-only external store or blockchain).
- O(1) trust score updates and flow-level caching are deliberate engineering trade-offs for
  scalability, not oversights.

---

## License

MIT © 2025 — see [LICENSE](./LICENSE) for full text.
