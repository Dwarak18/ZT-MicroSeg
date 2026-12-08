# Local setup and validation

Use Windows PowerShell from the repository root. The local tests and generated packet replay use Python 3.11 and Node.js 20 or newer. Git is needed to work with the checkout. Docker Desktop with the Compose plugin and Linux containers runs the full stack on Windows. On Linux, Docker Engine with the Compose plugin provides the same core services. Keep Mininet, Open vSwitch, and Ryu in the separate [Linux lab](../enforcement-sim/README.md). [Docker Desktop installation and Windows requirements](https://docs.docker.com/desktop/setup/install/windows-install/).

## Install the local dependencies

```powershell
git --version
py -3.11 --version
node --version
npm.cmd --version

py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r classification-service/requirements.txt -r fingerprint-agent/requirements.txt
.\.venv\Scripts\python.exe -m pip check
npm.cmd --prefix policy-engine ci
npm.cmd --prefix dashboard ci
```

If WinGet is available and Docker Desktop is missing, run `winget install --id Docker.DockerDesktop --exact` or use the Docker installer linked above. Complete any Windows or WSL setup prompted by Docker, start Docker Desktop, and check `docker info` and `docker compose version`. The stack uses a fixed `172.20.0.0/24` Docker subnet, so check for overlapping Docker networks if Compose reports an address-pool conflict.

If Python installation fails with a Windows path-length error, use a shorter checkout path or map the checkout to an unused drive letter before creating the virtual environment. `subst R: "$PWD"` maps the current directory to `R:`. Use that path consistently while installing and running the environment.

## Verify the code without Docker

```powershell
npm.cmd --prefix policy-engine test
npm.cmd --prefix dashboard run build
Push-Location fingerprint-agent
try { ..\.venv\Scripts\python.exe -m unittest discover -s tests } finally { Pop-Location }
```

## Verify the four-service stack

The default Compose file publishes ports on localhost for the development lab. Set a local database password in `.env` before starting a fresh stack. PostgreSQL initialization settings take effect when the data volume is first created.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
docker compose config --quiet
docker compose up -d --build --wait
docker compose ps
Invoke-RestMethod http://localhost:8000/health
Invoke-RestMethod http://localhost:8001/health
.\.venv\Scripts\python.exe scripts/demo_flow.py
```

Open [the dashboard](http://localhost:3000) and select the MAC printed by the script. The interactive demo pauses before sending the simulated event so you can see the policy transition from the laptop segment to quarantine. Verify switch behavior separately in the [Linux simulator](../enforcement-sim/README.md).

After the demo, verify the audit chain using the database credentials already set inside the container. Expect a nonzero record count and zero broken records.

```powershell
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -f /opt/zt-microseg/verify_chain.sql'
docker compose down
```

`docker compose down` preserves the database volume. PostgreSQL schema and audit workflow details live in the [audit guide](../audit-log/README.md). For the optional Windows ARP-cache observer, see the [root README](../README.md#quick-start).

## Verified Windows baseline

On December 7, 2026, Python 3.11.9, Node.js 24.15.0, and Docker Desktop's WSL 2 backend passed the local baseline. Four policy tests and four fingerprint-agent tests passed. The dashboard built and returned HTTP 200 from Compose, and both APIs passed their health checks. With the application ports bound to localhost, synthetic replay registered `windows_laptop` in `employee_laptop`, then moved it to `quarantine` at trust `0.604`. PostgreSQL reported three audit records and zero broken links. Dashboard interaction and Linux switch enforcement are separate checks.

The persistence follow-up passed five policy tests and a localhost-only Compose integration run. The run checked concurrent submissions, case-insensitive duplicate detection, an intentionally failed audit write and rollback, dashboard WebSocket delivery, a policy-engine restart, and an explicit unblock. The audit query returned eight rows with zero broken links.

For a quick restart check, use the demo's printed device ID and compare the state before and after restarting only the policy engine.

```powershell
$deviceId = '<MAC printed by the demo>'
Invoke-RestMethod "http://localhost:8000/devices/$deviceId/state"
docker compose restart policy-engine
docker compose up -d --wait policy-engine
Invoke-RestMethod "http://localhost:8000/devices/$deviceId/state"
```

The policy service creates the snapshot table at startup and restores state before accepting requests. With a separately managed PostgreSQL instance, apply the [audit schema](../audit-log/init/01_schema.sql) and give the service user the database permissions required for startup schema creation and subsequent reads and writes. Preserve existing database volumes across upgrades. Audit rows from older versions remain available, and devices need a new registration to acquire a complete snapshot.
