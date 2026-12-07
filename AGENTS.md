# ZT-MicroSeg repository guidance

ZT-MicroSeg is a defensive lab prototype. Read the [shared project brief](docs/project-brief.md) for the purpose, users, comparisons, gaps, and questions to ask before proposing work. See [project state](docs/project-overview.md) for implementation details and [roadmap](docs/roadmap.md) for priorities.

- Use [local setup](docs/setup.md) for reproducible commands. Python 3.11 and the two npm lockfiles define the native development baseline. Compose owns PostgreSQL initialization and core service networking.
- For fingerprint changes, trace `fingerprint-agent/fingerprinter/emitter.py`, `classification-service/schemas.py`, and `policy-engine/src/routes/devices.js` before changing payloads. Use generated packet fixtures for repeatable work.
- For policy changes, trace `trustScore.js`, `segmentDecision.js`, `segmentCatalog.js`, and `policyEngine.js`. Keep default quarantine and the blocked-state override behavior explicit. Keep policy decisions, Ryu controller responses, and verified switch behavior distinct in reports.
- For persistence and audit work, review `policy-engine/src/db/deviceState.sql`, `policy-engine/src/auditLog.js`, and `audit-log/scripts/verify_chain.sql` together. Preserve transaction boundaries and existing audit history. Keep local secrets and real captures out of commits.
- Run the relevant existing unit tests or dashboard build. Use the synthetic demo for cross-service changes and an isolated Linux topology for switch enforcement checks. Record which layers were actually verified.
- Use the project skills indexed in [SKILL.md](SKILL.md) for repeatable lab validation and policy changes.
