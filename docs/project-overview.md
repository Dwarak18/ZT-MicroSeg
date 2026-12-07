# ZT-MicroSeg project overview

ZT-MicroSeg is a lab proof of concept for adjusting a device's network segment as its classification and observed behavior change. The repeatable demo generates a small packet capture and submits a simulated behavior event. This gives us a known device and expected policy transition to verify.

| Component | Current responsibility | Code entry point |
| --- | --- | --- |
| Fingerprint agent | Extracts passive features and calls the classifier, then forwards the result to policy | [`fingerprint-agent/main.py`](../fingerprint-agent/main.py), [`emitter.py`](../fingerprint-agent/fingerprinter/emitter.py) |
| Classifier | FastAPI `/classify` endpoint with rule matching and a Random Forest fallback. The baseline model uses synthetic training data. | [`main.py`](../classification-service/main.py), [`pipeline.py`](../classification-service/classifier/pipeline.py) |
| Policy engine | Registers devices, applies behavior events, computes trust, selects segments, and publishes WebSocket updates | [`routes/devices.js`](../policy-engine/src/routes/devices.js), [`policyEngine.js`](../policy-engine/src/policyEngine.js) |
| Audit log | PostgreSQL decision history with hash-chain verification | [`auditLog.js`](../policy-engine/src/auditLog.js), [`verify_chain.sql`](../audit-log/scripts/verify_chain.sql) |
| Dashboard | Fetches current device state and shows segment, trust, and alert updates | [`App.jsx`](../dashboard/src/App.jsx) |
| Enforcement simulator | Ryu/OpenFlow integration for an isolated Linux topology | [`enforcement.js`](../policy-engine/src/enforcement.js), [simulator guide](../enforcement-sim/README.md) |

The policy catalog gives server, laptop, sensor, and camera classes their own score floors. Unmapped classes and devices below their class floor generally enter quarantine. A score below `0.20` blocks the device, and a blocked device requires an administrative override. PostgreSQL commits the current device snapshot and associated audit rows in one transaction. One policy-engine instance serves reads from a cache restored at startup, and writes for the same device are processed in order. Older audit-only databases keep their event history and start capturing complete snapshots when devices register under this version. Older audit entries contain only partial state.

The dashboard may also display a Windows ARP-cache view through the optional local observer. Those observations are approximate and independent of classified devices and policy decisions.

The policy service calculates segments independently of Ryu availability. When Ryu is reachable, it submits source-MAC rules for allowed IPv4 destinations and service ports, with an explicit default drop. The API exposes a separate controller status and periodically restores missing rules. The lab covers one switch and stateless traffic; see the [enforcement guide](../enforcement-sim/README.md). The classifier still needs independent labeled evaluation.

For local commands, see [setup](setup.md). For priorities and completion criteria, see [roadmap](roadmap.md).
