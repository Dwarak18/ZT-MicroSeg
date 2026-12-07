---
name: zt-policy-change
description: Change or review ZT-MicroSeg device classification mappings, trust scoring, segment transitions, override handling, audit behavior, or simulated enforcement.
---

# Change ZT-MicroSeg policy

- Trace changes from `classification-service/schemas.py` and `fingerprint-agent/fingerprinter/emitter.py` to `policy-engine/src/routes/devices.js` whenever the device or event payload changes.
- Use `policy-engine/src/segmentCatalog.js` and `segmentDecision.js` for class mapping, thresholds, and transitions. Review `trustScore.js` and `policyEngine.js` for scoring and decision side effects. Check behavior at the class floor and block threshold when either changes, and exercise unknown, quarantined, and blocked device paths affected by the change.
- Run `npm.cmd --prefix policy-engine test` from the repository root on Windows. For changes that span services, follow `docs/setup.md` and confirm decision state, dashboard updates, and the audit chain.
- For controller changes, inspect `policy-engine/src/enforcement.js` and `enforcement-sim/README.md`. Treat controller responses and switch-level isolation as separate verification steps. Use only the isolated lab topology for switch checks.
