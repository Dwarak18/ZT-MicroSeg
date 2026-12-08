---
name: zt-lab-validation
description: Set up or validate the ZT-MicroSeg development stack, offline packet replay, dashboard build, and PostgreSQL audit chain.
---

# Validate the ZT-MicroSeg lab

Find the repository root and follow `docs/setup.md`. Start with the native test or build that matches the change. For a cross-service change, verify the classifier and policy health endpoints, then run `scripts/demo_flow.py` with the generated capture. The expected device starts in the employee-laptop segment and transitions to quarantine after the simulated event.

For persistence changes, check `audit-log/scripts/verify_chain.sql` against a database that contains decisions from the demo. Preserve the database volume during routine teardown. Record dependency, unit, integration, and enforcement results at the layer actually tested. Use the isolated Linux simulator when a task needs packet-level enforcement evidence.
