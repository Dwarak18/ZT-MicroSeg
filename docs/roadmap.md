# Implementation roadmap

| Order | Status | Work | Completion evidence |
| --- | --- | --- | --- |
| 1 | Core flow verified | Run the Windows offline demo and verify the state change through REST, audit history, and the dashboard's WebSocket endpoint. | The synthetic laptop moves to quarantine. The dashboard build and proxied WebSocket passed. Browser interaction remains open. |
| 2 | Implemented and verified | Keep current policy state and audit events in one PostgreSQL transaction. Check class floors, unknown types, duplicate registration, blocked devices, and override behavior. | Concurrent events remain ordered, a failed audit write leaves the previous state in place, and a blocked device stays blocked across a restart until an explicit override. The verification run reported eight intact audit records. |
| 3 | Verified on one virtual switch | Translate the catalog into destination and service rules, expose controller status, and reconcile missing rules. | Ryu and Open vSwitch traces showed the intended forwarding and drops before and after quarantine and blocking. Disconnecting Ryu surfaced a failure, and reconnecting restored the rules. |
| 4 | Next | Authenticate event sources and authorize operators before network exposure. Evaluate event retry behavior. | Unauthorized requests leave state and audit history untouched. Retrying an accepted event produces the intended idempotent outcome. |
| 5 | Pending | Evaluate classifier quality on approved labeled data. | A held-out evaluation reports class counts, error patterns, confidence thresholds, and false quarantines. |

Keep Windows development independent of live capture and switch setup. Record verification results in [setup](setup.md) and use the [project brief](project-brief.md) to assess proposals against project goals.
