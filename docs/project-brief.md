# ZT-MicroSeg project brief

Use this as the shared context for engineering, research, presentations, and AI-assisted work. Start here when asked what the project is, why it exists, who can use it, how it works, or what to build next. Use the [implementation map](project-overview.md), [setup and verification guide](setup.md), and [roadmap](roadmap.md) for details.

## What problem does it solve?

A lab network can contain laptops, servers, and IoT devices with very different access needs. A static assignment often outlives the evidence used to make it. An alert can tell an operator that something changed, while a policy decision can also say what access a device should retain. ZT-MicroSeg makes that decision process visible and repeatable. A synthetic laptop is classified, receives a segment, and moves to quarantine after a simulated anomaly. The dashboard exposes the change and an audit trail records the decision.

The project explores one part of Zero Trust: making conditional network access decisions as evidence changes. A passive fingerprint is an estimate of device type. Strong device identity, user authentication, and authorization to individual resources require additional controls. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final)

## Who can use it and who benefits?

| Audience | What they can do today | What they could gain |
| --- | --- | --- |
| Students and instructors | Run the offline demo, inspect trust thresholds, and trace decisions through the code and audit log. | A repeatable exercise in device classification, containment, and the limits of passive signals. |
| Network engineers and security researchers | Compare policy alternatives in an isolated lab and inspect controller integration. | Evidence about which policy decisions and switch rules work under defined scenarios. |
| Network and security operations teams | Evaluate the workflow in a sandbox and review decision history or overrides. | A way to assess the operator experience before considering integration with approved controls. |
| Users and owners of managed devices | Participate in a future approved pilot with clear notice and a remediation path. | Potentially better containment of unrelated incidents and clearer reasons for access changes. This depends on measured false quarantines and recovery times. |

Start with generated captures on a developer machine. Use an isolated topology for packet-level validation and an approved corpus for classifier evaluation. Production networks and unattended enforcement require a separate readiness decision.

## How does it work?

1. The fingerprint agent extracts passive signals from a capture and sends features to the classifier.
2. The classifier uses rules and, when needed, a Random Forest trained on synthetic examples. It returns a device type and confidence.
3. The policy engine combines the type, confidence, current trust, and incoming events to decide a segment. Each successful write commits the device snapshot and audit events together in PostgreSQL.
4. The policy engine sends updates to the dashboard. Its optional Ryu integration submits flow changes to the controller. Packet observations from a test topology are the evidence for switch enforcement.

## How does it differ from adjacent approaches?

| Approach | Decision it helps make | Where ZT-MicroSeg fits |
| --- | --- | --- |
| Static VLANs and firewall rules | Which configured segments or address ranges can communicate? | The prototype proposes a new device segment when the device's classification or behavior changes. It can provide a decision layer for a segmentation mechanism. |
| Passive network monitoring | What happened on the observed network? | Monitoring can supply evidence. The prototype consumes classification and behavior events and records the resulting access decision. Zeek is an example of a passive monitoring system. [Zeek documentation](https://docs.zeek.org/en/current/about/monitoring.html) |
| Identity-based NAC or Zero Trust access | Is an authenticated subject or device allowed to access this resource? | The prototype explores a narrower decision based on inferred device type and observed events. A future integration could combine those signals with authenticated identity and resource policy. [NIST SP 800-207](https://csrc.nist.gov/pubs/sp/800/207/final) |
| Manual quarantine | Which device should an operator contain after reviewing an incident? | The prototype can produce a containment decision automatically in a lab and records administrator overrides. A wider rollout depends on override authorization, reliable enforcement, and acceptable false positives. |

## Gap analysis and future work

| Gap | Why it matters | Next implementation and acceptance evidence |
| --- | --- | --- |
| Stateful and multi-switch enforcement | The current single-switch policy matches individual packets by source, destination, and port. Return traffic and devices crossing switches require their own policy. | Define reply handling and switch attachment, then verify bidirectional sessions and isolation at each enforcement point. |
| Controller outage behavior | Missing rules are restored after reconnect, while an unreachable switch can still have stale rules. | Measure time to recovery and define an outage policy. Extend inventory checks if the deployment requires detection of individual changes within a complete rule set. |
| Authenticated event sources and operator access | Classification, events, and overrides cross a trust boundary. | Authenticate service calls and authorize overrides. Verify that unauthorized requests leave state, audit history, and controller rules untouched. |
| Classification and event quality | Synthetic evidence establishes workflow behavior. Its accuracy in a mixed real network remains unknown. | Evaluate on approved labeled data and measure precision, recall, unknown-device decisions, false quarantines, and time to recovery. Document how behavior events are produced. |
| Audit and scaling | The current state cache assumes one policy-engine instance. Retries can duplicate behavior submissions, and a database administrator controls the audit store. | Introduce event identifiers and test retries, decide how multiple instances coordinate, and evaluate independent audit retention or anchoring when a deployment requires it. |
| Operator experience | A technically correct transition can still cause avoidable disruption. | Validate the dashboard in a browser, explain the evidence behind decisions, and test operator review and remediation with representative scenarios. |

## Questions to ask before proposing work

- **Why now?** Which failed test, operator need, or evidence justifies changing this behavior? What would be the effect of leaving it as it is?
- **Who benefits?** Who runs it, who receives the decision, and who could be disrupted by a false quarantine?
- **What changes?** Which part of the chain owns the change? What does a successful result look like at its normal entry point?
- **Where does it apply?** Distinguish generated replay, an isolated switch lab, and a proposed deployment. Identify the relevant network, data, and identity boundaries.
- **How is it verified?** Identify baseline behavior, an observable metric, and a failure case. For cross-service changes, check policy output, audit records, and the client. For enforcement, verify traffic on the switch.
- **What alternatives exist?** Could a static policy, review workflow, or integration solve the actual problem with less complexity?
- **What is still unknown?** Cite the code or test evidence behind each claim. Describe hypotheses, future ideas, and measured results explicitly. Ask the user only when a decision would materially change project scope or authority.

When updating this brief, keep the project purpose stable and update the gaps as evidence changes. Put runnable commands and observed results in [setup](setup.md), and keep priority and acceptance criteria in the [roadmap](roadmap.md).
