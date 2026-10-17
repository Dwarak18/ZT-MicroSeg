
# ZT-MicroSeg

ZT-MicroSeg is a network security platform built on the principles of [[Zero Trust]] and [[Micro-Segmentation]].

## Purpose

The project prevents [[Lateral Movement]] by continuously evaluating connected devices and dynamically enforcing network policies.

## Workflow

```text
Device
   │
   ▼
[[Fingerprint Agent]]
   │
   ▼
[[Device Classification]]
   │
   ▼
[[Trust Scoring]]
   │
   ▼
[[Policy Engine]]
   │
   ▼
[[SDN]]
   │
   ▼
[[OpenFlow]]
   │
   ▼
[[Dashboard]]
```

## Related Notes

- [[Zero Trust]]
- [[Micro-Segmentation]]
- [[Policy Engine]]
- [[Fingerprint Agent]]
- [[Trust Scoring]]
- [[Audit Logging]]
- [[Use Cases]]
- [[Technologies]]