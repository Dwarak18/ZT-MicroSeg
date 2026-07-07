# 🔍 Passive Device Fingerprinting — ZT-MicroSeg

> How ZT-MicroSeg identifies device types without sending a single probe packet.

---

## Table of Contents

- [Overview](#overview)
- [Fingerprinting Signals](#fingerprinting-signals)
  - [DHCP Fingerprinting](#1-dhcp-fingerprinting)
  - [TLS ClientHello Fingerprinting](#2-tls-clienthello-fingerprinting)
  - [IP/TCP Stack Fingerprinting](#3-iptcp-stack-fingerprinting)
  - [Traffic Behavioral Fingerprinting](#4-traffic-behavioral-fingerprinting)
- [Feature Vector Schema](#feature-vector-schema)
- [Fingerprint Databases](#fingerprint-databases)
- [Limitations & Honest Assessment](#limitations--honest-assessment)

---

## Overview

**Passive fingerprinting** means we **never transmit a packet to identify a device**. Instead, we listen to the traffic a device naturally produces when it joins and uses the network.

The fingerprint-agent captures:
1. **DHCP negotiation** — reveals OS, vendor, device class
2. **TLS handshakes** — reveals client software, library versions
3. **IP/TCP stack behavior** — reveals OS-level networking parameters
4. **Traffic cadence** — reveals device behavioral class (IoT sensor vs. laptop vs. server)

---

## Fingerprinting Signals

### 1. DHCP Fingerprinting

When a device requests an IP address, it sends a **DHCP Discover/Request** message. Embedded in this message are options that reveal the device's identity.

#### Key DHCP Options

| Option | Name | What It Reveals |
|---|---|---|
| **Option 55** | Parameter Request List | The ordered list of DHCP options a device wants — highly OS-specific |
| **Option 60** | Vendor Class Identifier | Explicit vendor string (e.g., `"MSFT 5.0"` for Windows, `"udhcp"` for embedded Linux) |
| **Option 12** | Hostname | Device hostname (often reveals device type: `"iPhone"`, `"SAMSUNG-SM-G991B"`) |
| **Option 61** | Client Identifier | MAC address or hardware ID |
| **Option 77** | User Class | Application-level classification string |

#### Example: Option 55 Fingerprints

```
Windows 10:       1,3,6,15,31,33,43,44,46,47,119,121,249,252
Android (recent): 1,3,6,15,26,28,51,58,59,43
iOS 14+:          1,121,3,6,15,119,252,95,44,46
Embedded Linux:   1,28,2,3,15,6
Raspberry Pi:     1,28,2,3,15,6,119
```

These sequences are matched against **Fingerbank** and similar databases for rule-based classification.

---

### 2. TLS ClientHello Fingerprinting

When a device initiates a TLS connection, it sends a **ClientHello** message advertising its capabilities. This is highly indicative of the TLS library and OS.

#### JA3 Fingerprinting

JA3 computes an MD5 hash over:
- TLS version
- Cipher suites (sorted, GREASE values removed)
- Extensions (sorted, GREASE values removed)
- Elliptic curves
- Elliptic curve point formats

```
JA3 = MD5(TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats)
```

**Known JA3 hashes:**

| JA3 Hash | Client |
|---|---|
| `7dcce5b76c8b17472d024758970a406b` | Firefox 65 on Windows |
| `b386946a5a44d1ddcc843bc75336dfce` | Chrome 70 on macOS |
| `e7d705a3286e19ea42f587b6e7359d47` | Python requests library |
| `ada70206e40642a3e4461f35503241d5` | curl (common IoT usage) |

#### JA3S (Server Response)

JA3S fingerprints the **server's response** to the ClientHello — useful for identifying the server-side software a device connects to (e.g., revealing that an IoT device only ever connects to a specific vendor's cloud).

---

### 3. IP/TCP Stack Fingerprinting

**p0f-style passive OS fingerprinting** based on IP/TCP header values that are set by the OS kernel, not user-space applications.

#### Key Fields

| Field | What It Reveals |
|---|---|
| **IP TTL** | Initial TTL reveals OS (Linux: 64, Windows: 128, Cisco IOS: 255) |
| **TCP Window Size** | Default window size is OS-specific |
| **TCP Options Order** | The ordering of MSS, SACK, Timestamps, NOP, Window Scale |
| **IP Don't Fragment bit** | Set by Windows by default, not by most Linux |
| **IP Identification field** | Incrementing (Windows) vs. random (Linux/macOS) |

#### Example OS Signatures (p0f format)

```
# Linux 3.x / 4.x
4:64:0:*:mss*20,10:mss,sok,ts,nop,ws:df,id+:0

# Windows 10
4:128:0:*:8192,8:mss,nop,ws,nop,nop,sok:df,id+:0

# iOS 13+
4:64:0:*:65535,6:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0
```

---

### 4. Traffic Behavioral Fingerprinting

Beyond the handshake, **how a device uses the network** reveals its class:

| Metric | IoT Sensor | IP Camera | Laptop | Server |
|---|---|---|---|---|
| Flow duration | Short bursts | Long-lived streams | Variable | Very long |
| Bytes per flow | Small (< 1KB) | Large (video stream) | Variable | Large |
| Inter-packet timing | Regular/periodic | Continuous | Bursty | Response-driven |
| Destination diversity | Low (1–3 IPs) | Low (NVR only) | High (many IPs) | Low (clients only) |
| Protocol mix | MQTT, CoAP | RTSP, HTTP | HTTP/S, DNS, many | HTTP/S, DB protocols |
| DNS query rate | Very low | Low | High | Medium |

These behavioral features are extracted per-flow using **dpkt** and aggregated into a behavioral profile over a sliding window.

---

## Feature Vector Schema

The fingerprint-agent emits the following JSON feature vector to the classification service:

```json
{
  "device_id": "aa:bb:cc:dd:ee:ff",
  "timestamp": "2026-07-07T22:00:00Z",
  "dhcp": {
    "option_55": [1, 3, 6, 15, 31, 33, 43, 44],
    "option_60": "MSFT 5.0",
    "hostname": "DESKTOP-ABC123"
  },
  "tls": {
    "ja3": "7dcce5b76c8b17472d024758970a406b",
    "ja3s": "ec74a5c51106f0419184d0dd08fb05bc",
    "cipher_suites": [49195, 49199, 52393],
    "extensions": [0, 23, 65281, 10, 11]
  },
  "tcp_ip": {
    "ttl": 128,
    "window_size": 8192,
    "tcp_options_order": ["mss", "nop", "ws", "nop", "nop", "sok"],
    "df_bit": true
  },
  "behavioral": {
    "avg_flow_duration_s": 12.4,
    "avg_bytes_per_flow": 45200,
    "destination_ip_diversity": 42,
    "inter_packet_timing_variance": 0.87,
    "top_protocols": ["HTTPS", "DNS", "HTTP"]
  }
}
```

---

## Fingerprint Databases

| Database | Coverage | Notes |
|---|---|---|
| **Fingerbank** | 30,000+ device profiles | API-based lookup; used for DHCP Option 55 matching |
| **p0f database** | OS stack fingerprints | Embedded in p0f; used for TCP/IP matching |
| **JA3 database** (Salesforce) | 1000+ known TLS clients | Open-source hash→client lookup |
| **Synthetic lab dataset** | ~50 device types (PoC) | Custom-generated for this project's ML classifier |

---

## Limitations & Honest Assessment

> **This is the weakest component of ZT-MicroSeg. Be transparent about it.**

| Limitation | Impact | Mitigation |
|---|---|---|
| **Small training dataset** | Low ML classifier accuracy on rare device types | Use rule-based layer as primary; ML as fallback |
| **DHCP encryption (DNSSEC/DoT)** | DHCP is still unencrypted — low risk currently | N/A for PoC |
| **TLS 1.3 fingerprint reduction** | Fewer distinguishing fields than TLS 1.2 | JA3 still partially effective; ECH is future risk |
| **Fingerprint spoofing** | Attacker can clone known fingerprints | Behavioral baseline catches behavioral mismatches; see [edge-cases.md](edge-cases.md) |
| **Cold-start problem** | New device has no behavioral baseline | Default-deny segment assignment until baseline established |

The fingerprinting subsystem is a **best-effort classifier**, not a ground truth oracle. The policy engine is designed to handle uncertain classifications gracefully (lower initial trust score for low-confidence classifications).
