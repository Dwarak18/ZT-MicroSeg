"""
fingerprinter/behavioral.py
───────────────────────────
Behavioral flow tracking for ZT-MicroSeg fingerprint-agent.

FlowTracker maintains per-device flow statistics over a sliding
5-minute window.  All state lives in-process; for a distributed
deployment replace the in-memory store with Redis Streams.
"""

from __future__ import annotations

import logging
import statistics
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)

# Sliding window duration in seconds (5 minutes)
_WINDOW_SECONDS: float = 300.0

# Maximum number of inter-packet timing samples kept per device
_MAX_TIMING_SAMPLES: int = 512


@dataclass
class _FlowRecord:
    """Represents a single network flow (5-tuple)."""
    src_ip:    str
    dst_ip:    str
    src_port:  int
    dst_port:  int
    protocol:  str
    start_ts:  float
    last_ts:   float
    byte_count: int = 0
    pkt_count:  int = 0

    @property
    def duration(self) -> float:
        return max(0.0, self.last_ts - self.start_ts)


@dataclass
class _DeviceState:
    """All tracked state for a single device."""
    # Completed + active flows within the sliding window
    flows: list[_FlowRecord] = field(default_factory=list)
    # Unique destination IPs seen
    dst_ips: set = field(default_factory=set)
    # Protocol → packet count
    protocol_counts: dict = field(default_factory=lambda: defaultdict(int))
    # Inter-packet arrival timestamps (used to compute variance)
    arrival_times: deque = field(default_factory=lambda: deque(maxlen=_MAX_TIMING_SAMPLES))
    # Active flow index: 5-tuple → _FlowRecord
    active_flows: dict = field(default_factory=dict)


def _make_5tuple(src_ip: str, dst_ip: str, src_port: int, dst_port: int, protocol: str) -> tuple:
    return (src_ip, dst_ip, src_port, dst_port, protocol)


def _protocol_name(proto_num: int) -> str:
    """Convert IP protocol number to name string."""
    _PROTO_MAP = {6: "TCP", 17: "UDP", 1: "ICMP", 132: "SCTP"}
    return _PROTO_MAP.get(proto_num, f"PROTO_{proto_num}")


class FlowTracker:
    """
    Tracks per-device network flow statistics over a sliding 5-minute window.

    Usage
    -----
    tracker = FlowTracker()
    tracker.track_packet(scapy_packet)
    features = tracker.get_behavioral_features("aa:bb:cc:dd:ee:ff")
    """

    def __init__(self, window_seconds: float = _WINDOW_SECONDS) -> None:
        self._window   = window_seconds
        self._devices: dict[str, _DeviceState] = defaultdict(_DeviceState)

    # ── Public API ────────────────────────────────────────────────────────

    def track_packet(self, packet: object, device_id: Optional[str] = None) -> None:
        """
        Update flow statistics from a Scapy packet.

        Parameters
        ----------
        packet    : Scapy packet
        device_id : Identifier for the device (MAC address preferred).
                    If None, the source MAC is extracted from the Ethernet layer.
        """
        try:
            from scapy.layers.inet import IP, TCP, UDP  # type: ignore
            from scapy.layers.l2   import Ether          # type: ignore

            now = time.monotonic()

            # ── Resolve device id ────────────────────────────────────────
            dev_id = device_id
            if dev_id is None:
                if packet.haslayer(Ether):  # type: ignore[attr-defined]
                    dev_id = packet.getlayer(Ether).src  # type: ignore[attr-defined]
                else:
                    dev_id = "unknown"

            state = self._devices[dev_id]

            # ── Prune stale flows ─────────────────────────────────────────
            self._prune(state, now)

            # ── Record arrival time ───────────────────────────────────────
            state.arrival_times.append(now)

            # ── Extract IP fields ─────────────────────────────────────────
            if not packet.haslayer(IP):  # type: ignore[attr-defined]
                return

            ip_layer  = packet.getlayer(IP)  # type: ignore[attr-defined]
            src_ip    = str(ip_layer.src)
            dst_ip    = str(ip_layer.dst)
            proto_num = int(ip_layer.proto)
            proto_str = _protocol_name(proto_num)
            pkt_len   = len(bytes(packet))

            src_port  = 0
            dst_port  = 0
            if packet.haslayer(TCP):  # type: ignore[attr-defined]
                tcp = packet.getlayer(TCP)  # type: ignore[attr-defined]
                src_port = int(tcp.sport)
                dst_port = int(tcp.dport)
            elif packet.haslayer(UDP):  # type: ignore[attr-defined]
                udp = packet.getlayer(UDP)  # type: ignore[attr-defined]
                src_port = int(udp.sport)
                dst_port = int(udp.dport)

            # ── Update destination diversity ──────────────────────────────
            state.dst_ips.add(dst_ip)

            # ── Update protocol counter ───────────────────────────────────
            state.protocol_counts[proto_str] += 1

            # ── Update or create flow ─────────────────────────────────────
            key = _make_5tuple(src_ip, dst_ip, src_port, dst_port, proto_str)
            if key in state.active_flows:
                flow = state.active_flows[key]
                flow.last_ts    = now
                flow.byte_count += pkt_len
                flow.pkt_count  += 1
            else:
                flow = _FlowRecord(
                    src_ip   = src_ip,
                    dst_ip   = dst_ip,
                    src_port = src_port,
                    dst_port = dst_port,
                    protocol = proto_str,
                    start_ts = now,
                    last_ts  = now,
                    byte_count = pkt_len,
                    pkt_count  = 1,
                )
                state.active_flows[key] = flow
                state.flows.append(flow)

        except ImportError:
            logger.warning("Scapy not available; skipping packet tracking.")
        except Exception as exc:  # noqa: BLE001
            logger.error("Error tracking packet: %s", exc, exc_info=True)

    def get_behavioral_features(self, device_id: str) -> dict:
        """
        Compute behavioral feature vector for the given device over the
        current sliding window.

        Returns
        -------
        dict with keys:
            avg_bytes_per_flow            : float
            avg_flow_duration             : float
            destination_ip_diversity      : int
            inter_packet_timing_variance  : float
            top_protocols                 : list[str]   (top 3 by pkt count)
            total_flows                   : int
            observation_window_seconds    : float
        """
        now   = time.monotonic()
        state = self._devices.get(device_id)

        if state is None:
            return self._empty_features()

        self._prune(state, now)

        all_flows = state.flows + list(state.active_flows.values())

        # ── avg_bytes_per_flow ────────────────────────────────────────────
        if all_flows:
            avg_bytes = statistics.mean(f.byte_count for f in all_flows)
        else:
            avg_bytes = 0.0

        # ── avg_flow_duration ─────────────────────────────────────────────
        if all_flows:
            avg_dur = statistics.mean(f.duration for f in all_flows)
        else:
            avg_dur = 0.0

        # ── inter_packet_timing_variance ──────────────────────────────────
        timing_var = 0.0
        times = list(state.arrival_times)
        if len(times) >= 2:
            deltas = [times[i] - times[i - 1] for i in range(1, len(times))]
            try:
                timing_var = statistics.variance(deltas) if len(deltas) >= 2 else 0.0
            except statistics.StatisticsError:
                timing_var = 0.0

        # ── top_protocols ──────────────────────────────────────────────────
        sorted_protos = sorted(
            state.protocol_counts.items(), key=lambda kv: kv[1], reverse=True
        )
        top_protocols = [proto for proto, _ in sorted_protos[:3]]

        return {
            "avg_bytes_per_flow":           round(avg_bytes, 4),
            "avg_flow_duration":            round(avg_dur, 4),
            "destination_ip_diversity":     len(state.dst_ips),
            "inter_packet_timing_variance": round(timing_var, 6),
            "top_protocols":                top_protocols,
            "total_flows":                  len(all_flows),
            "observation_window_seconds":   self._window,
        }

    def reset_device(self, device_id: str) -> None:
        """Clear all tracked state for the specified device."""
        self._devices.pop(device_id, None)

    # ── Private helpers ───────────────────────────────────────────────────

    def _prune(self, state: _DeviceState, now: float) -> None:
        """Remove flows and metadata older than the sliding window."""
        cutoff = now - self._window

        # Remove completed (non-active) stale flows
        state.flows = [f for f in state.flows if f.last_ts >= cutoff]

        # Expire active flows that haven't seen a packet in the window
        stale_keys = [k for k, f in state.active_flows.items() if f.last_ts < cutoff]
        for k in stale_keys:
            flow = state.active_flows.pop(k)
            # Keep the completed flow record if it's recent enough by start_ts
            if flow.start_ts >= cutoff:
                state.flows.append(flow)

        # Prune destination IPs — rebuild from remaining flows
        if stale_keys:
            all_flows = state.flows + list(state.active_flows.values())
            state.dst_ips = {f.dst_ip for f in all_flows}

    @staticmethod
    def _empty_features() -> dict:
        return {
            "avg_bytes_per_flow":           0.0,
            "avg_flow_duration":            0.0,
            "destination_ip_diversity":     0,
            "inter_packet_timing_variance": 0.0,
            "top_protocols":                [],
            "total_flows":                  0,
            "observation_window_seconds":   _WINDOW_SECONDS,
        }
