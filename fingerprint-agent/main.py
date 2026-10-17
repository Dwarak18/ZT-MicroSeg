"""
fingerprint-agent/main.py
─────────────────────────
Entry point for the ZT-MicroSeg fingerprint-agent.

Modes
─────
  --interface <iface>   Live capture using Scapy sniff()
  --pcap-file  <path>   Offline replay using dpkt pcap reader

For each packet the full fingerprinting pipeline is run:
  DHCP → TLS → TCP/IP → Behavioral → emit to classification-service

Environment variables (see .env.example):
  CLASSIFICATION_SERVICE_URL  URL of the classification-service
  INTERFACE                   Default network interface
  PCAP_FILE                   Default pcap file path
  LOG_LEVEL                   Python log level (default: INFO)
"""

from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import logging
import os
import sys
import time
from typing import Optional

from dotenv import load_dotenv

load_dotenv()

# ── Logging setup ─────────────────────────────────────────────────────────────
_LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level    = getattr(logging, _LOG_LEVEL, logging.INFO),
    format   = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt  = "%Y-%m-%dT%H:%M:%S",
    stream   = sys.stdout,
)
logger = logging.getLogger("fingerprint-agent")

# ── Local imports (after logging is configured) ───────────────────────────────
from fingerprinter.dhcp       import extract_dhcp_features
from fingerprinter.tls        import extract_tls_features
from fingerprinter.tcp_ip     import extract_tcp_ip_features
from fingerprinter.behavioral import FlowTracker
from fingerprinter.emitter    import emit_features, close as close_emitter


# ── Global flow tracker (shared across all packets) ───────────────────────────
_flow_tracker = FlowTracker()

# Minimum inter-emission interval per device (seconds)
# Prevents flooding the classification service with every single packet.
_EMIT_INTERVAL: float = 5.0
_last_emit: dict[str, float] = {}
_emission_loop: Optional[asyncio.AbstractEventLoop] = None
_pending_emissions: set[concurrent.futures.Future] = set()


# ── Fingerprinting pipeline ───────────────────────────────────────────────────

def _resolve_device_id(packet: object) -> str:
    """Derive a stable device ID from the Ethernet source MAC or IP src."""
    try:
        from scapy.layers.l2   import Ether  # type: ignore
        from scapy.layers.inet import IP     # type: ignore
        if packet.haslayer(Ether):           # type: ignore[attr-defined]
            return packet.getlayer(Ether).src  # type: ignore[attr-defined]
        if packet.haslayer(IP):              # type: ignore[attr-defined]
            return packet.getlayer(IP).src   # type: ignore[attr-defined]
    except Exception:
        pass
    return "unknown"


def _resolve_src_meta(packet: object) -> dict:
    """Extract source IP and MAC for the feature vector envelope."""
    meta: dict = {"src_ip": None, "src_mac": None}
    try:
        from scapy.layers.l2   import Ether  # type: ignore
        from scapy.layers.inet import IP     # type: ignore
        if packet.haslayer(Ether):           # type: ignore[attr-defined]
            meta["src_mac"] = packet.getlayer(Ether).src  # type: ignore[attr-defined]
        if packet.haslayer(IP):              # type: ignore[attr-defined]
            meta["src_ip"] = packet.getlayer(IP).src      # type: ignore[attr-defined]
    except Exception:
        pass
    return meta


def _process_packet(packet: object) -> None:
    """
    Run the full fingerprinting pipeline on a single Scapy packet and,
    if enough time has passed since the last emission for this device,
    POST the assembled feature vector to the classification-service.
    """
    try:
        device_id = _resolve_device_id(packet)

        # ── Update behavioral flow tracker ────────────────────────────────
        _flow_tracker.track_packet(packet, device_id=device_id)

        # ── Rate-limit per-device emissions ───────────────────────────────
        now = time.monotonic()
        if now - _last_emit.get(device_id, 0.0) < _EMIT_INTERVAL:
            return
        _last_emit[device_id] = now

        # ── Extract all feature layers ─────────────────────────────────────
        dhcp_feats     = extract_dhcp_features(packet)
        tls_feats      = extract_tls_features(packet)
        tcpip_feats    = extract_tcp_ip_features(packet)
        behav_feats    = _flow_tracker.get_behavioral_features(device_id)
        meta           = _resolve_src_meta(packet)

        feature_vector: dict = {
            "device_id":  device_id,
            "src_ip":     meta["src_ip"],
            "src_mac":    meta["src_mac"],
            "timestamp":  time.time(),
            "dhcp":       dhcp_feats,
            "tls":        tls_feats,
            "tcp_ip":     tcpip_feats,
            "behavioral": behav_feats,
        }

        # ── Emit asynchronously ───────────────────────────────────────────
        # Capture/replay runs in a worker thread. Submit HTTP work to the
        # main event loop, which remains free to process it during replay.
        if _emission_loop is None:
            raise RuntimeError("Emission loop has not been initialized")
        future = asyncio.run_coroutine_threadsafe(
            emit_features(device_id, feature_vector), _emission_loop
        )
        _pending_emissions.add(future)
        future.add_done_callback(_pending_emissions.discard)

    except Exception as exc:  # noqa: BLE001
        logger.error("Pipeline error on packet: %s", exc, exc_info=True)


# ── Live capture ──────────────────────────────────────────────────────────────

def _live_capture(interface: str) -> None:
    """Start Scapy live capture on *interface*."""
    try:
        from scapy.all import sniff  # type: ignore
    except ImportError:
        logger.critical("Scapy is not installed.  Cannot perform live capture.")
        sys.exit(1)

    logger.info("Starting live capture on interface '%s' (Ctrl-C to stop).", interface)
    try:
        sniff(
            iface  = interface,
            prn    = _process_packet,
            store  = False,  # do not accumulate packets in memory
        )
    except KeyboardInterrupt:
        logger.info("Capture interrupted by user.")
    except Exception as exc:
        logger.critical("Scapy sniff() failed: %s", exc, exc_info=True)
        sys.exit(1)


# ── Pcap file replay ──────────────────────────────────────────────────────────

def _pcap_replay(pcap_path: str) -> None:
    """Read packets from a pcap file using dpkt and feed them into the pipeline."""
    import dpkt  # type: ignore

    logger.info("Replaying pcap file: %s", pcap_path)

    try:
        # scapy.all registers Ethernet link types before decoding the pcap.
        from scapy.all import rdpcap  # type: ignore

        packets = rdpcap(pcap_path)
        logger.info("Loaded %d packets from %s.", len(packets), pcap_path)

        for pkt in packets:
            _process_packet(pkt)

        logger.info("Pcap replay complete.")

    except ImportError:
        # Scapy rdpcap unavailable — parse with dpkt, wrap in minimal object
        logger.warning("Scapy rdpcap not available; falling back to dpkt reader.")
        _pcap_replay_dpkt(pcap_path)
    except FileNotFoundError:
        logger.critical("Pcap file not found: %s", pcap_path)
        sys.exit(1)
    except Exception as exc:
        logger.critical("Error reading pcap: %s", exc, exc_info=True)
        sys.exit(1)


def _pcap_replay_dpkt(pcap_path: str) -> None:
    """
    Fallback pcap reader using dpkt alone.
    Wraps raw ethernet frames in a minimal packet-like object so the
    pipeline can still extract IP/TCP features using dpkt.
    """
    import dpkt  # type: ignore

    class _DpktPacket:
        """Thin wrapper so dpkt frames expose haslayer / getlayer stubs."""

        def __init__(self, eth: dpkt.ethernet.Ethernet, raw: bytes) -> None:
            self._eth = eth
            self._raw = raw
            self._ip: Optional[object] = getattr(eth, "data", None)

        def haslayer(self, layer_cls: type) -> bool:  # noqa: D102
            return False  # dpkt path skips Scapy-specific layers

        def getlayer(self, layer_cls: type) -> None:  # noqa: D102
            return None

        def __len__(self) -> int:
            return len(self._raw)

    try:
        with open(pcap_path, "rb") as f:
            reader = dpkt.pcap.Reader(f)
            count = 0
            for _ts, raw in reader:
                try:
                    eth = dpkt.ethernet.Ethernet(raw)
                    _process_packet(_DpktPacket(eth, raw))
                    count += 1
                except Exception as exc:
                    logger.debug("dpkt frame error: %s", exc)
            logger.info("dpkt replay complete — %d frames processed.", count)
    except Exception as exc:
        logger.critical("dpkt pcap read failed: %s", exc, exc_info=True)
        sys.exit(1)


# ── Entry point ───────────────────────────────────────────────────────────────

def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="ZT-MicroSeg fingerprint-agent — passive device fingerprinting"
    )
    parser.add_argument(
        "--interface", "-i",
        default = os.getenv("INTERFACE", "eth0"),
        help    = "Network interface for live capture (default: %(default)s)",
    )
    parser.add_argument(
        "--pcap-file", "-p",
        default = os.getenv("PCAP_FILE", ""),
        dest    = "pcap_file",
        help    = "Path to a .pcap file for offline replay (overrides --interface)",
    )
    return parser.parse_args()


async def _main_async(args: argparse.Namespace) -> None:
    global _emission_loop
    _emission_loop = asyncio.get_running_loop()
    try:
        if args.pcap_file:
            await asyncio.to_thread(_pcap_replay, args.pcap_file)
        else:
            await asyncio.to_thread(_live_capture, args.interface)
    finally:
        # Finish in-flight requests before closing the shared HTTP client.
        while _pending_emissions:
            await asyncio.gather(
                *(asyncio.wrap_future(f) for f in list(_pending_emissions)),
                return_exceptions=True,
            )
        await close_emitter()
        _emission_loop = None


def main() -> None:
    args = _parse_args()

    logger.info("ZT-MicroSeg fingerprint-agent starting.")
    logger.info(
        "Mode: %s",
        f"pcap replay ({args.pcap_file})" if args.pcap_file else f"live capture ({args.interface})"
    )

    try:
        # Use uvloop for better async performance when available
        import uvloop  # type: ignore
        asyncio.set_event_loop_policy(uvloop.EventLoopPolicy())
        logger.debug("uvloop event loop policy active.")
    except ImportError:
        pass

    asyncio.run(_main_async(args))


if __name__ == "__main__":
    main()
