"""
fingerprinter/tcp_ip.py
───────────────────────
IP / TCP stack fingerprinting for ZT-MicroSeg fingerprint-agent.

Extracts passive OS-observable fields from the IP and TCP headers to
build a device-level fingerprint that can feed the classification pipeline.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# ── TCP option code → human-readable name mapping ──────────────────────────
# Covers the most common options that vary across OS stacks.
_TCP_OPT_NAMES: dict[int, str] = {
    0:  "EOL",           # End of Option List
    1:  "NOP",           # No-Operation
    2:  "MSS",           # Maximum Segment Size
    3:  "Window Scale",  # Window Scale (RFC 1323)
    4:  "SACK",          # Selective Acknowledgement Permitted
    5:  "SACK_block",    # SACK block (data)
    8:  "Timestamps",    # Timestamps (RFC 1323)
    14: "AltChkSum",     # Alternate Checksum Request
    15: "AltChkSumData", # Alternate Checksum Data
    34: "FastOpen",      # TCP Fast Open Cookie
}


def _resolve_tcp_opt_name(code: int) -> str:
    """Return a human-readable name for a TCP option code."""
    return _TCP_OPT_NAMES.get(code, f"opt_{code}")


def extract_tcp_ip_features(packet: Any) -> dict:
    """
    Extract IP/TCP header fingerprinting features from a Scapy packet.

    Parameters
    ----------
    packet : scapy.packet.Packet
        Any Scapy packet.  The function checks for IP and TCP layers
        internally; fields not present will default to sensible zero-values.

    Returns
    -------
    dict with keys:
        ttl                 : int        — IP Time-To-Live
        window_size         : int        — TCP advertised window size
        tcp_options_order   : list[str]  — Option names in the order they appear
        df_bit              : bool       — IP "Don't Fragment" flag set
        ip_id               : int        — IP Identification field
        ip_version          : int        — IP version (4 or 6)
        has_ip              : bool       — Packet has IP layer
        has_tcp             : bool       — Packet has TCP layer
        mss                 : int | None — MSS value if present, else None
        window_scale        : int | None — Window Scale value if present, else None
        timestamps_present  : bool       — TCP Timestamps option present
        sack_permitted      : bool       — SACK Permitted option present
    """
    result: dict = {
        "ttl":                0,
        "window_size":        0,
        "tcp_options_order":  [],
        "df_bit":             False,
        "ip_id":              0,
        "ip_version":         4,
        "has_ip":             False,
        "has_tcp":            False,
        "mss":                None,
        "window_scale":       None,
        "timestamps_present": False,
        "sack_permitted":     False,
    }

    try:
        from scapy.layers.inet import IP, TCP  # type: ignore

        # ── IP layer ────────────────────────────────────────────────────────
        if packet.haslayer(IP):
            ip_layer = packet.getlayer(IP)
            result["has_ip"]      = True
            result["ttl"]         = int(ip_layer.ttl)
            result["ip_id"]       = int(ip_layer.id)
            result["ip_version"]  = int(ip_layer.version)
            # DF flag lives in the flags field; bit 1 (value 2) is "Don't Fragment"
            try:
                flags = int(ip_layer.flags)
                result["df_bit"] = bool(flags & 0x02)
            except Exception:
                result["df_bit"] = "DF" in str(ip_layer.flags)

        # ── TCP layer ────────────────────────────────────────────────────────
        if packet.haslayer(TCP):
            tcp_layer = packet.getlayer(TCP)
            result["has_tcp"]      = True
            result["window_size"]  = int(tcp_layer.window)

            # Parse TCP options list
            # Scapy represents each option as (name_or_code, value) or ('NOP', None)
            options_order: list[str] = []
            for opt in (tcp_layer.options or []):
                if isinstance(opt, (tuple, list)) and len(opt) >= 1:
                    opt_name = opt[0]
                    opt_val  = opt[1] if len(opt) > 1 else None

                    # Scapy may give string names or integer codes
                    if isinstance(opt_name, int):
                        readable = _resolve_tcp_opt_name(opt_name)
                    else:
                        readable = str(opt_name)

                    options_order.append(readable)

                    # Capture specific option values
                    upper = readable.upper()
                    if "MSS" in upper and opt_val is not None:
                        try:
                            result["mss"] = int(opt_val)
                        except (TypeError, ValueError):
                            pass
                    elif "WINDOW" in upper and "SCALE" in upper and opt_val is not None:
                        try:
                            result["window_scale"] = int(opt_val)
                        except (TypeError, ValueError):
                            pass
                    elif "TIMESTAMP" in upper:
                        result["timestamps_present"] = True
                    elif "SACK" in upper and "BLOCK" not in upper:
                        result["sack_permitted"] = True
                else:
                    options_order.append(str(opt))

            result["tcp_options_order"] = options_order

    except ImportError:
        logger.warning("Scapy inet layers not available; TCP/IP features will be empty.")
    except Exception as exc:  # noqa: BLE001
        logger.error("Error extracting TCP/IP features: %s", exc, exc_info=True)

    return result
