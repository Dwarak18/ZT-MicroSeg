"""
fingerprinter/dhcp.py
─────────────────────
DHCP fingerprinting module for ZT-MicroSeg fingerprint-agent.

Extracts DHCP option fields from a Scapy packet to build a device
fingerprint.  All missing options are handled gracefully — the caller
always receives a complete dict even when the packet carries no DHCP
layer or specific options are absent.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# DHCP option numbers referenced in this module
_OPT_HOSTNAME       = 12   # Client hostname
_OPT_PARAM_REQUEST  = 55   # Parameter Request List (the core fingerprint)
_OPT_VENDOR_CLASS   = 60   # Vendor Class Identifier
_OPT_CLIENT_ID      = 61   # Client Identifier
_OPTION_NAMES = {
    _OPT_HOSTNAME: {"hostname"},
    _OPT_PARAM_REQUEST: {"param_req_list"},
    _OPT_VENDOR_CLASS: {"vendor_class_id"},
    _OPT_CLIENT_ID: {"client_id"},
}


def _find_dhcp_option(options: list[tuple], option_code: int) -> Any | None:
    """
    Walk a Scapy DHCP options list and return the *value* for the given
    option code, or ``None`` if the option is not present.

    Scapy represents DHCP options as a list of 2-tuples (name_or_code, value)
    or single-element tuples / strings ('end', 'pad').
    """
    for item in options:
        if not isinstance(item, (tuple, list)):
            continue
        if len(item) < 2:
            continue
        code, value = item[0], item[1]
        # Scapy may expose the code as its symbolic name string
        if code == option_code or code in _OPTION_NAMES.get(option_code, set()):
            return value
    return None


def extract_dhcp_features(packet: Any) -> dict:
    """
    Extract DHCP-layer fingerprinting features from a Scapy packet.

    Returns
    -------
    dict with keys:
        option_55  : list[int]  — Parameter Request List (empty list if absent)
        option_60  : str        — Vendor Class Identifier (empty string if absent)
        hostname   : str        — Client hostname from option 12 (empty string if absent)
        client_id  : str        — Hex-encoded client identifier (empty string if absent)
        has_dhcp   : bool       — Whether the packet contained a DHCP layer at all
    """
    result: dict = {
        "option_55": [],
        "option_60": "",
        "hostname":  "",
        "client_id": "",
        "has_dhcp":  False,
    }

    try:
        # Scapy lazy-imports; guard against environments where it isn't available
        from scapy.layers.dhcp import DHCP  # type: ignore

        if not packet.haslayer(DHCP):
            return result

        result["has_dhcp"] = True
        dhcp_layer = packet.getlayer(DHCP)
        options: list = dhcp_layer.options  # type: ignore[attr-defined]

        # ── Option 55 – Parameter Request List ──────────────────────────────
        raw_55 = _find_dhcp_option(options, _OPT_PARAM_REQUEST)
        if raw_55 is not None:
            if isinstance(raw_55, (bytes, bytearray)):
                result["option_55"] = list(raw_55)
            elif isinstance(raw_55, (list, tuple)):
                result["option_55"] = [int(x) for x in raw_55]
            else:
                result["option_55"] = [int(raw_55)]

        # ── Option 60 – Vendor Class Identifier ─────────────────────────────
        raw_60 = _find_dhcp_option(options, _OPT_VENDOR_CLASS)
        if raw_60 is not None:
            if isinstance(raw_60, bytes):
                result["option_60"] = raw_60.decode("utf-8", errors="replace")
            else:
                result["option_60"] = str(raw_60)

        # ── Option 12 – Hostname ─────────────────────────────────────────────
        raw_12 = _find_dhcp_option(options, _OPT_HOSTNAME)
        if raw_12 is not None:
            if isinstance(raw_12, bytes):
                result["hostname"] = raw_12.decode("utf-8", errors="replace")
            else:
                result["hostname"] = str(raw_12)

        # ── Option 61 – Client Identifier ───────────────────────────────────
        raw_61 = _find_dhcp_option(options, _OPT_CLIENT_ID)
        if raw_61 is not None:
            if isinstance(raw_61, bytes):
                result["client_id"] = raw_61.hex()
            else:
                result["client_id"] = str(raw_61)

    except ImportError:
        logger.warning("Scapy is not available; DHCP features will be empty.")
    except Exception as exc:  # noqa: BLE001
        logger.error("Error extracting DHCP features: %s", exc, exc_info=True)

    return result
