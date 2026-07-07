"""
classifier/rule_based.py
────────────────────────
Rule-based device classifier for ZT-MicroSeg classification-service.

Two independent signal sources are combined:
  1. DHCP Option 55 (Parameter Request List) → DHCP_FINGERPRINT_DB lookup
  2. Hostname pattern matching              → hostname regex rules

The final result is the higher-confidence of the two signals (or the DHCP
result when both tie).
"""

from __future__ import annotations

import logging
import re
from typing import Optional

logger = logging.getLogger(__name__)

# ── DHCP Option 55 fingerprint database ─────────────────────────────────────
# Keys   : tuple of ints representing DHCP option 55 (Parameter Request List)
# Values : (device_type: str, confidence: float)
#
# Sources:
#   - https://fingerbank.org/
#   - https://github.com/nicowillis/dhcp-fingerprint-database
#   - RFC observations

DHCP_FINGERPRINT_DB: dict[tuple, tuple[str, float]] = {
    # ── Windows ───────────────────────────────────────────────────────────
    # Windows 10 / 11
    (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252): ("windows_laptop", 0.97),
    (1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43, 252):       ("windows_laptop", 0.96),
    (1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249):       ("windows_laptop", 0.93),
    # Windows 7
    (1, 15, 3, 6, 44, 46, 47, 31, 33, 121, 249, 43):            ("windows_laptop", 0.88),

    # ── Android ──────────────────────────────────────────────────────────
    # Android (AOSP DHCP client)
    (1, 3, 6, 15, 26, 28, 51, 58, 59, 43):    ("android_phone", 0.95),
    (1, 3, 6, 15, 26, 28, 51, 58, 59):        ("android_phone", 0.92),
    (1, 121, 3, 6, 26, 28, 15, 51, 58, 59):   ("android_phone", 0.90),

    # ── iOS / macOS ───────────────────────────────────────────────────────
    # iOS (uses 1,121,3,6,15,119,252,95,44,46)
    (1, 121, 3, 6, 15, 119, 252, 95, 44, 46): ("ios_device", 0.97),
    (1, 121, 3, 6, 15, 119, 252, 95, 44):     ("ios_device", 0.94),
    # macOS
    (1, 121, 3, 6, 15, 119, 252, 95):         ("ios_device", 0.85),  # Covers macOS too

    # ── Raspberry Pi / embedded Linux ────────────────────────────────────
    # Raspbian / Debian udhcpc / dhclient
    (1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121, 42): ("raspberry_pi",   0.91),
    (1, 28, 2, 3, 15, 6, 119, 12, 44, 47, 26, 121):      ("raspberry_pi",   0.88),
    # Generic embedded Linux
    (1, 3, 6, 12, 15, 28, 40, 41, 42):                   ("linux_server",   0.80),
    (1, 3, 6, 12, 15, 28, 40, 41):                       ("linux_server",   0.77),

    # ── Cisco IP Phones ───────────────────────────────────────────────────
    # Cisco 7900 series
    (1, 66, 6, 3, 15, 150, 35, 69, 70):   ("voip_phone", 0.96),
    (1, 3, 6, 15, 66, 150, 35):           ("voip_phone", 0.92),
    # Generic VoIP
    (1, 3, 6, 15, 66, 150):               ("voip_phone", 0.83),

    # ── IoT / IP cameras ─────────────────────────────────────────────────
    # Axis / Hikvision cameras use minimal DHCP options
    (1, 3, 28, 6):        ("ip_camera",  0.70),
    (1, 3, 6, 28):        ("ip_camera",  0.68),
    # Generic IoT sensor
    (1, 3, 6):            ("iot_sensor", 0.60),
}

# ── Hostname pattern rules ───────────────────────────────────────────────────
# List of (compiled_regex, device_type, confidence) tuples.
# Patterns are tested in order; first match wins.
_HOSTNAME_RULES: list[tuple] = [
    (re.compile(r"(android|pixel|samsung|huawei|xiaomi|oneplus)", re.I), "android_phone", 0.88),
    (re.compile(r"(iphone|ipad|ipod)",                           re.I), "ios_device",    0.92),
    (re.compile(r"(macbook|imac|mac-mini|apple)",                re.I), "ios_device",    0.82),
    (re.compile(r"(raspberry|rpi|raspberrypi)",                  re.I), "raspberry_pi",  0.91),
    (re.compile(r"(camera|cam|dvr|nvr|hikvision|dahua|axis)",   re.I), "ip_camera",     0.85),
    (re.compile(r"(cisco|cp-\d+|sep\w+|phone)",                  re.I), "voip_phone",    0.85),
    (re.compile(r"(sensor|esp\d*|arduino|esp8266|esp32)",        re.I), "iot_sensor",    0.83),
    (re.compile(r"(server|srv|linux|ubuntu|debian|centos|rhel)", re.I), "linux_server",  0.82),
    (re.compile(r"(laptop|desktop|pc|win\d+|windows)",           re.I), "windows_laptop",0.80),
]

_UNKNOWN: tuple[str, float] = ("unknown", 0.0)


def match_dhcp(option_55: list[int]) -> tuple[str, float]:
    """
    Look up the DHCP Option 55 fingerprint in the database.

    Tries an exact match first, then falls back to the longest common
    prefix match among all database keys.

    Parameters
    ----------
    option_55 : list of int — DHCP Parameter Request List bytes

    Returns
    -------
    (device_type, confidence) — ('unknown', 0.0) when no match found.
    """
    if not option_55:
        return _UNKNOWN

    key = tuple(option_55)

    # Exact match
    if key in DHCP_FINGERPRINT_DB:
        device_type, confidence = DHCP_FINGERPRINT_DB[key]
        logger.debug("DHCP exact match: %s -> %s (%.2f)", key, device_type, confidence)
        return device_type, confidence

    # Longest-prefix match — count how many leading elements overlap
    best_match: Optional[tuple[str, float]] = None
    best_overlap = 0

    for db_key, (dev_type, conf) in DHCP_FINGERPRINT_DB.items():
        overlap = _prefix_overlap(key, db_key)
        if overlap > best_overlap:
            best_overlap = overlap
            # Degrade confidence proportional to key length mismatch
            length_ratio = overlap / max(len(db_key), len(key))
            adjusted_conf = round(conf * length_ratio * 0.90, 4)
            best_match = (dev_type, adjusted_conf)

    if best_match and best_overlap >= 3:
        logger.debug(
            "DHCP prefix match (overlap=%d): %s (%.2f)", best_overlap, best_match[0], best_match[1]
        )
        return best_match

    return _UNKNOWN


def match_hostname(hostname: str) -> tuple[str, float]:
    """
    Match a DHCP hostname against known device-type patterns.

    Parameters
    ----------
    hostname : str — hostname string from DHCP option 12

    Returns
    -------
    (device_type, confidence) — ('unknown', 0.0) when no match found.
    """
    if not hostname:
        return _UNKNOWN

    for pattern, dev_type, conf in _HOSTNAME_RULES:
        if pattern.search(hostname):
            logger.debug("Hostname '%s' matched rule '%s' -> %s (%.2f)", hostname, pattern.pattern, dev_type, conf)
            return dev_type, conf

    return _UNKNOWN


def classify_rule_based(
    option_55: list[int],
    hostname:  str = "",
    option_60: str = "",
) -> tuple[str, float]:
    """
    Combine DHCP Option 55 lookup and hostname matching into a single
    rule-based classification result.

    The higher-confidence signal wins; when equal the DHCP signal takes
    priority (it is generally more reliable).

    Parameters
    ----------
    option_55 : DHCP Parameter Request List
    hostname  : DHCP hostname (option 12)
    option_60 : Vendor Class Identifier (option 60) — reserved for future use

    Returns
    -------
    (device_type, confidence)
    """
    dhcp_type, dhcp_conf   = match_dhcp(option_55)
    host_type, host_conf   = match_hostname(hostname)

    if dhcp_conf >= host_conf:
        return dhcp_type, dhcp_conf
    return host_type, host_conf


# ── Helpers ──────────────────────────────────────────────────────────────────

def _prefix_overlap(a: tuple, b: tuple) -> int:
    """Return the number of matching leading elements between two tuples."""
    overlap = 0
    for x, y in zip(a, b):
        if x == y:
            overlap += 1
        else:
            break
    return overlap
