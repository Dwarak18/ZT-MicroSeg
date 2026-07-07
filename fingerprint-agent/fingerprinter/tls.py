"""
fingerprinter/tls.py
────────────────────
TLS JA3 / JA3S fingerprinting for ZT-MicroSeg fingerprint-agent.

JA3  → computed from ClientHello fields (client → server)
JA3S → computed from ServerHello fields (server → client)

Reference: https://github.com/salesforce/ja3

GREASE values (RFC 8701) are stripped from all lists before hashing.
"""

from __future__ import annotations

import hashlib
import logging
import struct
from typing import Optional

logger = logging.getLogger(__name__)

# ── GREASE constants (RFC 8701) ─────────────────────────────────────────────
# These are "reserved" values injected by clients to test server GREASE
# tolerance; they must be stripped before computing JA3.
GREASE_VALUES: frozenset[int] = frozenset([
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a,
    0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
])

# TLS record / handshake type constants
_TLS_CONTENT_HANDSHAKE = 0x16
_TLS_HT_CLIENT_HELLO   = 0x01
_TLS_HT_SERVER_HELLO   = 0x02

# TLS extension type constants relevant for JA3
_EXT_SUPPORTED_GROUPS  = 0x000a  # elliptic curves / supported groups
_EXT_EC_POINT_FORMATS  = 0x000b  # EC point formats


def _strip_grease(values: list[int]) -> list[int]:
    """Remove GREASE values from a list of integers."""
    return [v for v in values if v not in GREASE_VALUES]


def _build_ja3_string(
    version: int,
    cipher_suites: list[int],
    extensions: list[int],
    elliptic_curves: list[int],
    point_formats: list[int],
) -> str:
    """Serialise JA3 fields into the canonical comma-dash string."""
    cs_str   = "-".join(str(c) for c in cipher_suites)
    ext_str  = "-".join(str(e) for e in extensions)
    ec_str   = "-".join(str(e) for e in elliptic_curves)
    pf_str   = "-".join(str(p) for p in point_formats)
    return f"{version},{cs_str},{ext_str},{ec_str},{pf_str}"


def _build_ja3s_string(
    version: int,
    cipher_suite: int,
    extensions: list[int],
) -> str:
    """Serialise JA3S fields into the canonical comma string."""
    ext_str = "-".join(str(e) for e in extensions)
    return f"{version},{cipher_suite},{ext_str}"


def _md5_hex(s: str) -> str:
    """Return the MD5 hex digest of a UTF-8 string."""
    return hashlib.md5(s.encode("utf-8")).hexdigest()  # noqa: S324


# ── Raw TLS parsing helpers (works on raw bytes, no Scapy dependency) ───────

def _parse_extensions(data: bytes) -> tuple[list[int], list[int], list[int]]:
    """
    Parse a TLS extensions block (the part after the session-id / cipher
    suites / compression in a ClientHello or ServerHello).

    Returns (extension_types, elliptic_curves, point_formats).
    All GREASE values are stripped.
    """
    extension_types: list[int] = []
    elliptic_curves: list[int] = []
    point_formats:   list[int] = []

    if len(data) < 2:
        return extension_types, elliptic_curves, point_formats

    offset = 0
    ext_total_len = struct.unpack_from("!H", data, offset)[0]
    offset += 2

    end = offset + ext_total_len
    while offset + 4 <= end and offset + 4 <= len(data):
        ext_type   = struct.unpack_from("!H", data, offset)[0]; offset += 2
        ext_length = struct.unpack_from("!H", data, offset)[0]; offset += 2

        if ext_type not in GREASE_VALUES:
            extension_types.append(ext_type)

        ext_data = data[offset: offset + ext_length]
        offset  += ext_length

        # Supported Groups (elliptic curves)
        if ext_type == _EXT_SUPPORTED_GROUPS and len(ext_data) >= 2:
            groups_len = struct.unpack_from("!H", ext_data, 0)[0]
            for i in range(2, 2 + groups_len, 2):
                if i + 2 <= len(ext_data):
                    curve = struct.unpack_from("!H", ext_data, i)[0]
                    if curve not in GREASE_VALUES:
                        elliptic_curves.append(curve)

        # EC Point Formats
        if ext_type == _EXT_EC_POINT_FORMATS and len(ext_data) >= 1:
            pf_len = ext_data[0]
            for i in range(1, 1 + pf_len):
                if i < len(ext_data):
                    point_formats.append(ext_data[i])

    return extension_types, elliptic_curves, point_formats


def _extract_tls_payload(packet: object) -> Optional[bytes]:
    """
    Extract the raw TLS record payload from a Scapy packet.
    Returns None if no TCP payload found.
    """
    try:
        from scapy.layers.inet import TCP  # type: ignore
        if not packet.haslayer(TCP):  # type: ignore[attr-defined]
            return None
        tcp_layer = packet.getlayer(TCP)  # type: ignore[attr-defined]
        raw = bytes(tcp_layer.payload)
        return raw if raw else None
    except Exception:
        return None


def _parse_client_hello(payload: bytes) -> Optional[dict]:
    """
    Parse a raw TLS ClientHello from the TCP payload bytes.

    Returns a dict with:
        version, cipher_suites, extensions, elliptic_curves, point_formats
    or None if the payload is not a valid ClientHello.
    """
    try:
        # TLS Record header: content_type(1) + version(2) + length(2) = 5 bytes
        if len(payload) < 6:
            return None
        if payload[0] != _TLS_CONTENT_HANDSHAKE:
            return None

        # Handshake header inside record: type(1) + length(3) = 4 bytes
        hs_type = payload[5]
        if hs_type != _TLS_HT_CLIENT_HELLO:
            return None

        offset = 5 + 4  # skip record header + hs header

        # ClientHello: client_version(2)
        if offset + 2 > len(payload):
            return None
        version = struct.unpack_from("!H", payload, offset)[0]
        offset += 2

        # Random: 32 bytes
        offset += 32

        # Session ID length (1 byte) + session id
        if offset + 1 > len(payload):
            return None
        session_id_len = payload[offset]; offset += 1
        offset += session_id_len

        # Cipher suites length (2 bytes) + cipher suites
        if offset + 2 > len(payload):
            return None
        cs_len = struct.unpack_from("!H", payload, offset)[0]; offset += 2
        cipher_suites: list[int] = []
        for i in range(0, cs_len, 2):
            if offset + 2 <= len(payload):
                cs = struct.unpack_from("!H", payload, offset)[0]
                offset += 2
                if cs not in GREASE_VALUES:
                    cipher_suites.append(cs)

        # Compression methods length (1 byte) + methods
        if offset + 1 > len(payload):
            return None
        comp_len = payload[offset]; offset += 1
        offset += comp_len

        # Extensions
        ext_types, elliptic_curves, point_formats = _parse_extensions(payload[offset:])

        return {
            "version":        version,
            "cipher_suites":  cipher_suites,
            "extensions":     ext_types,
            "elliptic_curves": elliptic_curves,
            "point_formats":  point_formats,
        }
    except Exception as exc:
        logger.debug("ClientHello parse error: %s", exc)
        return None


def _parse_server_hello(payload: bytes) -> Optional[dict]:
    """
    Parse a raw TLS ServerHello from the TCP payload bytes.

    Returns a dict with: version, cipher_suite, extensions
    or None if not a valid ServerHello.
    """
    try:
        if len(payload) < 6:
            return None
        if payload[0] != _TLS_CONTENT_HANDSHAKE:
            return None

        hs_type = payload[5]
        if hs_type != _TLS_HT_SERVER_HELLO:
            return None

        offset = 5 + 4  # skip record header + hs header

        if offset + 2 > len(payload):
            return None
        version = struct.unpack_from("!H", payload, offset)[0]
        offset += 2

        offset += 32  # random

        if offset + 1 > len(payload):
            return None
        session_id_len = payload[offset]; offset += 1
        offset += session_id_len

        if offset + 2 > len(payload):
            return None
        cipher_suite = struct.unpack_from("!H", payload, offset)[0]
        offset += 2

        offset += 1  # compression method

        ext_types, _, _ = _parse_extensions(payload[offset:])

        return {
            "version":      version,
            "cipher_suite": cipher_suite,
            "extensions":   ext_types,
        }
    except Exception as exc:
        logger.debug("ServerHello parse error: %s", exc)
        return None


# ── Public API ───────────────────────────────────────────────────────────────

def compute_ja3(packet: object) -> Optional[str]:
    """
    Compute the JA3 fingerprint (MD5 hex) from a Scapy packet containing
    a TLS ClientHello.

    Returns the 32-character MD5 hex string, or None if the packet does
    not carry a parseable TLS ClientHello.
    """
    payload = _extract_tls_payload(packet)
    if payload is None:
        return None

    hello = _parse_client_hello(payload)
    if hello is None:
        return None

    ja3_str = _build_ja3_string(
        version        = hello["version"],
        cipher_suites  = hello["cipher_suites"],
        extensions     = hello["extensions"],
        elliptic_curves= hello["elliptic_curves"],
        point_formats  = hello["point_formats"],
    )
    logger.debug("JA3 string: %s", ja3_str)
    return _md5_hex(ja3_str)


def compute_ja3s(packet: object) -> Optional[str]:
    """
    Compute the JA3S fingerprint (MD5 hex) from a Scapy packet containing
    a TLS ServerHello.

    Returns the 32-character MD5 hex string, or None if the packet does
    not carry a parseable TLS ServerHello.
    """
    payload = _extract_tls_payload(packet)
    if payload is None:
        return None

    hello = _parse_server_hello(payload)
    if hello is None:
        return None

    ja3s_str = _build_ja3s_string(
        version      = hello["version"],
        cipher_suite = hello["cipher_suite"],
        extensions   = hello["extensions"],
    )
    logger.debug("JA3S string: %s", ja3s_str)
    return _md5_hex(ja3s_str)


def extract_tls_features(packet: object) -> dict:
    """
    Convenience wrapper — returns a dict of all TLS fingerprint fields
    suitable for inclusion in the feature vector sent to the classifier.
    """
    ja3  = compute_ja3(packet)
    ja3s = compute_ja3s(packet)

    return {
        "ja3":  ja3,
        "ja3s": ja3s,
        "has_tls": ja3 is not None or ja3s is not None,
    }
