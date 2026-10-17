"""
fingerprinter/emitter.py
────────────────────────
HTTP feature emitter for ZT-MicroSeg fingerprint-agent.

Sends the assembled feature vector to the classification-service via
an async HTTP POST request, then registers the classified device with the
policy engine. Repeated observations of the same device are accepted.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

import httpx
from dotenv import load_dotenv

load_dotenv()

logger = logging.getLogger(__name__)

# Resolve the classification-service endpoint from environment
_CLASSIFICATION_URL: str = os.getenv(
    "CLASSIFICATION_SERVICE_URL", "http://localhost:8001"
).rstrip("/")
_POLICY_URL: str = os.getenv("POLICY_ENGINE_URL", "http://localhost:8000").rstrip("/")

# HTTP client shared across calls (connection-pooling)
_CLIENT: Optional[httpx.AsyncClient] = None

# Request timeout in seconds
_TIMEOUT = httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0)


def _get_client() -> httpx.AsyncClient:
    """Return (or lazily create) the shared async HTTP client."""
    global _CLIENT
    if _CLIENT is None or _CLIENT.is_closed:
        _CLIENT = httpx.AsyncClient(timeout=_TIMEOUT)
    return _CLIENT


async def emit_features(device_id: str, features: dict[str, Any]) -> dict[str, Any]:
    """
    POST the assembled feature vector to the classification-service.

    The payload structure matches the ``FeatureVector`` Pydantic schema
    defined in classification-service/schemas.py.

    Parameters
    ----------
    device_id : Stable identifier for the device (e.g. MAC address)
    features  : Dict of extracted features; must contain at minimum
                the top-level keys: dhcp, tls, tcp_ip, behavioral

    Returns
    -------
    dict — The JSON body returned by the classification-service.
           On network or HTTP errors a safe error dict is returned
           instead of propagating the exception.
    """
    url = f"{_CLASSIFICATION_URL}/classify"

    payload: dict[str, Any] = {
        "device_id": device_id,
        **features,
    }

    try:
        client = _get_client()
        logger.info("Emitting features for device '%s' -> %s", device_id, url)
        logger.debug("Payload: %s", payload)

        response = await client.post(url, json=payload)
        response.raise_for_status()

        result: dict = response.json()
        logger.info(
            "Classification result for '%s': %s (confidence=%.2f, method=%s)",
            device_id,
            result.get("device_type", "?"),
            result.get("confidence", 0.0),
            result.get("method", "?"),
        )

        # The policy API expects a real MAC and IP address. A partial packet
        # can still be classified, but must not create a bogus device record.
        if not features.get("src_mac") or not features.get("src_ip"):
            result["registration_status"] = "skipped_missing_address"
            return result

        registration = {
            "device_id": device_id,
            "ip_address": features["src_ip"],
            "device_type": result["device_type"],
            "classification_confidence": result["confidence"],
            "baseline": features.get("behavioral", {}),
        }
        try:
            policy_response = await client.post(f"{_POLICY_URL}/devices/classify", json=registration)
            if policy_response.status_code == 409:
                # A packet stream sends many observations of each device.
                result["registration_status"] = "already_registered"
                return result
            policy_response.raise_for_status()
            result["registration_status"] = "registered"
        except httpx.HTTPError as exc:
            logger.error("Unable to register '%s' with policy-engine: %s", device_id, exc)
            result["registration_status"] = "failed"
            result["registration_error"] = str(exc)
        return result

    except httpx.ConnectError as exc:
        logger.error(
            "Cannot connect to classification-service at %s: %s", url, exc
        )
        return _error_result(device_id, "connection_error", str(exc))

    except httpx.TimeoutException as exc:
        logger.error("Request to classification-service timed out: %s", exc)
        return _error_result(device_id, "timeout", str(exc))

    except httpx.HTTPStatusError as exc:
        logger.error(
            "HTTP service returned %s from %s: %s",
            exc.response.status_code,
            exc.request.url,
            exc.response.text[:200],
        )
        return _error_result(device_id, f"http_{exc.response.status_code}", exc.response.text[:200])

    except Exception as exc:  # noqa: BLE001
        logger.error("Unexpected error emitting features: %s", exc, exc_info=True)
        return _error_result(device_id, "unexpected_error", str(exc))


async def close() -> None:
    """Gracefully close the shared HTTP client.  Call on application shutdown."""
    global _CLIENT
    if _CLIENT and not _CLIENT.is_closed:
        await _CLIENT.aclose()
        _CLIENT = None
        logger.debug("HTTP client closed.")


# ── Helpers ──────────────────────────────────────────────────────────────────

def _error_result(device_id: str, error_code: str, detail: str) -> dict[str, Any]:
    """Return a structured error result dict that callers can inspect."""
    return {
        "device_id":   device_id,
        "device_type": "unknown",
        "confidence":  0.0,
        "method":      "error",
        "error":       error_code,
        "detail":      detail,
    }
