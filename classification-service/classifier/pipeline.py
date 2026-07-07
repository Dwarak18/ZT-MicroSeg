"""
classifier/pipeline.py
──────────────────────
Two-layer classification pipeline for ZT-MicroSeg classification-service.

Layer 1: Rule-based — fast DHCP / hostname lookup
Layer 2: Random Forest ML — used when rule-based confidence < threshold

Decision logic
──────────────
1. Run rule-based classifier.
2. If rule confidence >= CONFIDENCE_THRESHOLD → return rule result.
3. Else → run ML classifier.
4. If ML confidence >= CONFIDENCE_THRESHOLD → return ML result.
5. Else → return the higher-confidence result with method='combined'.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from typing import Optional

from dotenv import load_dotenv

from classifier.rule_based   import classify_rule_based
from classifier.ml_classifier import DeviceClassifier

load_dotenv()

logger = logging.getLogger(__name__)

# ── Configuration ─────────────────────────────────────────────────────────────
_CONFIDENCE_THRESHOLD: float = float(os.getenv("CONFIDENCE_THRESHOLD", "0.90"))
_MODEL_PATH:           str   = os.getenv("MODEL_PATH", "models/rf_classifier.joblib")

# Singleton ML classifier — initialised by load_pipeline() at startup
_classifier: Optional[DeviceClassifier] = None


# ── Startup / teardown ────────────────────────────────────────────────────────

def load_pipeline() -> None:
    """
    Initialise the ML classifier.  Must be called once at application
    startup (e.g. inside the FastAPI lifespan handler).
    """
    global _classifier
    _classifier = DeviceClassifier()
    _classifier.load_or_create_model(_MODEL_PATH)
    logger.info("Classification pipeline ready (threshold=%.2f).", _CONFIDENCE_THRESHOLD)


# ── Main entry point ──────────────────────────────────────────────────────────

def classify(feature_vector: dict) -> dict:
    """
    Classify a device from its feature vector.

    Parameters
    ----------
    feature_vector : dict — as received by POST /classify (validated by
                    the FeatureVector Pydantic schema).

    Returns
    -------
    dict matching ClassificationResult schema:
        device_id, device_type, confidence, method, features_hash,
        rule_device_type, rule_confidence, ml_device_type, ml_confidence
    """
    if _classifier is None:
        raise RuntimeError("Pipeline not initialised.  Call load_pipeline() first.")

    device_id = feature_vector.get("device_id", "unknown")

    # ── Feature extraction shortcuts ──────────────────────────────────────
    dhcp = feature_vector.get("dhcp", {})
    option_55: list[int] = dhcp.get("option_55", [])
    hostname:  str       = dhcp.get("hostname",  "")
    option_60: str       = dhcp.get("option_60", "")

    # ── Layer 1: Rule-based ───────────────────────────────────────────────
    rule_type, rule_conf = classify_rule_based(option_55, hostname, option_60)
    logger.info(
        "[%s] Rule-based: %s (confidence=%.3f)", device_id, rule_type, rule_conf
    )

    if rule_conf >= _CONFIDENCE_THRESHOLD:
        return _build_result(
            device_id    = device_id,
            device_type  = rule_type,
            confidence   = rule_conf,
            method       = "rule_based",
            feature_vector = feature_vector,
            rule_type    = rule_type,
            rule_conf    = rule_conf,
            ml_type      = None,
            ml_conf      = None,
        )

    # ── Layer 2: ML classifier ────────────────────────────────────────────
    try:
        ml_type, ml_conf = _classifier.predict(feature_vector)
        logger.info(
            "[%s] ML: %s (confidence=%.3f)", device_id, ml_type, ml_conf
        )
    except Exception as exc:  # noqa: BLE001
        logger.error("ML classifier failed: %s", exc, exc_info=True)
        # Fall back to rule-based even if below threshold
        return _build_result(
            device_id    = device_id,
            device_type  = rule_type if rule_type != "unknown" else "unknown",
            confidence   = rule_conf,
            method       = "rule_based",
            feature_vector = feature_vector,
            rule_type    = rule_type,
            rule_conf    = rule_conf,
            ml_type      = None,
            ml_conf      = None,
        )

    if ml_conf >= _CONFIDENCE_THRESHOLD:
        return _build_result(
            device_id    = device_id,
            device_type  = ml_type,
            confidence   = ml_conf,
            method       = "ml",
            feature_vector = feature_vector,
            rule_type    = rule_type,
            rule_conf    = rule_conf,
            ml_type      = ml_type,
            ml_conf      = ml_conf,
        )

    # ── Neither layer is confident — return the best result ───────────────
    if ml_conf >= rule_conf:
        final_type, final_conf = ml_type, ml_conf
    else:
        final_type, final_conf = rule_type, rule_conf

    return _build_result(
        device_id    = device_id,
        device_type  = final_type,
        confidence   = final_conf,
        method       = "combined",
        feature_vector = feature_vector,
        rule_type    = rule_type,
        rule_conf    = rule_conf,
        ml_type      = ml_type,
        ml_conf      = ml_conf,
    )


# ── Helpers ───────────────────────────────────────────────────────────────────

def _features_hash(feature_vector: dict) -> str:
    """Return a SHA-256 hex digest of the JSON-serialised feature vector."""
    try:
        serialised = json.dumps(feature_vector, sort_keys=True, default=str)
        return hashlib.sha256(serialised.encode()).hexdigest()
    except Exception:
        return "hash_error"


def _build_result(
    device_id:      str,
    device_type:    str,
    confidence:     float,
    method:         str,
    feature_vector: dict,
    rule_type:      Optional[str],
    rule_conf:      Optional[float],
    ml_type:        Optional[str],
    ml_conf:        Optional[float],
) -> dict:
    return {
        "device_id":        device_id,
        "device_type":      device_type,
        "confidence":       round(confidence, 4),
        "method":           method,
        "features_hash":    _features_hash(feature_vector),
        "rule_device_type": rule_type,
        "rule_confidence":  round(rule_conf, 4) if rule_conf is not None else None,
        "ml_device_type":   ml_type,
        "ml_confidence":    round(ml_conf, 4) if ml_conf is not None else None,
    }
