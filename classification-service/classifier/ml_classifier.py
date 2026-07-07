"""
classifier/ml_classifier.py
────────────────────────────
Random Forest ML classifier for ZT-MicroSeg classification-service.

On startup the service attempts to load a pre-trained model from disk.
If no model file exists (first run / fresh deployment), it trains a small
but realistic synthetic dataset and saves the model for subsequent loads.

Device types supported
──────────────────────
    windows_laptop, android_phone, ios_device, ip_camera,
    iot_sensor, linux_server, raspberry_pi, voip_phone
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder

logger = logging.getLogger(__name__)

# ── Constants ────────────────────────────────────────────────────────────────
DEVICE_TYPES: list[str] = [
    "windows_laptop",
    "android_phone",
    "ios_device",
    "ip_camera",
    "iot_sensor",
    "linux_server",
    "raspberry_pi",
    "voip_phone",
]

# Feature column names (must stay in sync with preprocess_features)
_FEATURE_COLS: list[str] = [
    "ttl",
    "window_size",
    "df_bit",
    "mss",
    "window_scale",
    "timestamps_present",
    "sack_permitted",
    "has_tls",
    "avg_bytes_per_flow",
    "avg_flow_duration",
    "destination_ip_diversity",
    "inter_packet_timing_variance",
    "has_dhcp",
    "option_55_len",       # length of option-55 list as a scalar proxy
    "option_60_len",       # length of vendor class identifier string
]


class DeviceClassifier:
    """
    Wraps a scikit-learn RandomForestClassifier with:
    - Automatic model loading / training
    - Feature preprocessing from the raw feature-vector dict
    - Probability-calibrated predictions
    """

    def __init__(self) -> None:
        self._model:   Optional[RandomForestClassifier] = None
        self._encoder: Optional[LabelEncoder]           = None
        self._loaded_from_disk: bool = False

    # ── Public API ────────────────────────────────────────────────────────

    def load_or_create_model(self, model_path: str) -> None:
        """
        Load a pre-trained model from *model_path* (a .joblib file).
        If the file does not exist, generate synthetic training data,
        train a RandomForest, and save the result to disk.
        """
        p = Path(model_path)
        if p.exists():
            logger.info("Loading model from %s", p)
            bundle = joblib.load(p)
            self._model   = bundle["model"]
            self._encoder = bundle["encoder"]
            self._loaded_from_disk = True
            logger.info("Model loaded (classes: %s)", self._encoder.classes_.tolist())
        else:
            logger.info("No model found at %s — training on synthetic data.", p)
            self._train_and_save(p)

    def predict(self, feature_vector: dict) -> tuple[str, float]:
        """
        Predict device type from a raw feature-vector dict.

        Returns
        -------
        (device_type: str, confidence: float) — confidence is the max
        class probability from the Random Forest.
        """
        if self._model is None or self._encoder is None:
            raise RuntimeError("Model is not loaded.  Call load_or_create_model() first.")

        X = self.preprocess_features(feature_vector)  # shape (1, n_features)
        proba = self._model.predict_proba(X)[0]        # shape (n_classes,)
        best_idx  = int(np.argmax(proba))
        confidence = float(proba[best_idx])
        device_type = self._encoder.inverse_transform([best_idx])[0]
        logger.debug("ML prediction: %s (confidence=%.3f)", device_type, confidence)
        return device_type, confidence

    def preprocess_features(self, feature_vector: dict) -> np.ndarray:
        """
        Flatten the nested feature-vector dict into a fixed-width numpy
        array matching ``_FEATURE_COLS``.

        Missing values are filled with sensible defaults.
        """
        tcp  = feature_vector.get("tcp_ip",      {})
        tls  = feature_vector.get("tls",         {})
        beh  = feature_vector.get("behavioral",  {})
        dhcp = feature_vector.get("dhcp",        {})

        row: list[float] = [
            float(tcp.get("ttl",                0)),
            float(tcp.get("window_size",        0)),
            float(bool(tcp.get("df_bit",        False))),
            float(tcp.get("mss",                0) or 0),
            float(tcp.get("window_scale",       0) or 0),
            float(bool(tcp.get("timestamps_present", False))),
            float(bool(tcp.get("sack_permitted",     False))),
            float(bool(tls.get("has_tls",       False))),
            float(beh.get("avg_bytes_per_flow",           0.0)),
            float(beh.get("avg_flow_duration",            0.0)),
            float(beh.get("destination_ip_diversity",     0)),
            float(beh.get("inter_packet_timing_variance", 0.0)),
            float(bool(dhcp.get("has_dhcp",    False))),
            float(len(dhcp.get("option_55",    []))),
            float(len(dhcp.get("option_60",    ""))),
        ]

        return np.array(row, dtype=np.float32).reshape(1, -1)

    # ── Private helpers ───────────────────────────────────────────────────

    def _train_and_save(self, path: Path) -> None:
        """Generate synthetic data, train, and persist the model."""
        X, y_labels = generate_synthetic_training_data()

        encoder = LabelEncoder()
        y_encoded = encoder.fit_transform(y_labels)

        model = RandomForestClassifier(
            n_estimators     = 200,
            max_depth        = 12,
            min_samples_leaf = 2,
            class_weight     = "balanced",
            random_state     = 42,
            n_jobs           = -1,
        )
        model.fit(X, y_encoded)

        self._model   = model
        self._encoder = encoder

        # Persist to disk
        path.parent.mkdir(parents=True, exist_ok=True)
        bundle = {"model": model, "encoder": encoder}
        joblib.dump(bundle, path)
        logger.info("Synthetic model trained and saved to %s", path)


# ── Synthetic training data generation ──────────────────────────────────────

def generate_synthetic_training_data() -> tuple[np.ndarray, list[str]]:
    """
    Generate a small but realistic synthetic training dataset.

    Each device type has its own characteristic feature distributions
    derived from real-world passive fingerprinting observations.

    Returns
    -------
    X       : np.ndarray of shape (n_samples, n_features)
    y_labels: list of str device-type labels
    """
    rng = np.random.default_rng(seed=42)

    # Per-device-type parameters:
    # (ttl_mean, ttl_std, window_mean, window_std, df, mss_mean, wscale,
    #  timestamps, sack, has_tls, bytes_flow, flow_dur, dst_div, iat_var,
    #  has_dhcp, opt55_len, opt60_len)
    _PROFILES: dict[str, dict] = {
        "windows_laptop": dict(
            ttl=(128, 2), window=(65535, 1000), df=0.95, mss=(1460, 10),
            wscale=(8, 1), ts=0.9, sack=0.95, tls=0.85,
            bytes=(5000, 2000), dur=(2.0, 1.0), dst_div=(20, 8),
            iat=(0.02, 0.01), dhcp=0.95, o55_len=(14, 2), o60_len=(10, 5),
        ),
        "android_phone": dict(
            ttl=(64, 2), window=(65535, 500), df=0.90, mss=(1460, 20),
            wscale=(7, 1), ts=0.85, sack=0.88, tls=0.90,
            bytes=(3000, 1500), dur=(1.5, 0.8), dst_div=(15, 6),
            iat=(0.04, 0.02), dhcp=0.92, o55_len=(10, 2), o60_len=(8, 4),
        ),
        "ios_device": dict(
            ttl=(64, 1), window=(65535, 200), df=0.92, mss=(1460, 5),
            wscale=(6, 1), ts=0.95, sack=0.97, tls=0.95,
            bytes=(4000, 1800), dur=(1.8, 0.9), dst_div=(18, 7),
            iat=(0.03, 0.01), dhcp=0.94, o55_len=(10, 1), o60_len=(5, 2),
        ),
        "ip_camera": dict(
            ttl=(64, 5), window=(8192, 500), df=0.30, mss=(1400, 50),
            wscale=(0, 0), ts=0.10, sack=0.20, tls=0.40,
            bytes=(50000, 20000), dur=(60.0, 30.0), dst_div=(2, 1),
            iat=(0.10, 0.05), dhcp=0.80, o55_len=(4, 1), o60_len=(0, 0),
        ),
        "iot_sensor": dict(
            ttl=(64, 10), window=(4096, 1000), df=0.20, mss=(576, 50),
            wscale=(0, 0), ts=0.05, sack=0.10, tls=0.20,
            bytes=(200, 100), dur=(0.1, 0.05), dst_div=(1, 1),
            iat=(5.0, 2.0), dhcp=0.85, o55_len=(3, 1), o60_len=(0, 0),
        ),
        "linux_server": dict(
            ttl=(64, 2), window=(29200, 2000), df=0.80, mss=(1460, 10),
            wscale=(7, 1), ts=0.90, sack=0.95, tls=0.70,
            bytes=(80000, 30000), dur=(10.0, 5.0), dst_div=(50, 20),
            iat=(0.001, 0.0005), dhcp=0.60, o55_len=(9, 2), o60_len=(12, 4),
        ),
        "raspberry_pi": dict(
            ttl=(64, 2), window=(29200, 500), df=0.75, mss=(1460, 10),
            wscale=(6, 1), ts=0.85, sack=0.88, tls=0.50,
            bytes=(1500, 800), dur=(0.5, 0.3), dst_div=(5, 3),
            iat=(0.5, 0.2), dhcp=0.90, o55_len=(13, 2), o60_len=(5, 3),
        ),
        "voip_phone": dict(
            ttl=(64, 3), window=(16384, 1000), df=0.60, mss=(1460, 30),
            wscale=(3, 1), ts=0.70, sack=0.75, tls=0.65,
            bytes=(400, 200), dur=(30.0, 15.0), dst_div=(3, 2),
            iat=(0.02, 0.005), dhcp=0.95, o55_len=(7, 2), o60_len=(6, 3),
        ),
    }

    n_per_class = 300
    rows: list[list[float]] = []
    labels: list[str]       = []

    for device_type, p in _PROFILES.items():
        for _ in range(n_per_class):
            ttl        = float(np.clip(rng.normal(p["ttl"][0],    p["ttl"][1]),    1, 255))
            window     = float(np.clip(rng.normal(p["window"][0], p["window"][1]), 0, 65535))
            df         = float(rng.random() < p["df"])
            mss        = float(np.clip(rng.normal(p["mss"][0],    p["mss"][1]),    0, 9000))
            wscale     = float(np.clip(rng.normal(p["wscale"][0], p["wscale"][1]), 0, 14))
            ts         = float(rng.random() < p["ts"])
            sack       = float(rng.random() < p["sack"])
            tls        = float(rng.random() < p["tls"])
            bytes_f    = float(np.clip(rng.normal(p["bytes"][0],  p["bytes"][1]),  0, 1e7))
            dur        = float(np.clip(rng.normal(p["dur"][0],    p["dur"][1]),    0, 3600))
            dst_div    = int(np.clip(rng.normal(p["dst_div"][0],  p["dst_div"][1]),0, 1000))
            iat_var    = float(np.clip(rng.normal(p["iat"][0],    p["iat"][1]),    0, 100))
            has_dhcp   = float(rng.random() < p["dhcp"])
            o55_len    = float(np.clip(rng.normal(p["o55_len"][0], p["o55_len"][1]), 0, 30))
            o60_len    = float(np.clip(rng.normal(p["o60_len"][0], p["o60_len"][1]), 0, 50))

            rows.append([
                ttl, window, df, mss, wscale, ts, sack, tls,
                bytes_f, dur, dst_div, iat_var,
                has_dhcp, o55_len, o60_len,
            ])
            labels.append(device_type)

    X = np.array(rows, dtype=np.float32)
    logger.info(
        "Generated %d synthetic training samples for %d device types.",
        len(labels), len(_PROFILES),
    )
    return X, labels
