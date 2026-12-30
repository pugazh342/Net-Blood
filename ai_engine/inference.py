"""Inference layer for AI-NIDS.

The production engine loads a scaler and an XGBoost model from ``saved_models``.
For a fresh checkout, a deterministic demo classifier keeps the API and dashboard
useful without requiring the multi-gigabyte CICIDS2018 dataset. The demo classifier
is intentionally labelled as such in API responses.
"""

from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Iterable

CLASS_NAMES = [
    "Benign",
    "DoS",
    "DDoS",
    "PortScan",
    "BruteForce",
    "WebAttack",
    "Botnet",
    "ZeroDay",
]

FEATURE_COUNT = 54


def _value(features: list[float], index: int, default: float = 0.0) -> float:
    if index >= len(features) or not math.isfinite(features[index]):
        return default
    return features[index]


def _normalise(values: Iterable[float]) -> list[float]:
    values = list(values)
    total = sum(values)
    if total <= 0:
        return [1.0 / len(values)] * len(values)
    return [value / total for value in values]


def demo_probabilities(features: list[float]) -> list[float]:
    """A transparent fallback for development, not a replacement for CICIDS training.

    The feature positions follow the 54-feature layout in the project report. The
    rules are deliberately simple and deterministic so that integration tests can
    reproduce their results.
    """

    packets = _value(features, 1)
    backward_packets = _value(features, 2)
    forward_bytes = _value(features, 3)
    backward_bytes = _value(features, 4)
    bytes_per_second = _value(features, 13)
    packets_per_second = _value(features, 14)
    average_packet_size = _value(features, 38, 64.0) or 64.0
    down_up_ratio = _value(features, 37, 1.0)
    syn_flags = _value(features, 30)
    ack_flags = _value(features, 33)
    rst_flags = _value(features, 31)

    scores = {name: 0.002 for name in CLASS_NAMES}
    scores["Benign"] = 0.92

    if packets_per_second > 100 and average_packet_size < 60:
        scores["PortScan"] = 0.94
        scores["Benign"] = 0.01
    elif syn_flags > 50 and ack_flags < 5 and packets > 100:
        scores["DoS"] = 0.96
        scores["Benign"] = 0.005
    elif packets_per_second > 1000 or bytes_per_second > 100_000_000:
        scores["DDoS"] = 0.95
        scores["Benign"] = 0.005
    elif down_up_ratio < 0.1 and forward_bytes > 10_000_000:
        scores["WebAttack"] = 0.93
        scores["Benign"] = 0.01
    elif rst_flags > 5 and packets_per_second > 100:
        scores["BruteForce"] = 0.90
        scores["Benign"] = 0.01
    elif backward_packets > packets * 4 and packets_per_second > 20:
        scores["Botnet"] = 0.86
        scores["Benign"] = 0.02
    elif packets_per_second > 20 and average_packet_size < 45:
        scores["ZeroDay"] = 0.72
        scores["Benign"] = 0.08
    else:
        # A small amount of variation makes the live demo feel like a real stream.
        scores["Benign"] = 0.97

    return _normalise([scores[name] for name in CLASS_NAMES])


class InferenceEngine:
    """Load trained models when available and expose a uniform prediction schema."""

    def __init__(self, model_dir: str | Path | None = None) -> None:
        self.model_dir = Path(model_dir or os.getenv("AI_NIDS_MODEL_DIR", "saved_models"))
        self.model = None
        self.scaler = None
        self.model_source = "demo-synthetic"
        self._load_production_model()

    def _load_production_model(self) -> None:
        model_path = self.model_dir / "xgb_model.pkl"
        scaler_path = self.model_dir / "scaler.pkl"
        if not model_path.exists() or not scaler_path.exists():
            return
        try:
            import joblib

            self.model = joblib.load(model_path)
            self.scaler = joblib.load(scaler_path)
            self.model_source = "xgboost-trained"
        except Exception as exc:  # A broken model should not take down the API.
            print(f"[ai-engine] Could not load production model: {exc}")
            self.model = None
            self.scaler = None

    def predict(self, features: list[float]) -> dict:
        if len(features) != FEATURE_COUNT:
            raise ValueError(f"Expected {FEATURE_COUNT} features, received {len(features)}")
        features = [float(value) for value in features]
        if not all(math.isfinite(value) for value in features):
            raise ValueError("All feature values must be finite numbers")

        if self.model is not None and self.scaler is not None:
            import numpy as np

            scaled = self.scaler.transform(np.asarray([features], dtype=np.float32))
            probabilities = self.model.predict_proba(scaled)[0]
            classes = list(self.model.classes_)
            by_name = {CLASS_NAMES[int(label)]: float(probabilities[index]) for index, label in enumerate(classes)}
            probability_list = [by_name.get(name, 0.0) for name in CLASS_NAMES]
            source = self.model_source
        else:
            probability_list = demo_probabilities(features)
            source = self.model_source

        probabilities = dict(zip(CLASS_NAMES, probability_list))
        attack_index = max(range(len(CLASS_NAMES)), key=probability_list.__getitem__)
        attack_type = CLASS_NAMES[attack_index]
        confidence = float(probability_list[attack_index])
        is_attack = attack_type != "Benign"
        if confidence >= 0.90:
            threat_level = "CRITICAL"
        elif confidence >= 0.75:
            threat_level = "HIGH"
        elif confidence >= 0.55:
            threat_level = "MEDIUM"
        elif confidence >= 0.40:
            threat_level = "LOW"
        else:
            threat_level = "LOW"

        return {
            "attack_type": attack_type,
            "confidence": round(confidence, 6),
            "threat_level": threat_level if is_attack else "LOW",
            "is_attack": is_attack,
            "probabilities": {name: round(value, 6) for name, value in probabilities.items()},
            "model_source": source,
        }
