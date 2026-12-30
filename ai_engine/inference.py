"""Inference layer for XGBoost, DNN, and autoencoder AI-NIDS models.

A deterministic demo classifier is used only when no usable trained artifacts
are available. Every response identifies the actual source of its probabilities.
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
from typing import Iterable

from .schema import CLASS_NAMES, FEATURE_COUNT


def _value(features: list[float], index: int, default: float = 0.0) -> float:
    if index >= len(features) or not math.isfinite(features[index]):
        return default
    return features[index]


def _normalise(values: Iterable[float]) -> list[float]:
    values = [max(0.0, float(value)) for value in values]
    total = sum(values)
    if total <= 0:
        return [1.0 / len(values)] * len(values)
    return [value / total for value in values]


def demo_probabilities(features: list[float]) -> list[float]:
    """A transparent development fallback, not a trained-model substitute."""

    packets = _value(features, 1)
    backward_packets = _value(features, 2)
    forward_bytes = _value(features, 3)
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
        scores["Benign"] = 0.97
    return _normalise([scores[name] for name in CLASS_NAMES])


class InferenceEngine:
    """Load trained artifacts lazily and expose a uniform prediction schema."""

    def __init__(self, model_dir: str | Path | None = None) -> None:
        self.model_dir = Path(model_dir or os.getenv("AI_NIDS_MODEL_DIR", "saved_models"))
        self.model_type = os.getenv("AI_NIDS_MODEL_TYPE", "xgboost").lower()
        if self.model_type not in {"xgboost", "dnn", "autoencoder", "ensemble"}:
            print(f"[ai-engine] Unknown AI_NIDS_MODEL_TYPE={self.model_type!r}; using xgboost")
            self.model_type = "xgboost"
        self.model = None
        self.scaler = None
        self.dnn_model = None
        self.autoencoder_model = None
        self.autoencoder_threshold = None
        self.model_source = "demo-synthetic"
        self._load_production_model()

    def _load_production_model(self) -> None:
        model_path = self.model_dir / "xgb_model.pkl"
        scaler_path = self.model_dir / "scaler.pkl"
        if model_path.exists() and scaler_path.exists():
            try:
                import joblib

                self.model = joblib.load(model_path)
                self.scaler = joblib.load(scaler_path)
            except Exception as exc:  # A broken artifact must not take down the API.
                print(f"[ai-engine] Could not load XGBoost artifacts: {exc}")
                self.model = None
                self.scaler = None

        if self.model_type in {"dnn", "ensemble"} and (self.model_dir / "dnn_model.h5").exists():
            try:
                import tensorflow as tf

                self.dnn_model = tf.keras.models.load_model(self.model_dir / "dnn_model.h5", compile=False)
            except (ImportError, OSError, ValueError) as exc:
                print(f"[ai-engine] Could not load DNN artifact: {exc}")

        if self.model_type in {"autoencoder", "ensemble"}:
            autoencoder_path = self.model_dir / "autoencoder.h5"
            threshold_path = self.model_dir / "autoencoder_threshold.json"
            if autoencoder_path.exists() and threshold_path.exists():
                try:
                    import tensorflow as tf

                    self.autoencoder_model = tf.keras.models.load_model(autoencoder_path, compile=False)
                    self.autoencoder_threshold = float(json.loads(threshold_path.read_text())["threshold"])
                except (ImportError, OSError, ValueError, KeyError, TypeError) as exc:
                    print(f"[ai-engine] Could not load autoencoder artifacts: {exc}")
                    self.autoencoder_model = None
                    self.autoencoder_threshold = None

        if self.model_type == "dnn" and self.dnn_model is not None:
            self.model_source = "dnn-trained"
        elif self.model_type == "autoencoder" and self.autoencoder_model is not None:
            self.model_source = "autoencoder-anomaly"
        elif self.model_type == "ensemble" and (self.model is not None or self.dnn_model is not None or self.autoencoder_model is not None):
            self.model_source = "ensemble"
        elif self.model is not None and self.scaler is not None:
            self.model_source = "xgboost-trained"

    def _scaled(self, features: list[float]):
        import numpy as np

        if self.scaler is None:
            return np.asarray([features], dtype=np.float32)
        return self.scaler.transform(np.asarray([features], dtype=np.float32))

    def _xgboost_probabilities(self, scaled) -> list[float] | None:
        if self.model is None or self.scaler is None:
            return None
        probabilities = self.model.predict_proba(scaled)[0]
        by_name = {
            CLASS_NAMES[int(label)]: float(probabilities[index])
            for index, label in enumerate(self.model.classes_)
        }
        return _normalise([by_name.get(name, 0.0) for name in CLASS_NAMES])

    def _dnn_probabilities(self, scaled) -> list[float] | None:
        if self.dnn_model is None:
            return None
        probabilities = self.dnn_model.predict(scaled, verbose=0)[0]
        if len(probabilities) != len(CLASS_NAMES):
            raise ValueError("DNN output must contain eight class probabilities")
        return _normalise(probabilities)

    def _autoencoder_boost(self, scaled, probabilities: list[float]) -> tuple[list[float], bool]:
        if self.autoencoder_model is None or self.autoencoder_threshold is None:
            return probabilities, False
        import numpy as np

        reconstruction = self.autoencoder_model.predict(scaled, verbose=0)[0]
        error = float(np.mean((np.asarray(scaled[0]) - np.asarray(reconstruction)) ** 2))
        threshold = self.autoencoder_threshold
        if error <= threshold:
            return probabilities, False
        anomaly = min(0.99, 0.5 + 0.5 * (error - threshold) / max(threshold, 1e-6))
        boosted = [value * 0.15 for value in probabilities]
        boosted[CLASS_NAMES.index("ZeroDay")] = max(boosted[CLASS_NAMES.index("ZeroDay")], anomaly)
        return _normalise(boosted), True

    def _probabilities(self, features: list[float]) -> tuple[list[float], str]:
        scaled = self._scaled(features)
        xgboost = None
        dnn = None
        if self.model_type in {"xgboost", "ensemble", "autoencoder"}:
            xgboost = self._xgboost_probabilities(scaled)
        if self.model_type in {"dnn", "ensemble"}:
            dnn = self._dnn_probabilities(scaled)

        if self.model_type == "autoencoder":
            base = xgboost or demo_probabilities(features)
            boosted, anomalous = self._autoencoder_boost(scaled, base)
            return boosted, "autoencoder-anomaly" if anomalous else "autoencoder-baseline"

        candidates = [candidate for candidate in (xgboost, dnn) if candidate is not None]
        if not candidates and self.model_type == "ensemble" and self.autoencoder_model is not None:
            boosted, anomalous = self._autoencoder_boost(scaled, demo_probabilities(features))
            return boosted, "ensemble-autoencoder" if anomalous else "autoencoder-baseline"
        if candidates:
            probabilities = _normalise([
                sum(candidate[index] for candidate in candidates) / len(candidates)
                for index in range(len(CLASS_NAMES))
            ])
            source = "ensemble" if len(candidates) > 1 else ("xgboost-trained" if xgboost is not None else "dnn-trained")
            if self.model_type == "ensemble":
                probabilities, anomalous = self._autoencoder_boost(scaled, probabilities)
                if anomalous:
                    source = "ensemble-autoencoder"
            return probabilities, source

        # A selected but unavailable model falls back to another loaded model or
        # the explicitly labelled demo, never to an unlabelled production claim.
        if self.model is not None and self.scaler is not None:
            probabilities = self._xgboost_probabilities(scaled)
            if probabilities is not None:
                return probabilities, "xgboost-trained"
        return demo_probabilities(features), "demo-synthetic"

    def predict(self, features: list[float]) -> dict:
        if len(features) != FEATURE_COUNT:
            raise ValueError(f"Expected {FEATURE_COUNT} features, received {len(features)}")
        features = [float(value) for value in features]
        if not all(math.isfinite(value) for value in features):
            raise ValueError("All feature values must be finite numbers")

        probability_list, source = self._probabilities(features)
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
