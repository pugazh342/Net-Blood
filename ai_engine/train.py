"""Train AI-NIDS classifiers on a CICIDS2018-compatible CSV dataset.

Example:
    python -m ai_engine.train --dataset datasets/CICIDS2018_processed.csv

TensorFlow is optional. XGBoost is the primary production model; the training
script also evaluates Random Forest and, when TensorFlow is installed, a DNN and
an autoencoder for zero-day anomaly detection.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler


CLASS_NAMES = ["Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Botnet", "ZeroDay"]
ATTACK_MAP = {
    "BENIGN": 0,
    "DoS Hulk": 1,
    "DoS GoldenEye": 1,
    "DoS slowloris": 1,
    "DoS Slowhttptest": 1,
    "DDoS": 2,
    "PortScan": 3,
    "FTP-Patator": 4,
    "SSH-Patator": 4,
    "Web Attack – Brute Force": 5,
    "Web Attack – XSS": 5,
    "Web Attack – Sql Injection": 5,
    "Bot": 6,
    "Infiltration": 7,
}

# The 54-value vector shared by the Rust feature extractor, Python trainer, and
# REST API. Optional CICIDS columns can be projected into this layout by a
# dataset-preparation step without changing the inference contract.
FEATURE_COLS = [
    "Flow Duration", "Total Fwd Packets", "Total Bwd Packets", "Total Length of Fwd Packets",
    "Total Length of Bwd Packets", "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean",
    "Fwd Packet Length Std", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow Bytes/s", "Flow Packets/s", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max",
    "Fwd IAT Min", "Fwd IAT Total", "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags", "FIN Flag Count", "SYN Flag Count",
    "RST Flag Count", "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean",
]
assert len(FEATURE_COLS) == 54


def load_dataset(path: str | Path) -> tuple[np.ndarray, np.ndarray]:
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = frame.columns.str.strip()
    missing = [column for column in FEATURE_COLS if column not in frame.columns]
    if missing:
        raise ValueError(f"Dataset is missing {len(missing)} required feature columns: {missing[:5]}")
    if "Label" not in frame.columns:
        raise ValueError("Dataset must contain a Label column")
    frame = frame.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURE_COLS + ["Label"])
    labels = frame["Label"].map(lambda value: ATTACK_MAP.get(str(value).strip(), 7)).to_numpy(dtype=np.int32)
    features = frame[FEATURE_COLS].to_numpy(dtype=np.float32)
    return features, labels


def evaluate(model, features: np.ndarray, labels: np.ndarray, name: str) -> dict:
    if hasattr(model, "predict_proba"):
        predictions = model.predict(features)
        probabilities = model.predict_proba(features)
    else:
        # Keras models expose predict() as the probability output.
        probabilities = model.predict(features)
        predictions = np.argmax(probabilities, axis=1)
    class_ids = list(range(len(CLASS_NAMES)))
    report = classification_report(labels, predictions, labels=class_ids, target_names=CLASS_NAMES, digits=4, output_dict=True, zero_division=0)
    try:
        roc_auc = float(roc_auc_score(labels, probabilities, multi_class="ovr", average="weighted")) if len(np.unique(labels)) > 1 else 0.0
    except ValueError:
        # A small or single-class validation split cannot define a multiclass AUC.
        roc_auc = 0.0
    metrics = {
        "model": name,
        "accuracy": float(accuracy_score(labels, predictions)),
        "weighted_f1": float(f1_score(labels, predictions, average="weighted", zero_division=0)),
        "macro_f1": float(f1_score(labels, predictions, average="macro", zero_division=0)),
        "roc_auc": roc_auc,
        "confusion_matrix": confusion_matrix(labels, predictions, labels=class_ids).tolist(),
        "per_class": report,
    }
    print(json.dumps({key: value for key, value in metrics.items() if key not in {"confusion_matrix", "per_class"}}, indent=2))
    return metrics


def train_xgboost(features: np.ndarray, labels: np.ndarray):
    import xgboost as xgb

    model = xgb.XGBClassifier(
        n_estimators=300,
        max_depth=8,
        learning_rate=0.1,
        subsample=0.8,
        colsample_bytree=0.8,
        min_child_weight=5,
        gamma=0.1,
        eval_metric="mlogloss",
        random_state=42,
        n_jobs=-1,
    )
    model.fit(features, labels)
    return model


def train_dnn(features: np.ndarray, labels: np.ndarray):
    import tensorflow as tf

    inputs = tf.keras.Input(shape=(features.shape[1],))
    x = tf.keras.layers.Dense(256, activation="relu")(inputs)
    x = tf.keras.layers.BatchNormalization()(x)
    x = tf.keras.layers.Dropout(0.3)(x)
    x = tf.keras.layers.Dense(128, activation="relu")(x)
    x = tf.keras.layers.Dropout(0.3)(x)
    x = tf.keras.layers.Dense(64, activation="relu")(x)
    x = tf.keras.layers.Dense(32, activation="relu")(x)
    outputs = tf.keras.layers.Dense(len(CLASS_NAMES), activation="softmax")(x)
    model = tf.keras.Model(inputs, outputs)
    model.compile(optimizer="adam", loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    model.fit(
        features,
        labels,
        validation_split=0.1,
        epochs=50,
        batch_size=1024,
        callbacks=[tf.keras.callbacks.EarlyStopping(monitor="val_accuracy", patience=5, restore_best_weights=True)],
    )
    return model


def train_autoencoder(features: np.ndarray):
    import tensorflow as tf

    inputs = tf.keras.Input(shape=(features.shape[1],))
    x = tf.keras.layers.Dense(32, activation="relu")(inputs)
    x = tf.keras.layers.Dense(16, activation="relu")(x)
    encoded = tf.keras.layers.Dense(8, activation="relu", name="latent")(x)
    x = tf.keras.layers.Dense(16, activation="relu")(encoded)
    x = tf.keras.layers.Dense(32, activation="relu")(x)
    outputs = tf.keras.layers.Dense(features.shape[1], activation="sigmoid")(x)
    model = tf.keras.Model(inputs, outputs)
    model.compile(optimizer="adam", loss="mse")
    model.fit(features, features, epochs=30, batch_size=512, validation_split=0.1)
    return model, encoded


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default="datasets/CICIDS2018_processed.csv")
    parser.add_argument("--output", default="saved_models")
    parser.add_argument("--skip-dnn", action="store_true")
    args = parser.parse_args()

    features, labels = load_dataset(args.dataset)
    x_train, x_temp, y_train, y_temp = train_test_split(features, labels, test_size=0.30, random_state=42, stratify=labels)
    x_val, x_test, y_val, y_test = train_test_split(x_temp, y_temp, test_size=2 / 3, random_state=42, stratify=y_temp)
    scaler = StandardScaler()
    x_train = scaler.fit_transform(x_train)
    x_val = scaler.transform(x_val)
    x_test = scaler.transform(x_test)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, output / "scaler.pkl")

    xgboost = train_xgboost(x_train, y_train)
    joblib.dump(xgboost, output / "xgb_model.pkl")
    metrics = {"xgboost": evaluate(xgboost, x_test, y_test, "XGBoost")}

    forest = RandomForestClassifier(n_estimators=200, max_depth=25, min_samples_split=5, class_weight="balanced", random_state=42)
    forest.fit(x_train, y_train)
    joblib.dump(forest, output / "rf_model.pkl")
    metrics["random_forest"] = evaluate(forest, x_test, y_test, "Random Forest")

    if not args.skip_dnn:
        try:
            dnn = train_dnn(x_train, y_train)
            dnn.save(output / "dnn_model.h5")
            metrics["dnn"] = evaluate(dnn, x_test, y_test, "DNN")
            benign = x_train[y_train == 0]
            if len(benign):
                autoencoder, _ = train_autoencoder(benign)
                autoencoder.save(output / "autoencoder.h5")
        except ImportError:
            print("TensorFlow is not installed; skipping DNN and autoencoder training.")

    (output / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(f"Models and metrics saved to {output}")


if __name__ == "__main__":
    main()
