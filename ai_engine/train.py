"""Train and evaluate AI-NIDS classifiers on a CICIDS2018-compatible CSV.

Example:
    python -m ai_engine.train --dataset datasets/CICIDS2018_processed.csv

TensorFlow is optional. XGBoost is the primary production model; Random Forest,
DNN, and a benign-only autoencoder are also evaluated when available. Metrics
are always computed on the held-out test split, never on the demo data.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler

from .schema import CLASS_NAMES, FEATURE_COLS, label_to_index


def load_dataset(path: str | Path) -> tuple[np.ndarray, np.ndarray]:
    frame = pd.read_csv(path, low_memory=False)
    frame.columns = frame.columns.str.strip()
    missing = [column for column in FEATURE_COLS if column not in frame.columns]
    if missing:
        raise ValueError(f"Dataset is missing {len(missing)} required feature columns: {missing[:5]}")
    if "Label" not in frame.columns:
        raise ValueError("Dataset must contain a Label column")
    frame = frame.replace([np.inf, -np.inf], np.nan).dropna(subset=FEATURE_COLS + ["Label"])
    if frame.empty:
        raise ValueError("Dataset has no complete rows after validation")
    labels = frame["Label"].map(label_to_index).to_numpy(dtype=np.int32)
    features = frame[FEATURE_COLS].to_numpy(dtype=np.float32)
    if not np.isfinite(features).all():
        raise ValueError("Dataset features must all be finite numbers")
    return features, labels


def split_dataset(features: np.ndarray, labels: np.ndarray):
    """Return train/validation/test arrays and split metadata.

    Stratification is preferred for CICIDS2018. Small or single-member classes
    use a deterministic unstratified fallback rather than failing cryptically.
    """

    if len(features) < 3:
        raise ValueError("At least three rows are required for train/validation/test splits")
    try:
        x_train, x_temp, y_train, y_temp = train_test_split(
            features, labels, test_size=0.30, random_state=42, stratify=labels
        )
        x_val, x_test, y_val, y_test = train_test_split(
            x_temp, y_temp, test_size=2 / 3, random_state=42, stratify=y_temp
        )
        strategy = "stratified-70/10/20"
    except ValueError:
        rng = np.random.default_rng(42)
        indices = rng.permutation(len(labels))
        test_count = max(1, int(round(len(labels) * 0.20)))
        validation_count = max(1, int(round(len(labels) * 0.10)))
        if test_count + validation_count >= len(labels):
            test_count = validation_count = 1
        train_count = len(labels) - test_count - validation_count
        if train_count < 1:
            raise ValueError("Not enough rows for three non-empty splits")
        train_indices = indices[:train_count]
        validation_indices = indices[train_count:train_count + validation_count]
        test_indices = indices[train_count + validation_count:]
        x_train, x_val, x_test = features[train_indices], features[validation_indices], features[test_indices]
        y_train, y_val, y_test = labels[train_indices], labels[validation_indices], labels[test_indices]
        strategy = "deterministic-unstratified-fallback"
    metadata = {
        "strategy": strategy,
        "train_rows": int(len(y_train)),
        "validation_rows": int(len(y_val)),
        "test_rows": int(len(y_test)),
        "random_state": 42,
    }
    return (x_train, x_val, x_test, y_train, y_val, y_test), metadata


def evaluate(model, features: np.ndarray, labels: np.ndarray, name: str) -> dict:
    if hasattr(model, "predict_proba"):
        predictions = model.predict(features)
        probabilities = model.predict_proba(features)
    else:
        try:
            probabilities = model.predict(features, verbose=0)
        except TypeError:
            probabilities = model.predict(features)
        predictions = np.argmax(probabilities, axis=1)
    probabilities = np.asarray(probabilities)
    class_ids = list(range(len(CLASS_NAMES)))
    report = classification_report(
        labels, predictions, labels=class_ids, target_names=CLASS_NAMES,
        digits=4, output_dict=True, zero_division=0,
    )
    try:
        roc_auc = float(
            roc_auc_score(labels, probabilities, multi_class="ovr", average="weighted")
            if len(np.unique(labels)) > 1 else 0.0
        )
    except ValueError:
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
        n_estimators=300, max_depth=8, learning_rate=0.1, subsample=0.8,
        colsample_bytree=0.8, min_child_weight=5, gamma=0.1,
        eval_metric="mlogloss", random_state=42, n_jobs=-1,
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
    validation_split = 0.1 if len(features) >= 10 else 0.0
    callbacks = []
    if validation_split:
        callbacks.append(tf.keras.callbacks.EarlyStopping(monitor="val_accuracy", patience=5, restore_best_weights=True))
    model.fit(
        features, labels, validation_split=validation_split, epochs=50,
        batch_size=min(1024, max(1, len(features))), callbacks=callbacks, verbose=0,
    )
    return model


def train_autoencoder(features: np.ndarray) -> tuple[object, float]:
    """Train on benign scaled features and return a 99th-percentile threshold."""

    import tensorflow as tf

    inputs = tf.keras.Input(shape=(features.shape[1],))
    x = tf.keras.layers.Dense(32, activation="relu")(inputs)
    x = tf.keras.layers.Dense(16, activation="relu")(x)
    encoded = tf.keras.layers.Dense(8, activation="relu", name="latent")(x)
    x = tf.keras.layers.Dense(16, activation="relu")(encoded)
    x = tf.keras.layers.Dense(32, activation="relu")(x)
    # Scaled features can be negative, so the reconstruction output is linear.
    outputs = tf.keras.layers.Dense(features.shape[1], activation="linear")(x)
    model = tf.keras.Model(inputs, outputs)
    model.compile(optimizer="adam", loss="mse")
    model.fit(
        features, features, epochs=30, batch_size=min(512, max(1, len(features))),
        validation_split=0.1 if len(features) >= 10 else 0.0, verbose=0,
    )
    reconstruction = model.predict(features, verbose=0)
    errors = np.mean((features - reconstruction) ** 2, axis=1)
    threshold = float(np.percentile(errors, 99)) if len(errors) else 0.0
    return model, threshold


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default="datasets/CICIDS2018_processed.csv")
    parser.add_argument("--output", default="saved_models")
    parser.add_argument("--skip-dnn", action="store_true", help="Skip TensorFlow DNN and autoencoder training")
    args = parser.parse_args()

    dataset_path = Path(args.dataset)
    features, labels = load_dataset(dataset_path)
    (x_train, x_val, x_test, y_train, y_val, y_test), split_metadata = split_dataset(features, labels)
    scaler = StandardScaler()
    x_train = scaler.fit_transform(x_train)
    x_val = scaler.transform(x_val)
    x_test = scaler.transform(x_test)
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=True)
    joblib.dump(scaler, output / "scaler.pkl")
    (output / "feature_columns.json").write_text(json.dumps(FEATURE_COLS, indent=2))
    (output / "class_names.json").write_text(json.dumps(CLASS_NAMES, indent=2))

    xgboost = train_xgboost(x_train, y_train)
    joblib.dump(xgboost, output / "xgb_model.pkl")
    metrics = {"xgboost": evaluate(xgboost, x_test, y_test, "XGBoost")}

    forest = RandomForestClassifier(
        n_estimators=200, max_depth=25, min_samples_split=5,
        class_weight="balanced", random_state=42,
    )
    forest.fit(x_train, y_train)
    joblib.dump(forest, output / "rf_model.pkl")
    metrics["random_forest"] = evaluate(forest, x_test, y_test, "Random Forest")

    trained_models = ["xgboost", "random_forest"]
    if not args.skip_dnn:
        try:
            dnn = train_dnn(x_train, y_train)
            dnn.save(output / "dnn_model.h5")
            metrics["dnn"] = evaluate(dnn, x_test, y_test, "DNN")
            trained_models.append("dnn")
            benign = x_train[y_train == 0]
            if len(benign):
                autoencoder, threshold = train_autoencoder(benign)
                autoencoder.save(output / "autoencoder.h5")
                (output / "autoencoder_threshold.json").write_text(json.dumps({
                    "threshold": threshold,
                    "percentile": 99,
                    "feature_count": len(FEATURE_COLS),
                    "training_rows": int(len(benign)),
                }, indent=2))
                trained_models.append("autoencoder")
        except ImportError:
            print("TensorFlow is not installed; skipping DNN and autoencoder training.")

    (output / "metrics.json").write_text(json.dumps(metrics, indent=2))
    training_metadata = {
        "dataset_sha256": _sha256(dataset_path),
        "dataset_rows": int(len(labels)),
        "feature_columns": FEATURE_COLS,
        "class_names": CLASS_NAMES,
        "split": split_metadata,
        "trained_models": trained_models,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "note": "Metrics are held-out test results for this dataset only; no production performance claim is implied.",
    }
    (output / "training.json").write_text(json.dumps(training_metadata, indent=2))
    print(f"Models and metrics saved to {output}")


if __name__ == "__main__":
    main()
