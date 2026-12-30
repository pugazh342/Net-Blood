import numpy as np
import pandas as pd
import pytest

from ai_engine.schema import FEATURE_COLS
from ai_engine.train import load_dataset, split_dataset


def dataset_frame(labels):
    frame = pd.DataFrame(np.ones((len(labels), len(FEATURE_COLS))), columns=FEATURE_COLS)
    frame["Label"] = labels
    return frame


def test_unknown_cicids_label_is_not_silently_misclassified(tmp_path):
    path = tmp_path / "unknown.csv"
    dataset_frame(["not-a-real-attack"]).to_csv(path, index=False)
    with pytest.raises(ValueError, match="Unknown CICIDS2018 label"):
        load_dataset(path)


def test_stratified_split_uses_70_10_20_contract():
    features = np.arange(100 * len(FEATURE_COLS), dtype=np.float32).reshape(100, len(FEATURE_COLS))
    labels = np.arange(100, dtype=np.int32) % 8
    (x_train, x_val, x_test, y_train, y_val, y_test), metadata = split_dataset(features, labels)
    assert (len(y_train), len(y_val), len(y_test)) == (70, 10, 20)
    assert metadata["strategy"] == "stratified-70/10/20"
    assert x_train.shape[1] == len(FEATURE_COLS)


def test_small_dataset_uses_nonempty_deterministic_fallback():
    features = np.ones((6, len(FEATURE_COLS)), dtype=np.float32)
    labels = np.zeros(6, dtype=np.int32)
    (_, _, _, y_train, y_val, y_test), metadata = split_dataset(features, labels)
    assert len(y_train) + len(y_val) + len(y_test) == 6
    assert min(len(y_train), len(y_val), len(y_test)) > 0
    assert metadata["strategy"] == "deterministic-unstratified-fallback"
