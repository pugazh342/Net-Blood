import numpy as np
import pandas as pd
import pytest

from ai_engine.prepare_dataset import prepare
from ai_engine.train import FEATURE_COLS


def raw_row():
    row = {name: 1 for name in FEATURE_COLS if name not in {
        "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
        "Average Packet Size", "Down/Up Ratio",
    }}
    row.update({
        "Total Fwd Packets": 4,
        "Total Bwd Packets": 2,
        "Total Length of Fwd Packets": 800,
        "Total Length of Bwd Packets": 400,
        "Label": " Benign ",
    })
    return row


def test_raw_cicids_columns_are_derived():
    prepared = prepare(pd.DataFrame([raw_row()]))
    assert list(prepared.columns) == FEATURE_COLS + ["Label"]
    assert prepared.loc[0, "Subflow Fwd Bytes"] == 800
    assert prepared.loc[0, "Subflow Bwd Bytes"] == 400
    assert prepared.loc[0, "Average Packet Size"] == 200
    assert prepared.loc[0, "Down/Up Ratio"] == 0.5
    assert prepared.loc[0, "Label"] == "Benign"


def test_missing_required_columns_are_reported():
    with pytest.raises(ValueError, match="Cannot derive"):
        prepare(pd.DataFrame([{"Label": "Benign"}]))
