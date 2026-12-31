"""阶段 3 测试：Isolation Forest 训练 / 校准方向 / 阈值 / 上线门禁。"""

import numpy as np
import pandas as pd
import pytest

from nids.contracts import FEATURE_SCHEMA
from nids.models.iforest import (
    ecdf_score,
    load_bundle,
    predict_one,
    save_bundle,
    split_normal_calibration,
    train_if,
)


def _frame(n_benign: int, n_attack: int, seed: int) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    parts = []
    for n, shift in ((n_benign, 0.0), (n_attack, 3.0)):
        data = {f: rng.normal(loc=shift, scale=1.0, size=n) for f in FEATURE_SCHEMA}
        df = pd.DataFrame(data)
        df["canonical_label"] = ["BENIGN"] * n_benign if shift == 0 else ["OTHER"] * n_attack
        df["label_id"] = 0 if shift == 0 else 1
        parts.append(df)
    return pd.concat(parts, ignore_index=True)


def test_ecdf_direction_and_validation():
    ref = np.sort(np.array([0.0, 1.0, 2.0]))
    scores = ecdf_score(ref, np.array([-1.0, 0.0, 1.0, 3.0]))
    assert np.allclose(scores, [0.0, 1 / 3, 2 / 3, 1.0])
    with pytest.raises(ValueError):
        ecdf_score(np.array([1.0, 0.0]), np.array([0.5]))  # 未排序
    with pytest.raises(ValueError):
        ecdf_score(ref, np.array([np.nan]))


def test_split_normal_calibration_disjoint_groups():
    benign = _frame(120, 0, 1)
    fit_part, cal_part = split_normal_calibration(benign, cal_size=0.3, seed=42)
    assert len(fit_part) + len(cal_part) == len(benign)
    assert set(fit_part.index) & set(cal_part.index) == set()


def test_train_if_bundle_and_deployment_gate(tmp_path):
    train = _frame(300, 60, 1)
    val = _frame(120, 30, 2)
    test = _frame(120, 30, 3)
    bundle = train_if(
        train, val, test, seed=42, n_estimators=20, random_state=42, n_jobs=1,
    )

    assert bundle["preprocessor"].fit_stats["fit_rows"] == bundle["metrics"]["fit_rows"]
    assert bundle["metrics"]["fit_rows"] + bundle["metrics"]["normal_cal_rows"] == 300
    assert len(bundle["ref_sorted"]) == bundle["metrics"]["normal_cal_rows"]
    assert np.all(bundle["ref_sorted"][1:] >= bundle["ref_sorted"][:-1])
    assert 0 <= bundle["if_threshold"] <= 1
    assert "deployable" in bundle["metrics"]["deployment_gate"]
    # 测试集指标的关键字段齐全
    for k in ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "alert_count"):
        assert k in bundle["metrics"]["test"]

    path = tmp_path / "if.joblib"
    save_bundle(bundle, path)
    loaded = load_bundle(path)

    row = test.iloc[[0]][FEATURE_SCHEMA]
    deployable = loaded["metrics"]["deployment_gate"]["deployable"]
    if not deployable:
        with pytest.raises(RuntimeError, match="上线门禁"):
            predict_one(loaded, row)
    out = predict_one(loaded, row, allow_non_deployable=True)
    assert 0.0 <= out["if_anomaly_score"] <= 1.0
    assert isinstance(out["if_raw_score"], float)
    assert out["if_is_anomaly"] == (out["if_anomaly_score"] >= out["if_threshold"])
