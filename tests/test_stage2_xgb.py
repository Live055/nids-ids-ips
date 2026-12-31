"""阶段 2 测试：XGBoost 训练/保存/单条预测契约（小合成数据，非实验结果）。"""

import numpy as np
import pandas as pd

from nids.contracts import CANONICAL_LABELS, FEATURE_SCHEMA, RAW_TO_CANONICAL
from nids.data.preprocess import Preprocessor
from nids.models.xgb import load_bundle, predict_one, save_bundle, train_xgb


def _frame(per_class: int, seed: int) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = []
    for cid, name in enumerate(CANONICAL_LABELS):
        for _ in range(per_class):
            rec = {f: float(rng.normal(loc=cid * 0.1, scale=1.0)) for f in FEATURE_SCHEMA}
            rec["raw_label"] = next(k for k, v in RAW_TO_CANONICAL.items() if v == name)
            rec["canonical_label"] = name
            rec["label_id"] = cid
            rows.append(rec)
    return pd.DataFrame(rows)


def test_train_save_load_predict_one(tmp_path):
    train, val, test = _frame(6, 1), _frame(2, 2), _frame(2, 3)
    prep = Preprocessor().fit(train)
    bundle = train_xgb(
        train, val, test, prep,
        n_estimators=5, early_stopping_rounds=2, random_state=42, n_jobs=1,
    )

    assert bundle["metrics"]["best_iteration"] >= 0
    for split in ("validation", "test"):
        m = bundle["metrics"][split]
        assert len(m["confusion_matrix"]) == 15
        assert set(m["macro"]) == {"precision", "recall", "f1", "fpr"}
        assert "weighted" in m and "micro" in m

    path = tmp_path / "xgb.joblib"
    save_bundle(bundle, path)
    loaded = load_bundle(path)

    out = predict_one(loaded, test.iloc[[0]][FEATURE_SCHEMA])
    assert out["xgb_label"] in RAW_TO_CANONICAL
    assert out["xgb_canonical_label"] in CANONICAL_LABELS
    assert 0.0 <= out["xgb_confidence"] <= 1.0
    assert 0.0 <= out["xgb_attack_score"] <= 1.0

    # 契约漂移必须拒绝
    import pytest

    loaded["feature_schema_version"] = "wrong"
    with pytest.raises(Exception):
        predict_one(loaded, test.iloc[[0]][FEATURE_SCHEMA])
