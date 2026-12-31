"""XGBoost 15 类多分类：训练 / 评估 / 保存 / 单条预测。

约束（任务 17 已验收规格）：
- 多分类不使用 scale_pos_weight，也没有 class_weight 参数；
- 类别权重通过 fit(sample_weight=...) 传入，只由训练集频次计算；
- eval_set 使用未采样的验证集；
- 指标包含 accuracy、macro / weighted / micro、逐类指标、混淆矩阵；
- 保存模型 + 预处理 + 特征顺序 + 标签映射 + 软件版本。
"""

from __future__ import annotations

import platform
from pathlib import Path
from typing import Dict, List, Sequence

import joblib
import numpy as np
import pandas as pd
import sklearn
import xgboost
from xgboost import XGBClassifier

from nids.contracts import (
    CANONICAL_LABELS,
    CANONICAL_TO_ID,
    FEATURE_SCHEMA,
    FEATURE_SCHEMA_VERSION,
    LABEL_MAP_VERSION,
    RAW_TO_CANONICAL,
)
from nids.data.preprocess import Preprocessor, compute_sample_weight
from nids.models.metrics import multiclass_report


def build_model(
    n_estimators: int = 300,
    max_depth: int = 6,
    learning_rate: float = 0.1,
    early_stopping_rounds: int = 30,
    random_state: int = 42,
    n_jobs: int = 8,
) -> XGBClassifier:
    """xgboost 3.x：early_stopping_rounds 与 eval_metric 写在构造器里。"""
    return XGBClassifier(
        n_estimators=n_estimators,
        max_depth=max_depth,
        learning_rate=learning_rate,
        subsample=0.8,
        colsample_bytree=0.8,
        reg_lambda=1.0,
        tree_method="hist",
        objective="multi:softprob",
        eval_metric="mlogloss",
        early_stopping_rounds=early_stopping_rounds,
        random_state=random_state,
        n_jobs=n_jobs,
    )


def train_xgb(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    prep: Preprocessor,
    **model_kwargs,
) -> Dict[str, object]:
    """训练并评估；train/val/test 需含 predict-ready 特征列、canonical_label 与 label_id。"""
    x_train = prep.transform(train_df).to_numpy(dtype=np.float32)
    x_val = prep.transform(val_df).to_numpy(dtype=np.float32)
    x_test = prep.transform(test_df).to_numpy(dtype=np.float32)
    y_train = train_df["label_id"].to_numpy()
    y_val = val_df["label_id"].to_numpy()
    y_test = test_df["label_id"].to_numpy()

    sample_weight = compute_sample_weight(train_df)
    model = build_model(**model_kwargs)
    model.fit(
        x_train,
        y_train,
        sample_weight=sample_weight,
        eval_set=[(x_val, y_val)],
        verbose=False,
    )

    labels = list(range(len(CANONICAL_LABELS)))
    metrics = {
        "validation": multiclass_report(y_val, model.predict(x_val), labels),
        "test": multiclass_report(y_test, model.predict(x_test), labels),
        "train_rows": int(len(train_df)),
        "val_rows": int(len(val_df)),
        "test_rows": int(len(test_df)),
        "best_iteration": int(getattr(model, "best_iteration", -1)),
        "sample_weight_used": True,
        "eval_set_resampled": False,
    }
    return {
        "model": model,
        "preprocessor": prep,
        "feature_schema": list(FEATURE_SCHEMA),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "label_map_version": LABEL_MAP_VERSION,
        "raw_to_canonical": RAW_TO_CANONICAL,
        "canonical_to_id": CANONICAL_TO_ID,
        "metrics": metrics,
        "versions": {
            "python": platform.python_version(),
            "xgboost": xgboost.__version__,
            "scikit_learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
    }


def save_bundle(bundle: Dict[str, object], path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, path)


def load_bundle(path: Path) -> Dict[str, object]:
    bundle = joblib.load(path)
    _validate_bundle(bundle)
    return bundle


def _validate_bundle(bundle: Dict[str, object]) -> None:
    if bundle["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        raise ValueError("feature_schema_version 不一致，禁止直接推理")
    if bundle["label_map_version"] != LABEL_MAP_VERSION:
        raise ValueError("label_map_version 不一致，禁止直接推理")
    if list(bundle["feature_schema"]) != FEATURE_SCHEMA:
        raise ValueError("模型保存的特征名称或顺序与当前契约不一致")
    if bundle["raw_to_canonical"] != RAW_TO_CANONICAL or bundle["canonical_to_id"] != CANONICAL_TO_ID:
        raise ValueError("模型保存的标签映射与当前冻结映射不一致")


def predict_one(bundle: Dict[str, object], feature_row: pd.DataFrame) -> Dict[str, object]:
    """单条预测：输出原始标签、最大类别置信度与可选攻击分数。"""
    _validate_bundle(bundle)
    if len(feature_row) != 1:
        raise ValueError("predict_one 只接受恰好一行特征")
    model: XGBClassifier = bundle["model"]
    prep: Preprocessor = bundle["preprocessor"]
    x = prep.transform(feature_row)
    proba = model.predict_proba(x)[0]
    classes: Sequence[int] = list(model.classes_)
    if classes != list(range(len(CANONICAL_LABELS))):
        raise RuntimeError("模型类别顺序与冻结标签映射不一致，必须重新训练")
    best = int(np.argmax(proba))
    canonical = CANONICAL_LABELS[best]
    raw_label = next(k for k, v in RAW_TO_CANONICAL.items() if v == canonical)
    benign_id = CANONICAL_TO_ID["BENIGN"]
    return {
        "xgb_label": raw_label,
        "xgb_canonical_label": canonical,
        "xgb_confidence": float(proba[best]),
        "xgb_attack_score": float(1.0 - proba[benign_id]),
    }
