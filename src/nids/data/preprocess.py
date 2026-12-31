"""阶段 1：预处理（只在训练集拟合的缺失值填充 + 标准化）与训练集类别权重。"""

from __future__ import annotations

import json
import platform
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.preprocessing import StandardScaler

from nids.contracts import (
    CANONICAL_LABELS,
    CANONICAL_TO_ID,
    FEATURE_SCHEMA,
    FEATURE_SCHEMA_VERSION,
    LABEL_MAP_VERSION,
    RAW_TO_CANONICAL,
)
from nids.data.loader import validate_feature_values


@dataclass
class Preprocessor:
    """只在训练集拟合的缺失值填充 + 标准化，可序列化复用。

    - ±Inf 统一视为缺失，用训练集各列中位数填充；
    - 训练集某列全缺失（无有限中位数）直接拒绝；
    - 验证/测试/推理只能 transform，复用同一份填充值与缩放参数。
    """

    feature_schema: List[str] = field(default_factory=lambda: list(FEATURE_SCHEMA))
    schema_version: str = FEATURE_SCHEMA_VERSION
    impute_values: Dict[str, float] = field(default_factory=dict)
    scaler: StandardScaler | None = None
    fitted: bool = False
    fit_stats: Dict[str, object] = field(default_factory=dict)

    def fit(self, train_df: pd.DataFrame) -> "Preprocessor":
        if train_df.empty:
            raise ValueError("训练集为空，无法拟合预处理器")
        x = self._to_numeric(train_df)
        replaced_inf = int(np.isinf(x.to_numpy(dtype=float)).sum())
        x = x.replace([np.inf, -np.inf], np.nan)
        self.impute_values = {c: float(x[c].median()) for c in self.feature_schema}
        all_missing = [c for c, value in self.impute_values.items() if not np.isfinite(value)]
        if all_missing:
            raise ValueError(f"训练集以下特征没有可用有限中位数：{all_missing}")
        imputed_missing = int(x.isna().sum().sum())
        x = x.fillna(self.impute_values)
        self.scaler = StandardScaler().fit(x.to_numpy(dtype=float))
        self.fitted = True
        self.fit_stats = {
            "fit_rows": int(len(train_df)),
            "replaced_inf_in_fit": replaced_inf,
            "imputed_missing_in_fit": imputed_missing,
            "impute_values": self.impute_values,
        }
        return self

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        if not self.fitted or self.scaler is None:
            raise RuntimeError("Preprocessor 尚未 fit，禁止 transform")
        x = self._to_numeric(df)
        x = x.replace([np.inf, -np.inf], np.nan)
        x = x.fillna(self.impute_values)
        arr = self.scaler.transform(x.to_numpy(dtype=float))
        if not np.isfinite(arr).all():
            raise ValueError("预处理后仍存在 NaN/Inf，拒绝构造近似特征继续预测")
        return pd.DataFrame(arr, columns=self.feature_schema, index=df.index)

    def _to_numeric(self, df: pd.DataFrame) -> pd.DataFrame:
        numeric = validate_feature_values(df)
        if list(numeric.columns) != self.feature_schema:
            numeric = numeric[self.feature_schema]
        return numeric


def compute_sample_weight(train_df: pd.DataFrame) -> np.ndarray:
    """只用训练集类别频次计算多分类权重 w_c = n / (k · count_c)；缺类直接拒绝。"""
    counts = train_df["label_id"].value_counts()
    missing = [c for c, idx in CANONICAL_TO_ID.items() if idx not in counts]
    if missing:
        raise ValueError(f"训练集缺少冻结类别，不能训练完整 15 类模型：{missing}")
    n_samples = len(train_df)
    n_classes = len(CANONICAL_LABELS)
    class_weight = {cls: n_samples / (n_classes * counts[cls]) for cls in counts.index}
    weights = train_df["label_id"].map(class_weight).to_numpy(dtype=float)
    if not np.isfinite(weights).all() or (weights <= 0).any():
        raise ValueError("sample_weight 必须为有限正数")
    return weights


def save_artifacts(prep: Preprocessor, path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "preprocessor": prep,
            "feature_schema": prep.feature_schema,
            "feature_schema_version": prep.schema_version,
            "label_map_version": LABEL_MAP_VERSION,
            "raw_to_canonical": RAW_TO_CANONICAL,
            "canonical_to_id": CANONICAL_TO_ID,
            "versions": {
                "python": platform.python_version(),
                "scikit_learn": sklearn.__version__,
                "pandas": pd.__version__,
                "numpy": np.__version__,
            },
        },
        path,
    )


def load_artifacts(path: Path) -> Dict[str, object]:
    bundle = joblib.load(path)
    if bundle["feature_schema_version"] != FEATURE_SCHEMA_VERSION:
        raise ValueError("feature_schema_version 不一致，必须重新训练或重新对齐实时链")
    if bundle["label_map_version"] != LABEL_MAP_VERSION:
        raise ValueError("label_map_version 不一致，禁止直接推理")
    if list(bundle["feature_schema"]) != FEATURE_SCHEMA:
        raise ValueError("特征名称或顺序与冻结契约不一致")
    return bundle


def dump_json(obj: object, path: Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
