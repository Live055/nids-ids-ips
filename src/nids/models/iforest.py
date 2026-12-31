"""Isolation Forest 异常检测：仅正常流量训练 + ECDF 校准 + 验证集选阈值 + 上线门禁。

约束（任务 18 已验收规格）：
- 只用训练集的 BENIGN 训练；再按重复组切成 fit / normal_cal，normal_cal 不参与模型 fit；
- IF 使用独立 Preprocessor，仅在 fit_part 上拟合（normal_cal/攻击样本不参与拟合）；
- decision_function 越小越异常；a = -decision_function 越大越异常；
- if_anomaly_score = 右侧 ECDF_ref(a)，0~1，越大越异常；不是攻击概率，也不是 p 值；
- 阈值只在验证集上选，测试集只做最终评估；
- 保存模型 + ref_sorted + 阈值 + 契约版本；未通过上线门禁时 predict_one 默认拒绝。
"""

from __future__ import annotations

import platform
from pathlib import Path
from typing import Dict, Sequence

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.model_selection import GroupShuffleSplit

from nids.contracts import FEATURE_SCHEMA, FEATURE_SCHEMA_VERSION, LABEL_MAP_VERSION
from nids.data.preprocess import Preprocessor
from nids.data.split import duplicate_groups
from nids.models.metrics import anomaly_metrics, threshold_sweep


def split_normal_calibration(
    train_benign: pd.DataFrame, cal_size: float = 0.3, seed: int = 42
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """按特征重复组切 fit / normal_cal，避免相同输入跨两侧。"""
    if not 0 < cal_size < 1:
        raise ValueError("cal_size 必须在 0~1 之间")
    groups = duplicate_groups(train_benign)
    gss = GroupShuffleSplit(n_splits=1, test_size=cal_size, random_state=seed)
    fit_idx, cal_idx = next(gss.split(train_benign, groups=groups))
    fit_part = train_benign.iloc[fit_idx].copy()
    cal_part = train_benign.iloc[cal_idx].copy()
    if fit_part.empty or cal_part.empty:
        raise ValueError("IF 的 fit/normal_cal 任一侧为空，无法训练与校准")
    return fit_part, cal_part


def build_model(
    n_estimators: int = 200,
    contamination: float | str = "auto",
    random_state: int = 42,
    n_jobs: int = 8,
) -> IsolationForest:
    """contamination 主要通过 offset_ 改变默认切点，不改变样本排序。"""
    return IsolationForest(
        n_estimators=n_estimators,
        contamination=contamination,
        random_state=random_state,
        n_jobs=n_jobs,
    )


def ecdf_score(ref_sorted: np.ndarray, a: np.ndarray) -> np.ndarray:
    """标准右侧 ECDF：searchsorted(..., side='right') / n。"""
    ref = np.asarray(ref_sorted, dtype=float)
    values = np.asarray(a, dtype=float)
    n = len(ref)
    if n == 0:
        raise ValueError("参考分布为空")
    if not np.isfinite(ref).all() or not np.isfinite(values).all():
        raise ValueError("ECDF 参考值和输入必须全部有限")
    if np.any(ref[1:] < ref[:-1]):
        raise ValueError("ref_sorted 必须已排序")
    pos = np.searchsorted(ref, values, side="right")
    return pos / n


def train_if(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    threshold_grid: Sequence[float] | None = None,
    max_fpr: float = 0.01,
    min_recall: float = 0.05,
    seed: int = 42,
    **model_kwargs,
) -> Dict[str, object]:
    if not 0 <= max_fpr <= 1 or not 0 <= min_recall <= 1:
        raise ValueError("max_fpr 与 min_recall 必须在 0~1 之间")
    benign = train_df[train_df["canonical_label"] == "BENIGN"]
    if benign.empty:
        raise ValueError("训练集没有 BENIGN 样本")
    fit_part, cal_part = split_normal_calibration(benign, seed=seed)

    # IF 使用独立预处理器：仅在 fit_part 上拟合，normal_cal/攻击样本不参与
    prep = Preprocessor().fit(fit_part)
    model = build_model(**model_kwargs)
    model.fit(prep.transform(fit_part).to_numpy(dtype=np.float64))

    # 独立正常校准集 → 参考分布（越大越异常）
    ref_raw = model.decision_function(prep.transform(cal_part).to_numpy(dtype=np.float64))
    ref_sorted = np.sort(-ref_raw)

    def score_frame(df: pd.DataFrame) -> Dict[str, np.ndarray]:
        raw = model.decision_function(prep.transform(df).to_numpy(dtype=np.float64))
        a = -raw
        return {"if_raw_score": raw, "if_anomaly_score": ecdf_score(ref_sorted, a)}

    val_scores = score_frame(val_df)
    val_truth = (val_df["canonical_label"] != "BENIGN").astype(int).to_numpy()
    if len(np.unique(val_truth)) != 2:
        raise ValueError("阈值选择验证集必须同时包含 BENIGN 与攻击样本")
    grid = list(np.linspace(0.0, 1.0, 101) if threshold_grid is None else threshold_grid)
    grid = sorted({float(t) for t in grid})
    if not grid or any(not np.isfinite(t) or not 0 <= t <= 1 for t in grid):
        raise ValueError("threshold_grid 必须是非空的有限 0~1 阈值集合")
    sweep = threshold_sweep(val_truth, val_scores["if_anomaly_score"], grid)

    feasible = [m for m in sweep if m["fpr"] <= max_fpr]
    if feasible:
        chosen = max(feasible, key=lambda m: (m["recall"], m["f1"]))
        strategy = f"fpr<={max_fpr} 约束下取 recall 最大"
    else:
        chosen = max(sweep, key=lambda m: m["f1"])
        strategy = "无阈值满足 FPR 约束，退化为 F1 最大"

    threshold = float(chosen["threshold"])
    warning = None
    gate_reasons = []
    if chosen["recall"] < min_recall:
        warning = (
            f"验证集 recall={chosen['recall']:.4f} 低于 min_recall={min_recall}；"
            "说明当前特征与模型在该数据上几乎无法区分异常，阈值已被推到极端，"
            "不得把该 IF 结果当作可用检测器上线"
        )
        gate_reasons.append("validation_recall_below_min_recall")
    if chosen["fpr"] > max_fpr:
        gate_reasons.append("validation_fpr_above_max_fpr")
    deployment_gate = {"deployable": not gate_reasons, "reasons": gate_reasons}

    test_scores = score_frame(test_df)
    test_truth = (test_df["canonical_label"] != "BENIGN").astype(int).to_numpy()

    metrics = {
        "validation": anomaly_metrics(val_truth, val_scores["if_anomaly_score"], threshold),
        "test": anomaly_metrics(test_truth, test_scores["if_anomaly_score"], threshold),
        "threshold_selection": {
            "strategy": strategy,
            "selected_on": "validation",
            "grid_size": len(grid),
            "max_fpr": max_fpr,
            "min_recall": min_recall,
            "warning": warning,
        },
        "fit_rows": int(len(fit_part)),
        "normal_cal_rows": int(len(cal_part)),
        "preprocessor_fit_rows": prep.fit_stats["fit_rows"],
        "deployment_gate": deployment_gate,
    }
    return {
        "model": model,
        "preprocessor": prep,
        "ref_sorted": ref_sorted,
        "if_threshold": threshold,
        "feature_schema": list(FEATURE_SCHEMA),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "label_map_version": LABEL_MAP_VERSION,
        "metrics": metrics,
        "versions": {
            "python": platform.python_version(),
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
    if "ref_sorted" not in bundle:
        raise ValueError("缺少校准参考分布 ref_sorted，必须重新校准")


def predict_one(
    bundle: Dict[str, object], feature_row: pd.DataFrame, allow_non_deployable: bool = False
) -> Dict[str, object]:
    _validate_bundle(bundle)
    if len(feature_row) != 1:
        raise ValueError("predict_one 只接受恰好一行特征")
    gate = bundle["metrics"].get("deployment_gate", {"deployable": False})
    if not gate.get("deployable", False) and not allow_non_deployable:
        raise RuntimeError(f"IF 未通过上线门禁，禁止生产推理：{gate.get('reasons', [])}")
    model: IsolationForest = bundle["model"]
    prep: Preprocessor = bundle["preprocessor"]
    ref_sorted: np.ndarray = bundle["ref_sorted"]
    threshold = float(bundle["if_threshold"])
    raw = model.decision_function(prep.transform(feature_row).to_numpy(dtype=np.float64))
    a = -raw
    score = ecdf_score(ref_sorted, a)
    return {
        "if_raw_score": float(raw[0]),
        "if_anomaly_score": float(score[0]),
        "if_is_anomaly": bool(score[0] >= threshold),
        "if_threshold": threshold,
    }
