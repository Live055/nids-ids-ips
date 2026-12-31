"""评价指标：二分类公式 + 多分类逐类 / macro / weighted / micro + IF 阈值指标。

口径来源：任务 19（已验收版本）；所有指标由 TP/TN/FP/FN 推导。
- 多分类逐类：把该类视为正类，其余为负类；
- macro 等权、weighted 按 support 加权、micro 汇总 TP/FP/FN；
- 混淆矩阵行=真实、列=预测，标签顺序由 labels 显式给出。
"""

from __future__ import annotations

from typing import Dict, List, Sequence

import numpy as np
from sklearn.metrics import average_precision_score, roc_auc_score


def _safe_div(num: float, den: float) -> float:
    return float(num) / float(den) if den else 0.0


def _paired_arrays(y_true: Sequence[int], y_pred: Sequence[int]) -> tuple[np.ndarray, np.ndarray]:
    yt = np.asarray(y_true)
    yp = np.asarray(y_pred)
    if yt.ndim != 1 or yp.ndim != 1 or len(yt) != len(yp) or len(yt) == 0:
        raise ValueError("y_true/y_pred 必须是等长、非空的一维数组")
    return yt, yp


def _label_index(labels: Sequence[int]) -> Dict[int, int]:
    if not labels or len(set(labels)) != len(labels):
        raise ValueError("labels 必须非空且唯一")
    return {lab: i for i, lab in enumerate(labels)}


def binary_metrics(y_true: Sequence[int], y_pred: Sequence[int], positive: int = 1) -> Dict[str, float]:
    """二分类指标；positive 指定哪一类视为正类。"""
    yt, yp = _paired_arrays(y_true, y_pred)
    tp = int(((yt == positive) & (yp == positive)).sum())
    tn = int(((yt != positive) & (yp != positive)).sum())
    fp = int(((yt != positive) & (yp == positive)).sum())
    fn = int(((yt == positive) & (yp != positive)).sum())
    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    return {
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": _safe_div(2 * precision * recall, precision + recall),
        "fpr": _safe_div(fp, fp + tn),
        "accuracy": _safe_div(tp + tn, tp + tn + fp + fn),
        "support": int(tp + fn),
    }


def confusion_matrix(y_true: Sequence[int], y_pred: Sequence[int], labels: Sequence[int]) -> List[List[int]]:
    """行 = 真实类别，列 = 预测类别，顺序与 labels 一致。"""
    yt, yp = _paired_arrays(y_true, y_pred)
    idx = _label_index(labels)
    unknown = (set(yt) | set(yp)) - set(idx)
    if unknown:
        raise ValueError(f"标签不在 labels 中：{sorted(unknown, key=str)}")
    mat = np.zeros((len(labels), len(labels)), dtype=int)
    for t, p in zip(yt, yp):
        mat[idx[t], idx[p]] += 1
    return mat.tolist()


def per_class_metrics(
    y_true: Sequence[int], y_pred: Sequence[int], labels: Sequence[int]
) -> Dict[str, Dict[str, float]]:
    """逐类指标：把该类视为正类，其余视为负类。"""
    return {str(lab): binary_metrics(y_true, y_pred, positive=lab) for lab in labels}


def multiclass_report(
    y_true: Sequence[int], y_pred: Sequence[int], labels: Sequence[int]
) -> Dict[str, object]:
    """多分类报告：逐类 + macro + weighted + micro + 混淆矩阵。"""
    yt, yp = _paired_arrays(y_true, y_pred)
    _label_index(labels)
    per_class = per_class_metrics(yt, yp, labels)
    keys = ["precision", "recall", "f1", "fpr"]
    supports = np.array([per_class[str(lab)]["support"] for lab in labels], dtype=float)

    macro = {k: float(np.mean([per_class[str(lab)][k] for lab in labels])) for k in keys}
    weighted = {
        k: _safe_div(
            float(np.sum([per_class[str(lab)][k] * per_class[str(lab)]["support"] for lab in labels])),
            supports.sum(),
        )
        for k in keys
    }

    tp = sum(per_class[str(lab)]["tp"] for lab in labels)
    fp = sum(per_class[str(lab)]["fp"] for lab in labels)
    fn = sum(per_class[str(lab)]["fn"] for lab in labels)
    micro_precision = _safe_div(tp, tp + fp)
    micro_recall = _safe_div(tp, tp + fn)
    micro = {
        "precision": micro_precision,
        "recall": micro_recall,
        "f1": _safe_div(2 * micro_precision * micro_recall, micro_precision + micro_recall),
    }

    total = int(len(yt))
    correct = int((yt == yp).sum())
    return {
        "labels": [str(lab) for lab in labels],
        "accuracy": _safe_div(correct, total),
        "per_class": per_class,
        "macro": macro,
        "weighted": weighted,
        "micro": micro,
        "confusion_matrix": confusion_matrix(yt, yp, labels),
        "total": total,
    }


def anomaly_metrics(
    is_anomaly_true: Sequence[int],
    anomaly_score: Sequence[float],
    threshold: float,
) -> Dict[str, object]:
    """IF 指标：阈值必须先固定，再在带标签评估集上计算（score >= threshold 判异常）。"""
    yt_raw = np.asarray(is_anomaly_true)
    score = np.asarray(anomaly_score, dtype=float)
    if yt_raw.ndim != 1 or score.ndim != 1 or len(yt_raw) != len(score) or len(yt_raw) == 0:
        raise ValueError("标签与分数必须是等长、非空的一维数组")
    if not np.isin(yt_raw, [0, 1]).all():
        raise ValueError("异常标签只能为 0/1")
    if not np.isfinite(score).all() or ((score < 0) | (score > 1)).any():
        raise ValueError("if_anomaly_score 必须是有限的 0~1 数值")
    if isinstance(threshold, bool) or not np.isfinite(threshold) or not 0 <= threshold <= 1:
        raise ValueError("threshold 必须是有限的 0~1 数值")
    yt = yt_raw.astype(int)
    pred = (score >= threshold).astype(int)
    base = binary_metrics(yt, pred, positive=1)
    result: Dict[str, object] = {
        "threshold": float(threshold),
        "precision": base["precision"],
        "recall": base["recall"],
        "f1": base["f1"],
        "fpr": base["fpr"],
        "accuracy": base["accuracy"],
        "support": {"normal": int((yt == 0).sum()), "anomaly": int((yt == 1).sum())},
        "alert_count": int(pred.sum()),
    }
    if len(np.unique(yt)) == 2:
        result["roc_auc"] = float(roc_auc_score(yt, score))
        result["pr_auc"] = float(average_precision_score(yt, score))
    else:
        result["roc_auc"] = None
        result["pr_auc"] = None
    return result


def threshold_sweep(
    is_anomaly_true: Sequence[int],
    anomaly_score: Sequence[float],
    thresholds: Sequence[float],
) -> List[Dict[str, object]]:
    """在验证集上扫描阈值，用于选择 if_threshold；不得在测试集上选阈值。"""
    return [anomaly_metrics(is_anomaly_true, anomaly_score, t) for t in thresholds]
