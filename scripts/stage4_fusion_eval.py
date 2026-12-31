"""阶段 4 入口：加载阶段 2/3 模型，在真实测试集上评估结构化融合规则矩阵。

用法（工程根目录下）：
    python scripts/stage4_fusion_eval.py

依赖：models/xgb_bundle.joblib、models/if_bundle.joblib、data/processed/split_indices.npz
产物：data/processed/stage4_fusion_report.json
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import CANONICAL_LABELS  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.data.preprocess import dump_json  # noqa: E402
from nids.fusion.rules import (  # noqa: E402
    coverage_check,
    default_rules,
    evaluate_batch,
    reachability_check,
    validate_rules,
)
from nids.models.iforest import ecdf_score, load_bundle as load_if_bundle  # noqa: E402
from nids.models.xgb import load_bundle as load_xgb_bundle  # noqa: E402


def _rates(part_mask: np.ndarray, risk: np.ndarray) -> dict:
    total = int(part_mask.sum())
    out = {"total": total}
    for lv in ("low", "medium", "high"):
        cnt = int((part_mask & (risk == lv)).sum())
        out[lv] = cnt
        out[f"{lv}_rate"] = cnt / total if total else None
    return out


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 4：融合规则在测试集评估")
    parser.add_argument("--raw", default=cfg["paths"]["raw_data"])
    args = parser.parse_args()
    processed = resolve_path(cfg["paths"]["processed_data"])
    models = resolve_path(cfg["paths"]["models"])

    print("[1/4] 读取测试集与阶段 2/3 模型 ...", flush=True)
    raw_df, _ = load_raw_dataset(resolve_path(args.raw))
    df = labels_and_ids(raw_df)
    del raw_df
    splits = np.load(processed / "split_indices.npz")
    test_df = df.iloc[splits["test"]]
    y_true = (test_df["canonical_label"] != "BENIGN").to_numpy()

    xgb_bundle = load_xgb_bundle(models / "xgb_bundle.joblib")
    if_bundle = load_if_bundle(models / "if_bundle.joblib")

    print("[2/4] 生成两模型测试集输出（XGB 概率 + IF 校准异常度）...", flush=True)
    t0 = time.perf_counter()
    xgb_prep = xgb_bundle["preprocessor"]
    x_test_xgb = xgb_prep.transform(test_df).to_numpy(dtype=np.float32)
    proba = xgb_bundle["model"].predict_proba(x_test_xgb)
    labels = np.array(CANONICAL_LABELS, dtype=object)
    class_ids = xgb_bundle["model"].classes_.astype(int)
    class_names = labels[class_ids]
    pred_idx = np.argmax(proba, axis=1)
    xgb_canonical = class_names[pred_idx]
    xgb_confidence = proba[np.arange(len(proba)), pred_idx].astype(float)

    if_prep = if_bundle["preprocessor"]
    if_raw = if_bundle["model"].decision_function(
        if_prep.transform(test_df).to_numpy(dtype=np.float64)
    )
    if_anomaly_score = ecdf_score(if_bundle["ref_sorted"], -if_raw)
    if_threshold = float(if_bundle["if_threshold"])
    print(f"      耗时 {time.perf_counter() - t0:.1f}s", flush=True)

    # 单模型基线（all-15-class 标签用于 XGB 单独评估）
    xgb_attack = xgb_canonical != "BENIGN"
    if_anomaly = if_anomaly_score >= if_threshold

    print("[3/4] 应用融合规则矩阵 ...", flush=True)
    rules = default_rules()
    rule_errors = validate_rules(rules, CANONICAL_LABELS)
    if rule_errors:
        raise ValueError(f"默认规则非法：{rule_errors}")
    coverage = coverage_check(rules, CANONICAL_LABELS)
    reachability = reachability_check(rules, CANONICAL_LABELS)
    fused = evaluate_batch(rules, xgb_canonical, xgb_confidence, if_anomaly_score, if_threshold)
    risk = fused["risk_level"]
    hit_rule = fused["hit_rule"]

    def alert_metrics(pred_attack: np.ndarray) -> dict:
        tp = int((pred_attack & y_true).sum())
        fp = int((pred_attack & ~y_true).sum())
        fn = int((~pred_attack & y_true).sum())
        tn = int((~pred_attack & ~y_true).sum())
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        fpr = fp / (fp + tn) if fp + tn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        return {
            "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": prec, "recall": rec, "f1": f1, "fpr": fpr,
            "alert_count": int(pred_attack.sum()),
        }

    rule_hit_counts = {
        str(r.rule_id): {"name": r.name, "risk": r.risk_level, "count": int((hit_rule == r.rule_id).sum())}
        for r in sorted(rules, key=lambda x: x.priority)
    }

    print("[4/4] 写阶段 4 报告 ...", flush=True)
    report = {
        "rules": [
            {
                "rule_id": r.rule_id, "name": r.name, "priority": r.priority,
                "xgb_decision": r.xgb_decision, "if_decision": r.if_decision,
                "min_xgb_confidence": r.min_xgb_confidence,
                "min_if_anomaly_score": r.min_if_anomaly_score,
                "attack_classes": r.attack_classes, "risk_level": r.risk_level, "enabled": r.enabled,
            }
            for r in sorted(rules, key=lambda x: x.priority)
        ],
        "rule_errors": rule_errors,
        "coverage": coverage,
        "reachability": reachability,
        "if_threshold": if_threshold,
        "test_rows": int(len(test_df)),
        "true_attack_rows": int(y_true.sum()),
        "true_benign_rows": int((~y_true).sum()),
        "risk_by_truth": {
            "attack": _rates(y_true, risk),
            "benign": _rates(~y_true, risk),
        },
        "risk_alert_metrics": {
            "high_only": alert_metrics(risk == "high"),
            "medium_or_high": alert_metrics(risk != "low"),
        },
        "single_model_alert_metrics": {
            "xgb_attack": alert_metrics(xgb_attack),
            "if_anomaly": alert_metrics(if_anomaly),
        },
        "rule_hit_counts": rule_hit_counts,
        "note": (
            "真实 CICIDS2017 测试集结果；阈值使用待验证的初始配置，未用测试集调参；"
            "融合按结构化规则矩阵输出 low/medium/high，不做加权求和。"
        ),
    }
    report_path = processed / "stage4_fusion_report.json"
    dump_json(report, report_path)
    print("完成。", flush=True)
    print(f"      报告: {report_path}")
    for k in ("xgb_attack", "if_anomaly"):
        m = report["single_model_alert_metrics"][k]
        print(f"      {k}: P={m['precision']:.4f} R={m['recall']:.4f} FPR={m['fpr']:.4f} alerts={m['alert_count']}")
    for k in ("high_only", "medium_or_high"):
        m = report["risk_alert_metrics"][k]
        print(f"      fusion {k}: P={m['precision']:.4f} R={m['recall']:.4f} FPR={m['fpr']:.4f} alerts={m['alert_count']}")
    for k, v in report["risk_by_truth"]["attack"].items():
        print(f"      attack {k}: {v}")
    for k, v in report["risk_by_truth"]["benign"].items():
        print(f"      benign {k}: {v}")
    print(f"      rule_hit_counts={ {k: v['count'] for k, v in rule_hit_counts.items()} }")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
