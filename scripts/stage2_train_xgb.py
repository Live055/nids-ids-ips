"""阶段 2 入口：在真实 CICIDS2017 上训练 XGBoost 15 类分类器。

用法（工程根目录下）：
    python scripts/stage2_train_xgb.py

依赖阶段 1 产物：models/preprocessor.joblib、data/processed/split_indices.npz
产物：models/xgb_bundle.joblib、data/processed/stage2_xgb_report.json
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import CANONICAL_LABELS  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.data.preprocess import dump_json, load_artifacts  # noqa: E402
from nids.models.xgb import save_bundle, train_xgb  # noqa: E402


def _summary(m: dict) -> dict:
    per_class = {
        CANONICAL_LABELS[int(k)]: {
            "precision": v["precision"],
            "recall": v["recall"],
            "f1": v["f1"],
            "fpr": v["fpr"],
            "support": v["support"],
        }
        for k, v in m["per_class"].items()
    }
    return {
        "accuracy": m["accuracy"],
        "macro": m["macro"],
        "weighted": m["weighted"],
        "micro": m["micro"],
        "per_class": per_class,
        "total": m["total"],
    }


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 2：XGBoost 15 类训练")
    parser.add_argument("--raw", default=cfg["paths"]["raw_data"])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=300)
    parser.add_argument("--max-depth", type=int, default=6)
    parser.add_argument("--learning-rate", type=float, default=0.1)
    parser.add_argument("--early-stopping-rounds", type=int, default=30)
    parser.add_argument("--n-jobs", type=int, default=8)
    args = parser.parse_args()

    processed = resolve_path(cfg["paths"]["processed_data"])
    prep_artifacts = resolve_path(cfg["paths"]["models"]) / "preprocessor.joblib"

    print("[1/4] 读取原始数据与阶段 1 切分/预处理器 ...", flush=True)
    raw_df, _ = load_raw_dataset(resolve_path(args.raw))
    df = labels_and_ids(raw_df)
    del raw_df
    splits = np.load(processed / "split_indices.npz")
    train_df = df.iloc[splits["train"]]
    val_df = df.iloc[splits["validation"]]
    test_df = df.iloc[splits["test"]]
    prep = load_artifacts(prep_artifacts)["preprocessor"]
    print(f"      train={len(train_df)} val={len(val_df)} test={len(test_df)}", flush=True)

    print("[2/4] 训练 XGBoost（hist, multi:softprob）...", flush=True)
    t0 = time.perf_counter()
    bundle = train_xgb(
        train_df,
        val_df,
        test_df,
        prep,
        n_estimators=args.n_estimators,
        max_depth=args.max_depth,
        learning_rate=args.learning_rate,
        early_stopping_rounds=args.early_stopping_rounds,
        random_state=args.seed,
        n_jobs=args.n_jobs,
    )
    train_seconds = time.perf_counter() - t0
    print(f"      训练+评估耗时 {train_seconds:.1f}s，best_iteration={bundle['metrics']['best_iteration']}", flush=True)

    print("[3/4] 保存模型产物 ...", flush=True)
    bundle_path = resolve_path(cfg["paths"]["models"]) / "xgb_bundle.joblib"
    save_bundle(bundle, bundle_path)

    print("[4/4] 写阶段 2 报告 ...", flush=True)
    m = bundle["metrics"]
    report = {
        "seed": args.seed,
        "params": {
            "n_estimators": args.n_estimators,
            "max_depth": args.max_depth,
            "learning_rate": args.learning_rate,
            "early_stopping_rounds": args.early_stopping_rounds,
            "subsample": 0.8,
            "colsample_bytree": 0.8,
            "reg_lambda": 1.0,
            "tree_method": "hist",
            "objective": "multi:softprob",
            "n_jobs": args.n_jobs,
        },
        "best_iteration": m["best_iteration"],
        "train_rows": m["train_rows"],
        "val_rows": m["val_rows"],
        "test_rows": m["test_rows"],
        "sample_weight_used": m["sample_weight_used"],
        "eval_set_resampled": m["eval_set_resampled"],
        "train_seconds": train_seconds,
        "validation": _summary(m["validation"]),
        "test": _summary(m["test"]),
        "confusion_matrix_label_order": CANONICAL_LABELS,
        "confusion_matrix_test": m["test"]["confusion_matrix"],
        "versions": bundle["versions"],
        "note": "真实 CICIDS2017 全量运行结果；验证集用于早停，测试集只做最终评估。",
    }
    report_path = processed / "stage2_xgb_report.json"
    dump_json(report, report_path)

    print("完成。")
    print(f"      模型: {bundle_path}")
    print(f"      报告: {report_path}")
    print(f"      val  accuracy={m['validation']['accuracy']:.4f} macro-F1={m['validation']['macro']['f1']:.4f}")
    print(f"      test accuracy={m['test']['accuracy']:.4f} macro-F1={m['test']['macro']['f1']:.4f} weighted-F1={m['test']['weighted']['f1']:.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
