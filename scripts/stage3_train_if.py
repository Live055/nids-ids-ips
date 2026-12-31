"""阶段 3 入口：在真实 CICIDS2017 上训练 Isolation Forest（仅正常流量）。

用法（工程根目录下）：
    python scripts/stage3_train_if.py

依赖阶段 1 产物：data/processed/split_indices.npz
产物：models/if_bundle.joblib、data/processed/stage3_if_report.json
"""

from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.data.preprocess import dump_json  # noqa: E402
from nids.models.iforest import save_bundle, train_if  # noqa: E402


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 3：Isolation Forest 训练与校准")
    parser.add_argument("--raw", default=cfg["paths"]["raw_data"])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--contamination", default="auto")
    parser.add_argument("--n-jobs", type=int, default=16)
    parser.add_argument("--max-fpr", type=float, default=0.01)
    parser.add_argument("--min-recall", type=float, default=0.05)
    args = parser.parse_args()

    processed = resolve_path(cfg["paths"]["processed_data"])

    print("[1/4] 读取原始数据和阶段 1 切分 ...", flush=True)
    raw_df, _ = load_raw_dataset(resolve_path(args.raw))
    df = labels_and_ids(raw_df)
    del raw_df
    splits = np.load(processed / "split_indices.npz")
    train_df = df.iloc[splits["train"]]
    val_df = df.iloc[splits["validation"]]
    test_df = df.iloc[splits["test"]]
    n_benign_train = int((train_df["canonical_label"] == "BENIGN").sum())
    print(
        f"      train={len(train_df)} (BENIGN={n_benign_train}) val={len(val_df)} test={len(test_df)}",
        flush=True,
    )

    print("[2/4] 训练 Isolation Forest（仅训练集 BENIGN → fit / normal_cal）...", flush=True)
    t0 = time.perf_counter()
    contamination: float | str = args.contamination
    try:
        contamination = float(contamination)
    except (TypeError, ValueError):
        pass
    bundle = train_if(
        train_df,
        val_df,
        test_df,
        max_fpr=args.max_fpr,
        min_recall=args.min_recall,
        seed=args.seed,
        n_estimators=args.n_estimators,
        contamination=contamination,
        random_state=args.seed,
        n_jobs=args.n_jobs,
    )
    train_seconds = time.perf_counter() - t0
    m = bundle["metrics"]
    print(f"      耗时 {train_seconds:.1f}s，阈值={bundle['if_threshold']}", flush=True)
    print(f"      门禁: {m['deployment_gate']}", flush=True)

    print("[3/4] 保存模型产物 ...", flush=True)
    bundle_path = resolve_path(cfg["paths"]["models"]) / "if_bundle.joblib"
    save_bundle(bundle, bundle_path)

    print("[4/4] 写阶段 3 报告 ...", flush=True)
    report = {
        "seed": args.seed,
        "params": {
            "n_estimators": args.n_estimators,
            "contamination": args.contamination,
            "max_fpr": args.max_fpr,
            "min_recall": args.min_recall,
            "n_jobs": args.n_jobs,
        },
        "if_threshold": bundle["if_threshold"],
        "threshold_selection": m["threshold_selection"],
        "deployment_gate": m["deployment_gate"],
        "fit_rows": m["fit_rows"],
        "normal_cal_rows": m["normal_cal_rows"],
        "preprocessor_fit_rows": m["preprocessor_fit_rows"],
        "validation": m["validation"],
        "test": m["test"],
        "train_seconds": train_seconds,
        "versions": bundle["versions"],
        "note": (
            "真实 CICIDS2017 全量运行结果；IF 仅用训练集 BENIGN 训练与校准，"
            "阈值在验证集选定，测试集只做最终评估；if_anomaly_score 是正常参考分布上的经验分位数，"
            "不是攻击概率或 p 值。"
        ),
    }
    report_path = processed / "stage3_if_report.json"
    dump_json(report, report_path)

    print("完成。")
    print(f"      模型: {bundle_path}")
    print(f"      报告: {report_path}")
    print(f"      val  recall={m['validation']['recall']:.4f} fpr={m['validation']['fpr']:.4f} alert={m['validation']['alert_count']}")
    print(f"      test recall={m['test']['recall']:.4f} fpr={m['test']['fpr']:.4f} alert={m['test']['alert_count']}")
    print(f"      deployable={m['deployment_gate']['deployable']} reasons={m['deployment_gate']['reasons']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
