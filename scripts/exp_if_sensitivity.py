"""实验：Isolation Forest 参数敏感性（n_estimators / contamination）。

真实 CICIDS2017 同一切分；只训练集 BENIGN → fit/normal_cal，验证集选阈值，测试集评估。
输出 data/processed/exp_if_sensitivity_report.json
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.models.iforest import train_if  # noqa: E402


def _summary(bundle: dict) -> dict:
    m = bundle["metrics"]
    return {
        "threshold": bundle["if_threshold"],
        "validation": {k: m["validation"][k] for k in
                       ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "alert_count")},
        "test": {k: m["test"][k] for k in
                 ("precision", "recall", "f1", "fpr", "roc_auc", "pr_auc", "alert_count")},
        "deployment_gate": m["deployment_gate"],
    }


def main() -> int:
    cfg = load_config()
    processed = resolve_path(cfg["paths"]["processed_data"])
    raw_df, _ = load_raw_dataset(resolve_path(cfg["paths"]["raw_data"]))
    df = labels_and_ids(raw_df)
    del raw_df
    splits = np.load(processed / "split_indices.npz")
    train_df = df.iloc[splits["train"]]
    val_df = df.iloc[splits["validation"]]
    test_df = df.iloc[splits["test"]]

    results = {"n_estimators": [], "contamination": []}
    for n_est in (50, 100, 200, 400):
        t0 = time.perf_counter()
        bundle = train_if(
            train_df, val_df, test_df, seed=42, n_estimators=n_est,
            contamination="auto", random_state=42, n_jobs=8,
        )
        item = {"n_estimators": n_est, "seconds": time.perf_counter() - t0, **_summary(bundle)}
        results["n_estimators"].append(item)
        print(f"n_estimators={n_est}: test recall={item['test']['recall']:.4f} "
              f"fpr={item['test']['fpr']:.4f} roc={item['test']['roc_auc']:.4f} "
              f"threshold={item['threshold']} ({item['seconds']:.1f}s)", flush=True)

    for cont in ("auto", 0.01, 0.05, 0.1):
        t0 = time.perf_counter()
        bundle = train_if(
            train_df, val_df, test_df, seed=42, n_estimators=100,
            contamination=cont, random_state=42, n_jobs=8,
        )
        item = {"contamination": cont, "seconds": time.perf_counter() - t0, **_summary(bundle)}
        results["contamination"].append(item)
        print(f"contamination={cont}: test recall={item['test']['recall']:.4f} "
              f"fpr={item['test']['fpr']:.4f} roc={item['test']['roc_auc']:.4f} "
              f"threshold={item['threshold']} ({item['seconds']:.1f}s)", flush=True)

    report = {
        "params_note": "n_estimators 扫描时 contamination=auto；contamination 扫描时 n_estimators=100；其余参数固定 seed=42。",
        "results": results,
        "note": "项目使用 ECDF 校准后的异常度与验证集阈值，不直接使用 contamination 的 predict 切点。",
    }
    out = processed / "exp_if_sensitivity_report.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("完成：", out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
