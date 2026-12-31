"""实验：类别权重方案对比（加权 / 不加权 / 权重封顶 100）。

用法：python scripts/exp_weight_compare.py --variant weighted|unweighted|capped
真实 CICIDS2017 数据；与主模型相同的切分与预处理，固定 n_estimators=200、early_stopping=20。
输出 data/processed/exp_weight_<variant>.json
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
from nids.data.preprocess import compute_sample_weight, load_artifacts  # noqa: E402
from nids.models.metrics import multiclass_report  # noqa: E402
from nids.models.xgb import build_model  # noqa: E402

WATCH = ["BENIGN", "WEB_ATTACK_BRUTE_FORCE", "WEB_ATTACK_XSS", "BOT", "INFILTRATION", "HEARTBLEED"]


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser()
    parser.add_argument("--variant", choices=["weighted", "unweighted", "capped"], required=True)
    parser.add_argument("--n-estimators", type=int, default=200)
    parser.add_argument("--n-jobs", type=int, default=4)
    args = parser.parse_args()
    processed = resolve_path(cfg["paths"]["processed_data"])

    raw_df, _ = load_raw_dataset(resolve_path(cfg["paths"]["raw_data"]))
    df = labels_and_ids(raw_df)
    del raw_df
    splits = np.load(processed / "split_indices.npz")
    train_df = df.iloc[splits["train"]]
    val_df = df.iloc[splits["validation"]]
    test_df = df.iloc[splits["test"]]
    prep = load_artifacts(resolve_path(cfg["paths"]["models"]) / "preprocessor.joblib")["preprocessor"]

    x_train = prep.transform(train_df).to_numpy(dtype=np.float32)
    x_val = prep.transform(val_df).to_numpy(dtype=np.float32)
    x_test = prep.transform(test_df).to_numpy(dtype=np.float32)
    y_train = train_df["label_id"].to_numpy()
    y_val = val_df["label_id"].to_numpy()
    y_test = test_df["label_id"].to_numpy()

    base_w = compute_sample_weight(train_df)
    if args.variant == "unweighted":
        sw = np.ones_like(base_w)
        w_stats = {"min": 1.0, "max": 1.0, "note": "no sample_weight (uniform)"}
    elif args.variant == "capped":
        sw = np.minimum(base_w, 100.0)
        w_stats = {"min": float(sw.min()), "max": float(sw.max()), "cap": 100.0,
                   "clipped_samples": int((base_w > 100.0).sum())}
    else:
        sw = base_w
        w_stats = {"min": float(sw.min()), "max": float(sw.max())}

    model = build_model(
        n_estimators=args.n_estimators, max_depth=6, learning_rate=0.1,
        early_stopping_rounds=20, random_state=42, n_jobs=args.n_jobs,
    )
    t0 = time.perf_counter()
    model.fit(x_train, y_train, sample_weight=sw, eval_set=[(x_val, y_val)], verbose=False)
    seconds = time.perf_counter() - t0
    labels = list(range(len(CANONICAL_LABELS)))
    val_report = multiclass_report(y_val, model.predict(x_val), labels)
    test_report = multiclass_report(y_test, model.predict(x_test), labels)

    def summarize(rep: dict) -> dict:
        return {
            "accuracy": rep["accuracy"],
            "macro": rep["macro"],
            "weighted": rep["weighted"],
            "watch_per_class": {
                CANONICAL_LABELS[int(k)]: {
                    "precision": v["precision"], "recall": v["recall"],
                    "f1": v["f1"], "support": v["support"],
                }
                for k, v in rep["per_class"].items()
                if CANONICAL_LABELS[int(k)] in WATCH
            },
        }

    result = {
        "variant": args.variant,
        "params": {"n_estimators": args.n_estimators, "early_stopping_rounds": 20,
                   "max_depth": 6, "learning_rate": 0.1},
        "best_iteration": int(getattr(model, "best_iteration", -1)),
        "train_seconds": seconds,
        "weight_stats": w_stats,
        "validation": summarize(val_report),
        "test": summarize(test_report),
        "note": "真实 CICIDS2017 同一切分；比较权重策略相对效果，不替代主模型产物。",
    }
    out = processed / f"exp_weight_{args.variant}.json"
    out.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({"variant": args.variant, "best_iteration": result["best_iteration"],
                      "test_accuracy": test_report["accuracy"],
                      "test_macro_f1": test_report["macro"]["f1"],
                      "seconds": round(seconds, 1)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
