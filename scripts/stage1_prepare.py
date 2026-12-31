"""阶段 1 入口：数据加载 → 校验 → 防泄漏切分 → 仅训练集拟合预处理 → 保存产物。

用法（工程根目录下）：
    python scripts/stage1_prepare.py

产物：
    models/preprocessor.joblib        预处理产物（填充值 + scaler + 契约版本）
    data/processed/split_indices.npz  train/validation/test 行索引（可复现切分）
    data/processed/stage1_report.json 阶段 1 报告（各类 support、清洗统计）
"""

from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import numpy as np  # noqa: E402

from nids.config import load_config, resolve_path  # noqa: E402
from nids.contracts import CANONICAL_LABELS, FEATURE_SCHEMA  # noqa: E402
from nids.data.loader import labels_and_ids, load_raw_dataset  # noqa: E402
from nids.data.preprocess import (  # noqa: E402
    Preprocessor,
    compute_sample_weight,
    dump_json,
    save_artifacts,
)
from nids.data.split import label_conflicts, split_by_group  # noqa: E402


def _class_counts(df) -> dict:
    counts = df["canonical_label"].value_counts().to_dict()
    return {name: int(counts.get(name, 0)) for name in CANONICAL_LABELS}


def main() -> int:
    cfg = load_config()
    parser = argparse.ArgumentParser(description="阶段 1：加载 / 切分 / 仅训练集拟合预处理")
    parser.add_argument("--raw", default=cfg["paths"]["raw_data"])
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--artifacts",
        default=str(resolve_path(cfg["paths"]["models"]) / "preprocessor.joblib"),
    )
    parser.add_argument(
        "--processed",
        default=str(resolve_path(cfg["paths"]["processed_data"])),
    )
    args = parser.parse_args()
    processed = Path(args.processed)
    processed.mkdir(parents=True, exist_ok=True)

    print("[1/5] 读取原始 CSV ...")
    raw_df, file_metas = load_raw_dataset(resolve_path(args.raw))
    df = labels_and_ids(raw_df)
    print(f"      合并行数: {len(df)}，文件数: {len(file_metas)}")

    print("[2/5] 报告标签冲突（相同特征不同标签，只统计不修改）...")
    conflicts = label_conflicts(df)
    # 标签冲突组必须留在同一集合；按组切分天然满足。这里仅记录供论文讨论。
    print(f"      {conflicts}")

    print("[3/5] 按特征重复组 + 分层切分 train/validation/test ...")
    train_df, val_df, test_df = split_by_group(df, seed=args.seed)
    print(f"      train={len(train_df)} val={len(val_df)} test={len(test_df)}")

    # 保存切分索引（合并 DataFrame 的行位置）
    np.savez_compressed(
        processed / "split_indices.npz",
        train=train_df.index.to_numpy(dtype=np.int64),
        validation=val_df.index.to_numpy(dtype=np.int64),
        test=test_df.index.to_numpy(dtype=np.int64),
    )

    print("[4/5] 只在训练集拟合预处理（中位数填充 + 标准化）...")
    prep = Preprocessor().fit(train_df)
    # 仅验证/测试也走同一 transform；若产生非有限值会直接报错
    _ = prep.transform(val_df)
    _ = prep.transform(test_df)
    save_artifacts(prep, Path(args.artifacts))

    print("[5/5] 计算训练集 sample_weight 并写报告 ...")
    sw = compute_sample_weight(train_df)

    report = {
        "seed": args.seed,
        "versions": {
            "python": platform.python_version(),
            "pandas": __import__("pandas").__version__,
            "numpy": np.__version__,
            "scikit_learn": __import__("sklearn").__version__,
        },
        "features": list(FEATURE_SCHEMA),
        "files": file_metas,
        "label_conflicts": conflicts,
        "split_rows": {
            "train": int(len(train_df)),
            "validation": int(len(val_df)),
            "test": int(len(test_df)),
        },
        "class_counts": {
            "train": _class_counts(train_df),
            "validation": _class_counts(val_df),
            "test": _class_counts(test_df),
        },
        "preprocessor_fit_stats": prep.fit_stats,
        "sample_weight": {
            "min": float(sw.min()),
            "max": float(sw.max()),
            "computed_on": "train_only",
        },
    }
    dump_json(report, processed / "stage1_report.json")
    print(f"      预处理产物: {args.artifacts}")
    print(f"      阶段 1 报告: {processed / 'stage1_report.json'}")
    print("完成。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
