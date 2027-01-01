"""阶段 0：数据画像（只诊断、不修改数据）。

输入：data/raw/ 下的 CICIDS2017 MachineLearningCSV 原始 CSV。
输出：画像报告 JSON（默认 data/processed/profile_report.json）。

约束（来自缺陷登记册与任务 02/16）：
- 只读不改：不删除行、不填补缺失、不裁剪数值；
- 列名去首尾空格，但保留原始物理列数校验（应为 79 列，含重复表头改名列 `xxx.1`）；
- 标签按冻结映射核对，未登记的原始标签单独列出（不静默归并）；
- 非数值字符串单独计数（D-23：不得把脏数据当作缺失值）；
- 重复组键只用 24 个数值特征（D-22），不含标签。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import numpy as np
import pandas as pd

from nids.contracts import (
    EXPECTED_PHYSICAL_COLUMN_COUNT,
    FEATURE_SCHEMA,
    FEATURE_SCHEMA_VERSION,
    RAW_LABEL_ENCODING_ALIASES,
    LABEL_MAP_VERSION,
    RAW_TO_CANONICAL,
    resolve_raw_label,
)

# 视为“缺失记号”的字符串（小写比较）
_MISSING_TOKENS = {"", "nan", "na", "null", "none"}


def _header_report(columns: List[str]) -> Dict[str, object]:
    """列名规范化后的物理表头检查。"""
    normalized = [str(c).strip() for c in columns]
    missing_features = [c for c in FEATURE_SCHEMA if c not in normalized]
    auto_renamed = [c for c in normalized if c.endswith(".1")]
    return {
        "normalized_columns": normalized,
        "physical_column_count": len(normalized),
        "expected_physical_column_count": EXPECTED_PHYSICAL_COLUMN_COUNT,
        "physical_count_matches": len(normalized) == EXPECTED_PHYSICAL_COLUMN_COUNT,
        "pandas_auto_renamed_columns": auto_renamed,
        "label_column_present": "Label" in normalized,
        "missing_feature_columns": missing_features,
    }


def profile_csv(path: Path, chunksize: int = 200000) -> Dict[str, object]:
    """对单个 CSV 做分块画像（省内存）。返回报告字典，不写文件、不改数据。"""
    path = Path(path)
    header = pd.read_csv(path, nrows=0, encoding="utf-8-sig")
    hrep = _header_report(list(header.columns))
    if hrep["missing_feature_columns"] or not hrep["label_column_present"]:
        raise ValueError(
            f"{path.name} 缺少必需列：特征缺失={hrep['missing_feature_columns']}，"
            f"Label 存在={hrep['label_column_present']}"
        )

    rows = 0
    nan_counts = {c: 0 for c in FEATURE_SCHEMA}
    inf_counts = {c: 0 for c in FEATURE_SCHEMA}
    non_numeric_counts = {c: 0 for c in FEATURE_SCHEMA}
    non_numeric_examples: Dict[str, List[str]] = {c: [] for c in FEATURE_SCHEMA}
    zero_duration_rows = 0
    label_counts: Dict[str, int] = {}
    unknown_labels: Dict[str, int] = {}
    repaired_labels: Dict[str, int] = {}
    hash_chunks: List[np.ndarray] = []

    # 原始表头带前导空格，usecols 必须用未清洗的原始列名
    orig_to_stripped = {str(c): str(c).strip() for c in header.columns}
    stripped_to_orig = {}
    for orig, stripped in orig_to_stripped.items():
        stripped_to_orig.setdefault(stripped, orig)
    usecols_orig = [stripped_to_orig[c] for c in FEATURE_SCHEMA + ["Label"]]

    reader = pd.read_csv(
        path,
        usecols=usecols_orig,
        dtype=str,
        keep_default_na=False,
        chunksize=chunksize,
        encoding="utf-8-sig",
    )
    reader = (chunk.rename(columns=orig_to_stripped) for chunk in reader)
    for chunk in reader:
        chunk.columns = [str(c).strip() for c in chunk.columns]
        rows += len(chunk)

        # 标签统计（已知编码乱码按 RAW_LABEL_ENCODING_ALIASES 归正并单独计数，不静默处理）
        raw_labels = chunk["Label"].astype(str)
        for lab, cnt in raw_labels.value_counts().items():
            resolved = resolve_raw_label(lab)
            if resolved in RAW_TO_CANONICAL:
                label_counts[resolved] = label_counts.get(resolved, 0) + int(cnt)
                if resolved != lab:
                    repaired_labels[lab] = repaired_labels.get(lab, 0) + int(cnt)
            else:
                unknown_labels[lab] = unknown_labels.get(lab, 0) + int(cnt)

        # 逐列数值诊断
        numeric_cols = {}
        for col in FEATURE_SCHEMA:
            s = chunk[col].astype(str)
            low = s.str.strip().str.lower()
            is_missing_token = low.isin(_MISSING_TOKENS) | s.str.strip().eq("inf") | s.str.strip().eq("-inf") | s.str.strip().eq("infinity") | s.str.strip().eq("-infinity")
            coerced = pd.to_numeric(s.str.strip(), errors="coerce")
            is_inf = np.isinf(coerced.to_numpy(dtype=float))
            # 转换失败且不是缺失记号 → 非数值字符串（脏数据，D-23）
            conv_fail = coerced.isna().to_numpy() & (~is_missing_token.to_numpy())
            nan_like = coerced.isna().to_numpy() & is_missing_token.to_numpy()
            inf_counts[col] += int(is_inf.sum())
            nan_counts[col] += int(nan_like.sum())
            non_numeric_counts[col] += int(conv_fail.sum())
            if conv_fail.any() and len(non_numeric_examples[col]) < 5:
                vals = s[conv_fail].unique().tolist()[:5]
                non_numeric_examples[col].extend(v for v in vals if v not in non_numeric_examples[col])
            numeric_cols[col] = coerced.astype(float)

        feat_df = pd.DataFrame(numeric_cols)
        zero_duration_rows += int((feat_df["Flow Duration"] == 0).sum())

        # 重复组键：只用 24 个数值特征（D-22），不掺标签
        h = pd.util.hash_pandas_object(feat_df, index=False).to_numpy(dtype=np.uint64)
        hash_chunks.append(h)

    # 全局重复统计
    if hash_chunks:
        all_hashes = np.concatenate(hash_chunks)
        _, counts = np.unique(all_hashes, return_counts=True)
        dup_groups = int((counts > 1).sum())
        extra_dup_rows = int((counts[counts > 1] - 1).sum())
    else:
        dup_groups, extra_dup_rows = 0, 0

    return {
        "file": path.name,
        "rows": rows,
        "header": {k: v for k, v in hrep.items() if k != "normalized_columns"},
        "nan_counts": nan_counts,
        "inf_counts": inf_counts,
        "non_numeric_counts": non_numeric_counts,
        "non_numeric_examples": {k: v for k, v in non_numeric_examples.items() if v},
        "zero_duration_rows": zero_duration_rows,
        "label_counts": label_counts,
        "unknown_labels": unknown_labels,
        "encoding_repaired_labels": repaired_labels,
        "duplicate_groups": dup_groups,
        "duplicate_extra_rows": extra_dup_rows,
    }


def _display_raw_dir(raw_dir: Path) -> str:
    """报告只记录相对路径或目录名，避免把本机绝对路径写进可提交的 JSON。"""
    root = Path(__file__).resolve().parents[3]
    try:
        return raw_dir.resolve().relative_to(root).as_posix()
    except ValueError:
        return raw_dir.name


def profile_directory(raw_dir: Path, chunksize: int = 200000) -> Dict[str, object]:
    """对目录下所有 CSV 做画像，汇总为一份报告。"""
    raw_dir = Path(raw_dir)
    # 支持官方解压后的子目录布局（MachineLearningCVE/*.csv）与平铺布局
    files = sorted(raw_dir.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"{raw_dir} 下没有 CSV 文件（请先下载 CICIDS2017 放到 data/raw/）")

    per_file = []
    total_rows = 0
    merged_labels: Dict[str, int] = {}
    merged_unknown: Dict[str, int] = {}
    for f in files:
        rep = profile_csv(f, chunksize=chunksize)
        per_file.append(rep)
        total_rows += rep["rows"]
        for k, v in rep["label_counts"].items():
            merged_labels[k] = merged_labels.get(k, 0) + v
        for k, v in rep["unknown_labels"].items():
            merged_unknown[k] = merged_unknown.get(k, 0) + v

    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "label_map_version": LABEL_MAP_VERSION,
        "raw_dir": _display_raw_dir(raw_dir),
        "file_count": len(files),
        "total_rows": total_rows,
        "label_counts_total": merged_labels,
        "missing_registered_labels": sorted(set(RAW_TO_CANONICAL) - set(merged_labels)),
        "unknown_labels_total": merged_unknown,
        "files": per_file,
    }


def save_report(report: Dict[str, object], out_path: Path) -> None:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
