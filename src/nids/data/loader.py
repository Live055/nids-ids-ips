"""阶段 1：从 data/raw 读取 CICIDS2017 MachineLearningCSV 原始 CSV。

规则（对应缺陷登记册）：
- 只读不改：不删行、不填补、不裁剪；
- 列名去首尾空格；物理列数必须为 79，缺特征列/Label 直接失败；
- 原始标签通过冻结映射核对，已知 U+FFFD 编码乱码按契约别名归正并统计；
- 特征值严格类型校验（D-23）：非数值字符串直接报错，不当作缺失。
- 每个文件记录 source_file（保留原始文件名），供跨文件/跨天切分使用。
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd

from nids.contracts import (
    CANONICAL_TO_ID,
    EXPECTED_PHYSICAL_COLUMN_COUNT,
    FEATURE_SCHEMA,
    RAW_LABEL_ENCODING_ALIASES,
    RAW_TO_CANONICAL,
    resolve_raw_label,
)


def _orig_to_stripped(columns: List[str]) -> Tuple[Dict[str, str], Dict[str, str]]:
    """返回 (原始名→去空格名, 去空格名→原始名)。去空格名重名时取第一个。"""
    orig_to_stripped = {str(c): str(c).strip() for c in columns}
    stripped_to_orig: Dict[str, str] = {}
    for orig, stripped in orig_to_stripped.items():
        stripped_to_orig.setdefault(stripped, orig)
    return orig_to_stripped, stripped_to_orig


def validate_feature_values(df: pd.DataFrame) -> pd.DataFrame:
    """严格类型校验：只解析类型，不学习任何统计量；非数值字符串直接失败。"""
    missing = [c for c in FEATURE_SCHEMA if c not in df.columns]
    if missing:
        raise ValueError(f"缺少 FeatureSchema 列：{missing}")
    raw = df[FEATURE_SCHEMA]
    numeric = raw.apply(pd.to_numeric, errors="coerce")
    invalid = numeric.isna() & raw.notna()
    if invalid.any().any():
        locations = np.argwhere(invalid.to_numpy())[:10].tolist()
        examples = [
            {"row": str(raw.index[r]), "column": FEATURE_SCHEMA[c], "value": str(raw.iloc[r, c])}
            for r, c in locations
        ]
        raise ValueError(f"存在无法解析的非数值特征，不得静默填充：{examples}")
    return numeric


def load_raw_csv(path: Path) -> Tuple[pd.DataFrame, Dict[str, object]]:
    """读取单个原始 CSV，返回 (24 特征 + Label + source_file, 元信息)。"""
    path = Path(path)
    header = pd.read_csv(path, nrows=0, encoding="utf-8-sig")
    orig_to_stripped, stripped_to_orig = _orig_to_stripped(list(header.columns))
    stripped_cols = [str(c).strip() for c in header.columns]

    if len(stripped_cols) != EXPECTED_PHYSICAL_COLUMN_COUNT:
        raise ValueError(
            f"{path.name}: 物理列数 {len(stripped_cols)} != 期望 {EXPECTED_PHYSICAL_COLUMN_COUNT}"
        )
    missing = [c for c in FEATURE_SCHEMA if c not in stripped_to_orig]
    if missing or "Label" not in stripped_to_orig:
        raise ValueError(f"{path.name}: 缺列 features={missing} label_present={'Label' in stripped_to_orig}")

    usecols_orig = [stripped_to_orig[c] for c in FEATURE_SCHEMA + ["Label"]]
    df = pd.read_csv(path, usecols=usecols_orig, encoding="utf-8-sig")
    df = df.rename(columns=orig_to_stripped)

    # 标签核对（已知乱码别名归正并计数）
    raw_label = df["Label"].astype(str)
    repaired: Dict[str, int] = {}
    resolved = raw_label.map(resolve_raw_label)
    for lab, cnt in raw_label.value_counts().items():
        if resolve_raw_label(lab) != lab:
            repaired[lab] = int(cnt)
    unknown = sorted(set(resolved[~resolved.isin(RAW_TO_CANONICAL)]))
    if unknown:
        raise ValueError(f"{path.name}: 出现未登记的原始标签：{unknown}")

    numeric = validate_feature_values(df)
    out = numeric.reset_index(drop=True)
    out["Label"] = resolved.reset_index(drop=True)
    out["source_file"] = path.name

    meta = {
        "file": path.name,
        "rows": int(len(out)),
        "encoding_repaired_labels": repaired,
    }
    return out, meta


def load_raw_dataset(raw_dir: Path) -> Tuple[pd.DataFrame, List[Dict[str, object]]]:
    """按文件名排序读取目录下全部 CSV（支持官方解压出的子目录）。"""
    raw_dir = Path(raw_dir)
    files = sorted(raw_dir.rglob("*.csv"))
    if not files:
        raise FileNotFoundError(f"{raw_dir} 下没有 CSV 文件")
    frames = []
    metas = []
    for f in files:
        df, meta = load_raw_csv(f)
        frames.append(df)
        metas.append(meta)
    merged = pd.concat(frames, ignore_index=True)
    return merged, metas


def labels_and_ids(df: pd.DataFrame) -> pd.DataFrame:
    """添加 raw_label / canonical_label / label_id 三列（不修改特征列）。"""
    out = df.copy()
    out["raw_label"] = out["Label"].astype(str)
    out["canonical_label"] = out["raw_label"].map(RAW_TO_CANONICAL)
    unknown = sorted(set(out.loc[out["canonical_label"].isna(), "raw_label"]))
    if unknown:
        raise ValueError(f"出现未登记的原始标签，必须先更新映射与版本：{unknown}")
    out["label_id"] = out["canonical_label"].map(CANONICAL_TO_ID).astype(int)
    return out
