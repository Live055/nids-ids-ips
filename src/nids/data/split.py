"""阶段 1：防泄漏切分（按特征重复组 + 分层）与按文件切分。"""

from __future__ import annotations

from typing import Dict, Sequence, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from nids.data.loader import validate_feature_values


def duplicate_group_keys(df: pd.DataFrame) -> pd.Series:
    """返回跨 DataFrame 可比较的 64 位分组键（只用 24 个数值特征，不含标签，D-22）。"""
    numeric = validate_feature_values(df)
    return pd.Series(
        pd.util.hash_pandas_object(numeric, index=False).to_numpy(),
        index=df.index,
        name="dup_group_key",
    )


def duplicate_groups(df: pd.DataFrame) -> pd.Series:
    """把重复组键编号为 0..k-1（同组特征相同，标签不参与分组）。"""
    codes, _ = pd.factorize(duplicate_group_keys(df))
    return pd.Series(codes, index=df.index, name="dup_group")


def label_conflicts(df: pd.DataFrame) -> Dict[str, int]:
    """报告同一特征向量对应多个标签的组数与行数（只统计，不修改数据）。"""
    groups = duplicate_groups(df)
    counts = df.groupby(groups, sort=False)["canonical_label"].nunique()
    conflict_ids = set(counts[counts > 1].index)
    mask = groups.isin(conflict_ids)
    return {"conflict_groups": len(conflict_ids), "conflict_rows": int(mask.sum())}


def _split_once(df: pd.DataFrame, test_size: float, seed: int) -> Tuple[pd.DataFrame, pd.DataFrame]:
    if not 0 < test_size < 1:
        raise ValueError("切分比例必须在 0~1 之间")
    n_splits = round(1 / test_size)
    if n_splits < 2 or not np.isclose(n_splits * test_size, 1):
        raise ValueError("当前实现要求 test_size 能写成 1/n，例如 0.2、0.25")
    groups = duplicate_groups(df)
    splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
    keep_idx, holdout_idx = next(splitter.split(df, y=df["label_id"].to_numpy(), groups=groups))
    return df.iloc[keep_idx].copy(), df.iloc[holdout_idx].copy()


def validate_split_disjoint(*parts: pd.DataFrame) -> None:
    """验证集合非空、来源行索引不重叠、特征重复组不跨集合。"""
    if any(part.empty for part in parts):
        raise ValueError("train/validation/test 任一侧为空")
    for i, left in enumerate(parts):
        for right in parts[i + 1:]:
            if set(left.index) & set(right.index):
                raise ValueError("切分后来源行索引发生重叠")
            if set(duplicate_group_keys(left)) & set(duplicate_group_keys(right)):
                raise ValueError("切分后相同特征重复组跨集合，存在泄漏")


def split_by_group(
    df: pd.DataFrame,
    test_size: float = 0.2,
    val_size: float = 0.2,
    seed: int = 42,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """按特征重复组做近似分层切分（默认 60/20/20）。

    StratifiedGroupKFold 只能近似分层；稀有类可能无法同时出现在三个集合，
    调用方必须报告各集合各类 support。
    """
    train_val, test = _split_once(df, test_size, seed)
    train, val = _split_once(train_val, val_size / (1 - test_size), seed)
    validate_split_disjoint(train, val, test)
    return train, val, test


def split_by_source_file(
    df: pd.DataFrame,
    train_files: Sequence[str],
    val_files: Sequence[str],
    test_files: Sequence[str],
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """按来源文件/采集日显式切分（跨天实验用）；文件集合不得重叠或遗漏。"""
    if "source_file" not in df.columns:
        raise ValueError("按文件切分需要保留 source_file 列")
    sets = [set(train_files), set(val_files), set(test_files)]
    if any(not files for files in sets):
        raise ValueError("train/validation/test 文件清单均不能为空")
    if sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2]:
        raise ValueError("train/validation/test 文件集合不得重叠")
    actual = set(df["source_file"].unique())
    assigned = set().union(*sets)
    if actual != assigned:
        raise ValueError(
            f"文件切分清单与数据不一致：missing={actual - assigned}, unknown={assigned - actual}"
        )
    parts = tuple(df[df["source_file"].isin(s)].copy() for s in sets)
    if any(part.empty for part in parts):
        raise ValueError("按文件切分后任一侧为空")
    return parts
