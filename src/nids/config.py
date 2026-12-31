"""集中配置加载：读取 config/default.json，路径相对工程根目录解析。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

# 工程根目录 = 本文件往上三级（src/nids/config.py → 工程根）
PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "default.json"


def load_config(path: Path | None = None) -> Dict[str, Any]:
    """读取 JSON 配置；不存在的路径值原样返回，由调用方拼接 PROJECT_ROOT。"""
    cfg_path = Path(path) if path else DEFAULT_CONFIG_PATH
    with open(cfg_path, "r", encoding="utf-8") as fp:
        return json.load(fp)


def resolve_path(rel: str) -> Path:
    """把配置里的相对路径解析为工程根目录下的绝对路径。"""
    p = Path(rel)
    return p if p.is_absolute() else PROJECT_ROOT / p
