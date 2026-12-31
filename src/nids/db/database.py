"""SQLite 初始化与连接辅助。

表结构来源：任务 08 已验收 schema.sql（6 张表：detection_batch / detection /
defense_rule / whitelist / audit_log / fusion_rule）。
时间统一 UTC ISO-8601 秒级 'YYYY-MM-DDTHH:MM:SSZ'（与 schema CHECK 约束一致）。
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def utc_now() -> str:
    """当前 UTC 时间，格式严格匹配 schema 的 GLOB 约束。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def to_utc_str(dt: datetime) -> str:
    """把 datetime 转成 UTC ISO 字符串；天真的按 UTC 处理。"""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(value: str) -> datetime:
    """解析 'YYYY-MM-DDTHH:MM:SSZ'（也接受带时区 ISO）；失败抛 ValueError。"""
    if not isinstance(value, str):
        raise ValueError("时间必须是字符串")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def connect(db_path: Path | str) -> sqlite3.Connection:
    """打开连接并开启外键约束。

    check_same_thread=False：FastAPI 的同步依赖与同步端点可能运行在线程池的不同线程，
    每个请求独占一个连接（请求结束即关闭），不存在并发共享同一连接。
    """
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: Path | str) -> None:
    """建库并执行 schema.sql（已初始化过则跳过，保持幂等）。"""
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect(db_path)
    try:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='detection'"
        ).fetchone()
        if not exists:
            conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
            conn.commit()
    finally:
        conn.close()
