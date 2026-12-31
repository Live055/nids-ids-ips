"""白名单管理（ip / cidr，仅 IPv4；不支持 domain）。"""

from __future__ import annotations

import ipaddress
import sqlite3
from typing import Dict, List, Optional

from nids.db.database import utc_now


def _normalize_entry(entry_type: str, value: str) -> tuple[str, str]:
    if entry_type not in ("ip", "cidr"):
        raise ValueError("白名单类型只能是 ip 或 cidr（不支持 domain）")
    if not isinstance(value, str) or not value.strip():
        raise ValueError("白名单值不能为空")
    text = value.strip()
    try:
        if entry_type == "ip":
            return entry_type, str(ipaddress.IPv4Address(text))
        net = ipaddress.IPv4Network(text, strict=False)
        return entry_type, str(net)
    except ValueError as exc:
        raise ValueError(f"非法白名单值（仅支持 IPv4）：{value!r}") from exc


def add_whitelist(
    conn: sqlite3.Connection,
    entry_type: str,
    value: str,
    remark: Optional[str] = None,
    enabled: bool = True,
) -> Dict[str, object]:
    """新增白名单；重复 (type, value) 报错；自动规范化 IP/CIDR。"""
    entry_type, normalized = _normalize_entry(entry_type, value)
    now = utc_now()
    try:
        cur = conn.execute(
            "INSERT INTO whitelist (type, value, remark, created_at, updated_at, enabled) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (entry_type, normalized, remark, now, now, 1 if enabled else 0),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise ValueError(f"白名单条目已存在：{entry_type} {normalized}") from exc
    return {
        "item_id": int(cur.lastrowid),
        "type": entry_type,
        "value": normalized,
        "remark": remark,
        "enabled": bool(enabled),
        "created_at": now,
        "updated_at": now,
    }


def update_whitelist(
    conn: sqlite3.Connection,
    item_id: int,
    *,
    remark: Optional[str] = None,
    enabled: Optional[bool] = None,
    set_remark: bool = False,
) -> Optional[Dict[str, object]]:
    """更新白名单备注/启停；条目不存在返回 None。"""
    row = conn.execute("SELECT * FROM whitelist WHERE id = ?", (item_id,)).fetchone()
    if row is None:
        return None
    new_remark = remark if set_remark else row["remark"]
    new_enabled = int(enabled) if enabled is not None else row["enabled"]
    now = utc_now()
    conn.execute(
        "UPDATE whitelist SET remark = ?, enabled = ?, updated_at = ? WHERE id = ?",
        (new_remark, new_enabled, now, item_id),
    )
    conn.commit()
    return {
        "item_id": item_id,
        "type": row["type"],
        "value": row["value"],
        "remark": new_remark,
        "enabled": bool(new_enabled),
        "created_at": row["created_at"],
        "updated_at": now,
    }


def delete_whitelist(conn: sqlite3.Connection, item_id: int) -> bool:
    cur = conn.execute("DELETE FROM whitelist WHERE id = ?", (item_id,))
    conn.commit()
    return cur.rowcount > 0


def list_whitelist(conn: sqlite3.Connection) -> List[Dict[str, object]]:
    rows = conn.execute("SELECT * FROM whitelist ORDER BY id").fetchall()
    return [
        {
            "item_id": r["id"],
            "type": r["type"],
            "value": r["value"],
            "remark": r["remark"],
            "enabled": bool(r["enabled"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }
        for r in rows
    ]


def is_whitelisted(conn: sqlite3.Connection, ip: str) -> bool:
    """检查 IP 是否命中任一启用白名单（精确 IP 或 CIDR 网段）。"""
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except (ValueError, AttributeError):
        return False
    rows = conn.execute("SELECT type, value FROM whitelist WHERE enabled = 1").fetchall()
    for row in rows:
        try:
            if row["type"] == "ip" and addr == ipaddress.IPv4Address(row["value"]):
                return True
            if row["type"] == "cidr" and addr in ipaddress.IPv4Network(row["value"], strict=False):
                return True
        except ValueError:
            # 历史脏数据不应让白名单整体失效；跳过该条
            continue
    return False
