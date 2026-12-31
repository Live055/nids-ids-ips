"""防御引擎：阈值 / 白名单 / 最大封禁时长 / 重复检查 / 审计 / 过期解封 / 回滚。

设计约束（任务 05/08/09/11 与项目风险回复）：
- 只有高风险触发自动封禁；中/低风险只告警不自动封禁；
- 同一 IP 只允许一条 active 封禁（数据库部分唯一索引兜底）；
- 白名单（ip/cidr）优先于封禁；命中白名单直接跳过；
- 封禁时长不得超过配置 max_ban_seconds；
- 后端成功但数据库失败时必须补偿（删除后端元素）并写失败审计；
- 默认 simulated 模拟模式；real 模式只能搭配非模拟后端；
- 不把模型输出拼成 shell 命令（见 backends.py）。
"""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta
from typing import Any, Dict, List, Optional

from nids.db.database import parse_utc, to_utc_str, utc_now
from nids.defense.backends import (
    FirewallBackend,
    SimulatedBackend,
    validate_duration,
    validate_ipv4,
)
from nids.defense.whitelist import is_whitelisted
from nids.fusion.rules import RISK_LEVELS

DEFAULT_DEFENSE_CONFIG: Dict[str, Any] = {
    "mode": "simulated",
    "ban_seconds": 3600,
    "max_ban_seconds": 86400,
    "auto_ban_risk_levels": ["high"],
    "whitelist": ["127.0.0.1"],
}


class DefenseService:
    """防御动作统一入口（握手 DB + 防火墙后端）。"""

    def __init__(
        self,
        conn: sqlite3.Connection,
        backend: FirewallBackend,
        defense_config: Optional[Dict[str, Any]] = None,
        mode: Optional[str] = None,
    ) -> None:
        cfg = dict(DEFAULT_DEFENSE_CONFIG)
        if defense_config:
            cfg.update(defense_config)
        self.conn = conn
        self.backend = backend
        self.mode = mode or cfg["mode"]
        if self.mode not in ("simulated", "real"):
            raise ValueError("运行模式只能是 simulated 或 real")
        if self.mode == "simulated" and not isinstance(backend, SimulatedBackend):
            raise ValueError("simulated 模式只能搭配 SimulatedBackend，禁止真实防火墙操作")
        if self.mode == "real" and isinstance(backend, SimulatedBackend):
            raise ValueError("real 模式不能搭配 SimulatedBackend")
        self.max_ban_seconds = int(cfg["max_ban_seconds"])
        self.default_ban_seconds = int(cfg["ban_seconds"])
        if not 1 <= self.default_ban_seconds <= self.max_ban_seconds:
            raise ValueError("ban_seconds 必须在 1..max_ban_seconds 之间")
        levels = cfg["auto_ban_risk_levels"]
        if not isinstance(levels, list) or any(lv not in RISK_LEVELS for lv in levels):
            raise ValueError("auto_ban_risk_levels 只能是 low/medium/high 子集")
        self.auto_ban_risk_levels = set(levels)

    # ------------------------------------------------------------ 审计
    def _audit(
        self,
        action: str,
        target_ip: str,
        result: str,
        detail: str,
        operator: str,
        defense_rule_id: Optional[int] = None,
        when: Optional[str] = None,
    ) -> None:
        self.conn.execute(
            "INSERT INTO audit_log "
            "(action_time, action, defense_rule_id, target_ip, result, detail, operator, run_mode) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (when or utc_now(), action, defense_rule_id, target_ip, result, detail, operator, self.mode),
        )

    def _audit_failed_standalone(
        self, action: str, ip: str, detail: str, operator: str, when: Optional[str] = None
    ) -> None:
        """没有 defense_rule_id 的失败审计（backend 调用失败/写库冲突补偿）。"""
        self._audit(action, ip, "failed", detail, operator, None, when)
        self.conn.commit()

    # ------------------------------------------------------------ 自动防御
    def handle_detection(
        self,
        detection_id: int,
        risk_level: str,
        src_ip: Optional[str],
        reason: Optional[str] = None,
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """检测结果驱动的自动防御：仅配置允许的风险等级才触发封禁。"""
        if risk_level not in RISK_LEVELS:
            raise ValueError(f"非法风险等级：{risk_level!r}")
        if risk_level not in self.auto_ban_risk_levels:
            return {"action": "none", "reason": "risk_level_not_triggered", "risk_level": risk_level}
        if src_ip is None or not str(src_ip).strip():
            return {"action": "skipped", "reason": "missing_src_ip"}
        return self.ban(
            ip=src_ip,
            risk_level=risk_level,
            detection_id=detection_id,
            operator="auto",
            duration_seconds=self.default_ban_seconds,
            reason=reason or f"auto_ban: risk={risk_level}, detection_id={detection_id}",
            now=now,
        )

    # ------------------------------------------------------------ 封禁
    def ban(
        self,
        ip: str,
        risk_level: str,
        reason: str,
        operator: str,
        duration_seconds: Optional[int],
        detection_id: Optional[int] = None,
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """统一封禁流程：校验 → 白名单 → 去重 → 后端 → 落库 + 审计（失败补偿）。"""
        if risk_level not in RISK_LEVELS:
            raise ValueError("risk_level 必填且只能是 low/medium/high")
        if operator not in ("auto", "manual"):
            raise ValueError("operator 只能是 auto 或 manual")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("封禁原因 reason 不能为空")
        ip = validate_ipv4(ip)
        duration = validate_duration(duration_seconds)
        if duration is not None and duration > self.max_ban_seconds:
            raise ValueError(
                f"封禁时长 {duration}s 超过最大允许时长 max_ban_seconds={self.max_ban_seconds}"
            )
        if operator == "auto" and duration is None:
            raise ValueError("自动封禁必须设置有限时长，禁止自动永久封禁")
        now_str = now or utc_now()

        if is_whitelisted(self.conn, ip):
            return {"action": "skipped", "reason": "whitelisted", "ip": ip}

        existing = self.conn.execute(
            "SELECT id FROM defense_rule WHERE blocked_ip = ? AND status = 'active'", (ip,)
        ).fetchone()
        if existing is not None:
            return {
                "action": "skipped",
                "reason": "duplicate_active",
                "ip": ip,
                "existing_ban_id": int(existing["id"]),
            }

        # 1) 先调用防火墙后端（simulated 不动真实防火墙）
        try:
            backend_ref = self.backend.add_ban(ip, duration)
        except Exception as exc:  # 后端失败也要留痕
            self._audit_failed_standalone(
                "add_rule", ip, json.dumps({"op": "add_rule", "error": str(exc)}, ensure_ascii=False),
                operator, now_str,
            )
            return {"action": "failed", "reason": "backend_error", "ip": ip, "error": str(exc)}

        # 2) 落库 + 成功审计；写库失败必须补偿删除后端封禁
        if duration is None:
            expire_at = None
        else:
            expire_at = to_utc_str(parse_utc(now_str) + timedelta(seconds=duration))
        try:
            cur = self.conn.execute(
                "INSERT INTO defense_rule "
                "(detection_id, blocked_ip, risk_level, reason, ban_time, absolute_expire_at, "
                " released_at, backend_ref, status, operator, run_mode) "
                "VALUES (?, ?, ?, ?, ?, ?, NULL, ?, 'active', ?, ?)",
                (
                    detection_id, ip, risk_level, reason.strip(), now_str, expire_at,
                    backend_ref, operator, self.mode,
                ),
            )
            ban_id = int(cur.lastrowid)
            detail = json.dumps(
                {
                    "op": "add_rule",
                    "reason": reason.strip(),
                    "duration_seconds": duration,
                    "absolute_expire_at": expire_at,
                    "backend_ref": backend_ref,
                    "risk_level": risk_level,
                    "detection_id": detection_id,
                },
                ensure_ascii=False,
            )
            self._audit("add_rule", ip, "success", detail, operator, ban_id, now_str)
            self.conn.commit()
        except sqlite3.IntegrityError:
            self.conn.rollback()
            self.backend.remove_ban(ip)
            self._audit_failed_standalone(
                "add_rule", ip,
                json.dumps({"op": "add_rule", "error": "duplicate_active_conflict"}, ensure_ascii=False),
                operator, now_str,
            )
            return {"action": "skipped", "reason": "duplicate_active", "ip": ip}
        except Exception as exc:
            self.conn.rollback()
            try:
                self.backend.remove_ban(ip)
            except Exception:
                pass
            self._audit_failed_standalone(
                "add_rule", ip,
                json.dumps({"op": "add_rule", "error": f"db_error: {exc}"}, ensure_ascii=False),
                operator, now_str,
            )
            raise

        return {
            "action": "banned",
            "ban_id": ban_id,
            "ip": ip,
            "risk_level": risk_level,
            "status": "active",
            "created_at": now_str,
            "absolute_expire_at": expire_at,
            "run_mode": self.mode,
            "operator": operator,
            "backend_ref": backend_ref,
        }

    # ------------------------------------------------------------ 解封
    def unban(
        self,
        ban_id: int,
        reason: str = "",
        operator: str = "manual",
        now: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        """解封指定封禁记录：先删后端元素，再更新 released + 写 unban 审计。"""
        if operator not in ("auto", "manual"):
            raise ValueError("operator 只能是 auto 或 manual")
        now_str = now or utc_now()
        row = self.conn.execute("SELECT * FROM defense_rule WHERE id = ?", (ban_id,)).fetchone()
        if row is None:
            return None
        if row["status"] != "active":
            return {
                "ban_id": ban_id,
                "ip": row["blocked_ip"],
                "status": row["status"],
                "released_at": row["released_at"],
                "already_released": True,
            }
        try:
            self.backend.remove_ban(row["blocked_ip"])
        except Exception as exc:
            self._audit(
                "unban", row["blocked_ip"], "failed",
                json.dumps({"op": "unban", "error": str(exc), "reason": reason}, ensure_ascii=False),
                operator, ban_id, now_str,
            )
            self.conn.commit()
            return {"ban_id": ban_id, "ip": row["blocked_ip"], "status": "active", "error": str(exc)}
        self.conn.execute(
            "UPDATE defense_rule SET status = 'released', released_at = ? WHERE id = ?",
            (now_str, ban_id),
        )
        self._audit(
            "unban", row["blocked_ip"], "success",
            json.dumps({"op": "unban", "reason": reason}, ensure_ascii=False),
            operator, ban_id, now_str,
        )
        self.conn.commit()
        return {
            "ban_id": ban_id,
            "ip": row["blocked_ip"],
            "status": "released",
            "released_at": now_str,
        }

    def release_expired(self, now: Optional[str] = None) -> List[Dict[str, Any]]:
        """自动解除已到期封禁；released_at 写实际处理时间（不是计划时间）。"""
        now_str = now or utc_now()
        rows = self.conn.execute(
            "SELECT * FROM defense_rule WHERE status = 'active' "
            "AND absolute_expire_at IS NOT NULL AND absolute_expire_at <= ? ORDER BY id",
            (now_str,),
        ).fetchall()
        results: List[Dict[str, Any]] = []
        for row in rows:
            try:
                self.backend.remove_ban(row["blocked_ip"])
            except Exception as exc:
                self._audit(
                    "unban", row["blocked_ip"], "failed",
                    json.dumps(
                        {"op": "unban", "auto_expire": True, "error": str(exc),
                         "planned_expire_at": row["absolute_expire_at"]},
                        ensure_ascii=False,
                    ),
                    "auto", int(row["id"]), now_str,
                )
                self.conn.commit()
                results.append({"ban_id": int(row["id"]), "status": "active", "error": str(exc)})
                continue
            self.conn.execute(
                "UPDATE defense_rule SET status = 'released', released_at = ? WHERE id = ?",
                (now_str, row["id"]),
            )
            self._audit(
                "unban", row["blocked_ip"], "success",
                json.dumps(
                    {"op": "unban", "auto_expire": True,
                     "planned_expire_at": row["absolute_expire_at"]},
                    ensure_ascii=False,
                ),
                "auto", int(row["id"]), now_str,
            )
            self.conn.commit()
            results.append({
                "ban_id": int(row["id"]),
                "ip": row["blocked_ip"],
                "status": "released",
                "released_at": now_str,
            })
        return results

    # ------------------------------------------------------------ 批量回滚
    def rollback(
        self,
        start_time: str,
        end_time: str,
        reason: str,
        dry_run: bool = False,
        operator: str = "manual",
        now: Optional[str] = None,
    ) -> Dict[str, Any]:
        """回滚 ban_time 落在 [start_time, end_time] 内的 active 封禁。

        每个被回滚的封禁对象各写一条 action='rollback' 的审计记录；dry_run 不修改任何状态。
        """
        if operator not in ("auto", "manual"):
            raise ValueError("operator 只能是 auto 或 manual")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("回滚原因 reason 不能为空")
        start_dt = parse_utc(start_time)
        end_dt = parse_utc(end_time)
        if start_dt > end_dt:
            raise ValueError("start_time 不能晚于 end_time")
        start_str = to_utc_str(start_dt)
        end_str = to_utc_str(end_dt)
        now_str = now or utc_now()

        rows = self.conn.execute(
            "SELECT * FROM defense_rule WHERE status = 'active' "
            "AND ban_time >= ? AND ban_time <= ? ORDER BY id",
            (start_str, end_str),
        ).fetchall()
        ids = [int(r["id"]) for r in rows]
        if dry_run:
            return {
                "reverted_count": len(ids),
                "reverted_ban_ids": ids,
                "dry_run": True,
                "executed_at": now_str,
            }

        reverted: List[int] = []
        for row in rows:
            ban_id = int(row["id"])
            ip = row["blocked_ip"]
            try:
                self.backend.remove_ban(ip)
            except Exception as exc:
                self._audit(
                    "rollback", ip, "failed",
                    json.dumps({"op": "rollback", "reason": reason.strip(), "error": str(exc)}, ensure_ascii=False),
                    operator, ban_id, now_str,
                )
                self.conn.commit()
                continue
            self.conn.execute(
                "UPDATE defense_rule SET status = 'released', released_at = ? WHERE id = ?",
                (now_str, ban_id),
            )
            self._audit(
                "rollback", ip, "success",
                json.dumps({"op": "rollback", "reason": reason.strip()}, ensure_ascii=False),
                operator, ban_id, now_str,
            )
            self.conn.commit()
            reverted.append(ban_id)
        return {
            "reverted_count": len(reverted),
            "reverted_ban_ids": reverted,
            "dry_run": False,
            "executed_at": now_str,
        }
