"""FastAPI 后端：按已验收接口清单（任务 09）实现核心接口。

启动（工程根目录下，--factory 表示调用 create_app 创建应用）：
    python -m uvicorn nids.api.app:create_app --factory --app-dir src --host 127.0.0.1 --port 8000

鉴权：若环境变量 NIDS_API_TOKEN 或 config api.token 非空，则除 /api/health 外
所有请求需带 `Authorization: Bearer <token>`。
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ValidationError

from nids.config import load_config, resolve_path
from nids.contracts import CANONICAL_LABELS, FEATURE_SCHEMA
from nids.db.database import connect, init_db, parse_utc, to_utc_str, utc_now
from nids.db.seed import (
    load_rules_from_db,
    seed_fusion_rules,
    seed_whitelist,
)
from nids.defense.whitelist import (
    add_whitelist,
    delete_whitelist,
    list_whitelist,
    update_whitelist,
)
from nids.fusion.rules import (
    FusionRule,
    coverage_check,
    reachability_check,
    validate_rules,
)
from nids.models.iforest import load_bundle as load_if_bundle
from nids.models.xgb import load_bundle as load_xgb_bundle
from nids.service import NIDSPipeline


def _ok(data: Any) -> Dict[str, Any]:
    return {"code": 0, "message": "ok", "data": data}


# ---------------------------------------------------------------- 请求模型
class DetectSingleRequest(BaseModel):
    features: Dict[str, Any]
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    run_mode: str = "simulated"


class ManualBanRequest(BaseModel):
    ip: str
    risk_level: str
    duration_minutes: Optional[int] = None
    reason: str


class RollbackRequest(BaseModel):
    start_time: str
    end_time: str
    reason: str
    dry_run: bool = False


class WhitelistCreate(BaseModel):
    type: str
    value: str
    remark: Optional[str] = None
    enabled: bool = True


class WhitelistUpdate(BaseModel):
    remark: Optional[str] = None
    enabled: Optional[bool] = None


class RunModeRequest(BaseModel):
    mode: str


class BanDurationRequest(BaseModel):
    default_minutes: int
    by_risk_level: Dict[str, int]


# ---------------------------------------------------------------- 应用工厂
def create_app(
    db_path: Optional[Path] = None,
    models_dir: Optional[Path] = None,
    config: Optional[Dict[str, Any]] = None,
    api_token: Optional[str] = None,
    runtime_config_path: Optional[Path] = None,
) -> FastAPI:
    cfg = config or load_config()
    db_file = Path(db_path) if db_path else resolve_path(cfg["paths"]["db"])
    model_dir = Path(models_dir) if models_dir else resolve_path(cfg["paths"]["models"])
    runtime_file = (
        Path(runtime_config_path)
        if runtime_config_path
        else db_file.parent / "runtime_config.json"
    )

    init_db(db_file)
    conn0 = connect(db_file)
    try:
        seed_whitelist(conn0, cfg["defense"].get("whitelist", []))
        seed_fusion_rules(conn0)
    finally:
        conn0.close()

    xgb_bundle = load_xgb_bundle(model_dir / "xgb_bundle.joblib")
    if_bundle = load_if_bundle(model_dir / "if_bundle.joblib")
    token = api_token if api_token is not None else (
        os.environ.get("NIDS_API_TOKEN") or cfg.get("api", {}).get("token", "")
    )

    app = FastAPI(title="企业网络入侵检测与防御系统 API", version="1.0.0")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    app.state.db_path = db_file
    app.state.config = cfg
    app.state.runtime_file = runtime_file
    app.state.token = token

    def load_runtime() -> Dict[str, Any]:
        default = {
            "mode": cfg["defense"].get("mode", "simulated"),
            "ban_duration": {
                "default_minutes": max(1, int(cfg["defense"].get("ban_seconds", 3600)) // 60),
                "by_risk_level": {
                    "low": 60,
                    "medium": 60,
                    "high": max(1, int(cfg["defense"].get("ban_seconds", 3600)) // 60),
                },
            },
        }
        if runtime_file.exists():
            try:
                saved = json.loads(runtime_file.read_text(encoding="utf-8"))
                default["mode"] = saved.get("mode", default["mode"])
                default["ban_duration"] = saved.get("ban_duration", default["ban_duration"])
            except Exception:
                pass
        return default

    def save_runtime(data: Dict[str, Any]) -> None:
        runtime_file.parent.mkdir(parents=True, exist_ok=True)
        runtime_file.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    # ---------------- 异常处理：统一响应格式
    @app.exception_handler(HTTPException)
    async def http_exc_handler(request: Request, exc: HTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"code": exc.status_code, "message": str(exc.detail), "data": None},
        )

    @app.exception_handler(ValidationError)
    async def validation_exc_handler(request: Request, exc: ValidationError):
        return JSONResponse(
            status_code=422,
            content={"code": 422, "message": f"请求参数校验失败：{exc.errors()}", "data": None},
        )

    @app.exception_handler(RequestValidationError)
    async def request_validation_exc_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={"code": 422, "message": f"请求参数校验失败：{exc.errors()}", "data": None},
        )

    # ---------------- 鉴权
    def check_auth(authorization: Optional[str] = Header(default=None)) -> None:
        if not app.state.token:
            return
        expected = f"Bearer {app.state.token}"
        if authorization != expected:
            raise HTTPException(status_code=401, detail="未授权：缺少或错误的 Bearer token")

    # ---------------- 依赖：每请求一个连接 + 流水线
    def get_pipeline() -> Any:
        runtime = load_runtime()
        mode = runtime["mode"]
        conn = connect(db_file)
        defense_cfg = dict(cfg["defense"])
        defense_cfg["mode"] = mode
        defense_cfg["ban_seconds"] = int(runtime["ban_duration"]["default_minutes"]) * 60
        backend = None
        if mode == "real":
            # 真实防火墙必须在目标 Linux 环境显式开启安全开关，避免误操作本机
            if os.environ.get("NIDS_ALLOW_REAL_FIREWALL") != "1":
                conn.close()
                raise HTTPException(
                    status_code=400,
                    detail="real 模式未启用：需在目标 Linux 环境设置环境变量 NIDS_ALLOW_REAL_FIREWALL=1 后重启服务",
                )
            from nids.defense.backends import NftablesBackend

            backend = NftablesBackend(allow_exec=True)
        try:
            pipeline = NIDSPipeline(
                conn, xgb_bundle, if_bundle, defense_config=defense_cfg, backend=backend, mode=mode
            )
        except ValueError as exc:
            conn.close()
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            conn.close()
            raise HTTPException(status_code=500, detail=f"服务初始化失败：{exc}")
        return pipeline

    def with_pipeline(pipeline: NIDSPipeline = Depends(get_pipeline)):
        try:
            yield pipeline
        finally:
            pipeline.conn.close()

    # ---------------- 工具函数
    def detection_row_to_item(row: sqlite3.Row) -> Dict[str, Any]:
        return {
            "record_id": int(row["id"]),
            "batch_id": row["batch_id"],
            "xgb_model_id": row["xgb_model_id"],
            "if_model_id": row["if_model_id"],
            "xgb_label": row["xgb_label"],
            "xgb_confidence": row["xgb_confidence"],
            "xgb_attack_score": row["xgb_attack_score"],
            "if_raw_score": row["if_raw_score"],
            "if_anomaly_score": row["if_anomaly_score"],
            "if_is_anomaly": bool(row["if_is_anomaly"]),
            "risk_level": row["risk_level"],
            "hit_rule": json.loads(row["hit_rule"]),
            "detect_time": row["detect_time"],
            "run_mode": row["run_mode"],
            "src_ip": row["src_ip"],
            "dst_ip": row["dst_ip"],
            "src_port": row["src_port"],
            "dst_port": row["dst_port"],
            "protocol": row["protocol"],
        }

    def paginate(total: int, page: int, page_size: int) -> Dict[str, Any]:
        return {"total": total, "page": page, "page_size": page_size}

    # ================================================================ 健康 / 鉴权状态
    @app.get("/api/health")
    def health():
        return _ok({"status": "ok", "mode": load_runtime()["mode"]})

    @app.get("/api/auth/status")
    def auth_status():
        # 公开接口：仅告知前端是否需要登录（不泄露 token）
        return _ok({"required": bool(app.state.token)})

    # ================================================================ 检测
    @app.post("/api/detect/single", dependencies=[Depends(check_auth)])
    def detect_single(req: DetectSingleRequest, pipeline: NIDSPipeline = Depends(with_pipeline)):
        runtime = load_runtime()
        if req.run_mode not in ("simulated", "real"):
            raise HTTPException(status_code=400, detail="run_mode 只能是 simulated 或 real")
        if req.run_mode != runtime["mode"]:
            raise HTTPException(
                status_code=400,
                detail=f"请求 run_mode={req.run_mode} 与当前运行模式 {runtime['mode']} 不一致",
            )
        meta = {
            "src_ip": req.src_ip, "dst_ip": req.dst_ip,
            "src_port": req.src_port, "dst_port": req.dst_port,
            "protocol": req.protocol,
        }
        # 去除显式 None 的元数据键（避免 protocol=None 被当作非法）
        meta = {k: v for k, v in meta.items() if v is not None}
        try:
            result = pipeline.detect_single(req.features, meta, auto_defend=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        keys = [
            "record_id", "xgb_model_id", "if_model_id", "xgb_label", "xgb_confidence",
            "xgb_attack_score", "if_raw_score", "if_anomaly_score", "if_is_anomaly",
            "risk_level", "hit_rule", "detect_time", "run_mode",
        ]
        return _ok({k: result.get(k) for k in keys})

    @app.post("/api/detect/batch", dependencies=[Depends(check_auth)])
    async def detect_batch(
        file: UploadFile = File(...),
        run_mode: str = Form("simulated"),
        pipeline: NIDSPipeline = Depends(with_pipeline),
    ):
        runtime = load_runtime()
        if run_mode not in ("simulated", "real"):
            raise HTTPException(status_code=400, detail="run_mode 只能是 simulated 或 real")
        if run_mode != runtime["mode"]:
            raise HTTPException(status_code=400, detail=f"请求 run_mode={run_mode} 与当前运行模式 {runtime['mode']} 不一致")
        raw = await file.read()
        try:
            text = raw.decode("utf-8-sig")
            df = pd.read_csv(io.StringIO(text))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"CSV 解析失败：{exc}")
        df.columns = [str(c).strip() for c in df.columns]
        missing = [c for c in FEATURE_SCHEMA if c not in df.columns]
        if missing:
            raise HTTPException(status_code=400, detail=f"CSV 缺少 FeatureSchema 列：{missing}")
        meta_cols = [c for c in ("src_ip", "dst_ip", "src_port", "dst_port", "protocol") if c in df.columns]
        meta_df = df[meta_cols].copy() if meta_cols else None
        if meta_df is not None:
            for c in ("src_port", "dst_port"):
                if c in meta_df.columns:
                    meta_df[c] = pd.to_numeric(meta_df[c], errors="coerce")
            meta_df = meta_df.where(pd.notna(meta_df), None)
        try:
            res = pipeline.detect_batch(df[FEATURE_SCHEMA], meta_df=meta_df, auto_defend=True)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return _ok({
            "batch_id": res["batch_id"],
            "total_rows": res["total_rows"],
            "accepted_rows": res["accepted_rows"],
            "batch_status": res["batch_status"],
            "created_at": res["created_at"],
        })

    @app.get("/api/detect/batches/{batch_id}", dependencies=[Depends(check_auth)])
    def get_batch(batch_id: int):
        conn = connect(db_file)
        try:
            row = conn.execute("SELECT * FROM detection_batch WHERE id = ?", (batch_id,)).fetchone()
        finally:
            conn.close()
        if row is None:
            raise HTTPException(status_code=404, detail="批次不存在")
        accepted = int(row["accepted_rows"])
        processed = int(row["processed_rows"])
        progress = (processed / accepted) if accepted else 0.0
        return _ok({
            "batch_id": int(row["id"]),
            "batch_status": row["status"],
            "progress": round(progress, 4),
            "total_rows": int(row["total_rows"]),
            "accepted_rows": accepted,
            "processed_rows": processed,
            "failed_rows": int(row["failed_rows"]),
            "error_message": row["error_message"],
            "created_at": row["created_at"],
            "started_at": row["started_at"],
            "finished_at": row["finished_at"],
        })

    def _query_detections(params: Dict[str, Any]) -> Dict[str, Any]:
        page = params["page"]
        page_size = params["page_size"]
        if page < 1 or not 1 <= page_size <= 200:
            raise HTTPException(status_code=400, detail="page≥1 且 page_size 在 1~200")
        where: List[str] = []
        args: List[Any] = []
        for field, col in (
            ("record_id", "id"), ("batch_id", "batch_id"),
            ("risk_level", "risk_level"), ("xgb_label", "xgb_label"),
        ):
            if params.get(field) is not None:
                where.append(f"{col} = ?")
                args.append(params[field])
        if params.get("start_time"):
            where.append("detect_time >= ?")
            args.append(to_utc_str(parse_utc(params["start_time"])))
        if params.get("end_time"):
            where.append("detect_time <= ?")
            args.append(to_utc_str(parse_utc(params["end_time"])))
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        conn = connect(db_file)
        try:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM detection{clause}", args).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM detection{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                args + [page_size, (page - 1) * page_size],
            ).fetchall()
        finally:
            conn.close()
        data = {"items": [detection_row_to_item(r) for r in rows], **paginate(int(total), page, page_size)}
        return data

    @app.get("/api/detect/results", dependencies=[Depends(check_auth)])
    def detect_results(
        record_id: Optional[int] = None,
        batch_id: Optional[int] = None,
        risk_level: Optional[str] = None,
        xgb_label: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=200),
    ):
        try:
            data = _query_detections({
                "record_id": record_id, "batch_id": batch_id, "risk_level": risk_level,
                "xgb_label": xgb_label, "start_time": start_time, "end_time": end_time,
                "page": page, "page_size": page_size,
            })
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return _ok(data)

    # ================================================================ 融合规则
    def rules_response(conn: sqlite3.Connection) -> Dict[str, Any]:
        rows = conn.execute("SELECT * FROM fusion_rule ORDER BY priority, id").fetchall()
        items = []
        for r in rows:
            items.append({
                "rule_id": int(r["id"]), "name": r["name"],
                "xgb_decision": r["xgb_decision"], "if_decision": r["if_decision"],
                "min_xgb_confidence": r["min_xgb_confidence"],
                "min_if_anomaly_score": r["min_if_anomaly_score"],
                "attack_classes": json.loads(r["attack_classes"]),
                "risk_level": r["risk_level"], "priority": int(r["priority"]),
                "enabled": bool(r["enabled"]), "updated_at": r["updated_at"],
            })
        updated_at = max((i["updated_at"] for i in items), default=None)
        return {"items": items, "updated_at": updated_at}

    @app.get("/api/fusion/rules", dependencies=[Depends(check_auth)])
    def get_fusion_rules():
        conn = connect(db_file)
        try:
            return _ok(rules_response(conn))
        finally:
            conn.close()

    @app.put("/api/fusion/rules", dependencies=[Depends(check_auth)])
    async def put_fusion_rules(request: Request):
        payload = await request.json()
        if isinstance(payload, dict):
            payload = payload.get("items", payload.get("rules", []))
        if not isinstance(payload, list) or not payload:
            raise HTTPException(status_code=400, detail="请求体必须是规则数组（可包在 items 内）")
        rules: List[FusionRule] = []
        allowed_keys = {
            "name", "xgb_decision", "if_decision", "min_xgb_confidence",
            "min_if_anomaly_score", "attack_classes", "risk_level", "priority", "enabled",
        }
        for i, item in enumerate(payload):
            if not isinstance(item, dict):
                raise HTTPException(status_code=400, detail=f"第 {i + 1} 条规则不是对象")
            bad = set(item) - allowed_keys
            if bad:
                raise HTTPException(status_code=400, detail=f"规则含不允许字段：{sorted(bad)}")
            try:
                rules.append(FusionRule(
                    rule_id=i + 1,
                    name=item.get("name"),
                    xgb_decision=item.get("xgb_decision"),
                    if_decision=item.get("if_decision"),
                    risk_level=item.get("risk_level"),
                    priority=item.get("priority"),
                    enabled=item.get("enabled", True),
                    min_xgb_confidence=item.get("min_xgb_confidence"),
                    min_if_anomaly_score=item.get("min_if_anomaly_score"),
                    attack_classes=item.get("attack_classes", []),
                ))
            except TypeError as exc:
                raise HTTPException(status_code=400, detail=f"规则字段缺失或非法：{exc}")
        errors = validate_rules(rules, CANONICAL_LABELS)
        if errors:
            raise HTTPException(status_code=400, detail=f"规则校验失败：{errors}")
        coverage = coverage_check(rules, CANONICAL_LABELS)
        if coverage["uncovered_count"] > 0:
            raise HTTPException(status_code=400, detail=f"规则覆盖检查未通过：{coverage['uncovered_examples']}")
        reach = reachability_check(rules, CANONICAL_LABELS)
        warnings = [
            r.name for r in rules if r.rule_id in set(reach["unreachable_on_grid"])
        ]
        now = utc_now()
        conn = connect(db_file)
        try:
            conn.execute("DELETE FROM fusion_rule")
            for r in rules:
                conn.execute(
                    "INSERT INTO fusion_rule "
                    "(name, xgb_decision, if_decision, min_xgb_confidence, min_if_anomaly_score, "
                    " attack_classes, risk_level, priority, enabled, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        r.name, r.xgb_decision, r.if_decision, r.min_xgb_confidence,
                        r.min_if_anomaly_score, json.dumps(r.attack_classes, ensure_ascii=False),
                        r.risk_level, r.priority, 1 if r.enabled else 0, now,
                    ),
                )
            conn.commit()
            data = rules_response(conn)
        except sqlite3.IntegrityError as exc:
            conn.rollback()
            raise HTTPException(status_code=409, detail=f"规则与数据库唯一约束冲突：{exc}")
        finally:
            conn.close()
        data["warnings"] = warnings
        return _ok(data)

    # ================================================================ 防御
    def ban_row_to_item(r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "ban_id": int(r["id"]),
            "detection_id": r["detection_id"],
            "ip": r["blocked_ip"],
            "risk_level": r["risk_level"],
            "reason": r["reason"],
            "status": r["status"],
            "operator": r["operator"],
            "run_mode": r["run_mode"],
            "created_at": r["ban_time"],
            "absolute_expire_at": r["absolute_expire_at"],
            "released_at": r["released_at"],
        }

    @app.get("/api/defense/bans", dependencies=[Depends(check_auth)])
    def list_bans(
        status: Optional[str] = None,
        ip: Optional[str] = None,
        risk_level: Optional[str] = None,
        operator: Optional[str] = None,
        run_mode: Optional[str] = None,
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=200),
    ):
        where: List[str] = []
        args: List[Any] = []
        for field, col in (
            ("status", "status"), ("ip", "blocked_ip"), ("risk_level", "risk_level"),
            ("operator", "operator"), ("run_mode", "run_mode"),
        ):
            val = locals()[field]
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        conn = connect(db_file)
        try:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM defense_rule{clause}", args).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM defense_rule{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                args + [page_size, (page - 1) * page_size],
            ).fetchall()
        finally:
            conn.close()
        return _ok({"items": [ban_row_to_item(r) for r in rows], **paginate(int(total), page, page_size)})

    @app.post("/api/defense/bans", dependencies=[Depends(check_auth)])
    def manual_ban(req: ManualBanRequest, pipeline: NIDSPipeline = Depends(with_pipeline)):
        if req.duration_minutes is None:
            duration_seconds = None
        else:
            if req.duration_minutes <= 0:
                raise HTTPException(status_code=400, detail="duration_minutes 必须为正整数或 null")
            duration_seconds = int(req.duration_minutes) * 60
        try:
            res = pipeline.defense.ban(
                ip=req.ip, risk_level=req.risk_level, reason=req.reason,
                operator="manual", duration_seconds=duration_seconds,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if res["action"] == "skipped":
            code = 409 if res["reason"] == "duplicate_active" else 400
            raise HTTPException(status_code=code, detail=f"封禁被拒绝：{res['reason']}")
        if res["action"] == "failed":
            raise HTTPException(status_code=502, detail=f"防火墙后端失败：{res.get('error')}")
        return _ok({
            "ban_id": res["ban_id"], "status": res["status"], "ip": res["ip"],
            "risk_level": res["risk_level"], "created_at": res["created_at"],
            "absolute_expire_at": res["absolute_expire_at"], "run_mode": res["run_mode"],
        })

    @app.delete("/api/defense/bans/{ban_id}", dependencies=[Depends(check_auth)])
    def delete_ban(ban_id: int, reason: str = "", pipeline: NIDSPipeline = Depends(with_pipeline)):
        res = pipeline.defense.unban(ban_id, reason=reason, operator="manual")
        if res is None:
            raise HTTPException(status_code=404, detail="封禁记录不存在")
        if res.get("error"):
            raise HTTPException(status_code=502, detail=f"解封后端失败：{res['error']}")
        return _ok({
            "ban_id": ban_id, "ip": res["ip"], "status": res["status"],
            "released_at": res.get("released_at"),
        })

    @app.post("/api/defense/rollback", dependencies=[Depends(check_auth)])
    def rollback(req: RollbackRequest, pipeline: NIDSPipeline = Depends(with_pipeline)):
        try:
            res = pipeline.defense.rollback(
                req.start_time, req.end_time, req.reason, dry_run=req.dry_run, operator="manual"
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return _ok({
            "rollback_id": int(time.time()),
            "reverted_count": res["reverted_count"],
            "reverted_ban_ids": res["reverted_ban_ids"],
            "dry_run": res["dry_run"],
            "executed_at": res["executed_at"],
        })

    # ================================================================ 白名单
    @app.get("/api/whitelist", dependencies=[Depends(check_auth)])
    def get_whitelist():
        conn = connect(db_file)
        try:
            return _ok({"items": list_whitelist(conn)})
        finally:
            conn.close()

    @app.post("/api/whitelist", dependencies=[Depends(check_auth)])
    def post_whitelist(req: WhitelistCreate):
        conn = connect(db_file)
        try:
            try:
                item = add_whitelist(conn, req.type, req.value, remark=req.remark, enabled=req.enabled)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))
        finally:
            conn.close()
        return _ok(item)

    @app.put("/api/whitelist/{item_id}", dependencies=[Depends(check_auth)])
    def put_whitelist(item_id: int, req: WhitelistUpdate):
        fields = req.model_fields_set
        conn = connect(db_file)
        try:
            item = update_whitelist(
                conn, item_id,
                remark=req.remark, enabled=req.enabled,
                set_remark=("remark" in fields),
            )
        finally:
            conn.close()
        if item is None:
            raise HTTPException(status_code=404, detail="白名单条目不存在")
        return _ok(item)

    @app.delete("/api/whitelist/{item_id}", dependencies=[Depends(check_auth)])
    def del_whitelist(item_id: int):
        conn = connect(db_file)
        try:
            deleted = delete_whitelist(conn, item_id)
        finally:
            conn.close()
        if not deleted:
            raise HTTPException(status_code=404, detail="白名单条目不存在")
        return _ok({"item_id": item_id, "deleted": True})

    # ================================================================ 审计日志
    @app.get("/api/log/detection", dependencies=[Depends(check_auth)])
    def log_detection(
        record_id: Optional[int] = None,
        batch_id: Optional[int] = None,
        risk_level: Optional[str] = None,
        xgb_label: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=200),
    ):
        try:
            data = _query_detections({
                "record_id": record_id, "batch_id": batch_id, "risk_level": risk_level,
                "xgb_label": xgb_label, "start_time": start_time, "end_time": end_time,
                "page": page, "page_size": page_size,
            })
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return _ok(data)

    @app.get("/api/log/defense", dependencies=[Depends(check_auth)])
    def log_defense(
        action: Optional[str] = None,
        ip: Optional[str] = None,
        operator: Optional[str] = None,
        run_mode: Optional[str] = None,
        start_time: Optional[str] = None,
        end_time: Optional[str] = None,
        page: int = Query(1, ge=1),
        page_size: int = Query(20, ge=1, le=200),
    ):
        where: List[str] = []
        args: List[Any] = []
        for field, col in (
            ("action", "action"), ("ip", "target_ip"),
            ("operator", "operator"), ("run_mode", "run_mode"),
        ):
            val = locals()[field]
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        try:
            if start_time:
                where.append("action_time >= ?")
                args.append(to_utc_str(parse_utc(start_time)))
            if end_time:
                where.append("action_time <= ?")
                args.append(to_utc_str(parse_utc(end_time)))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        conn = connect(db_file)
        try:
            total = conn.execute(f"SELECT COUNT(*) AS c FROM audit_log{clause}", args).fetchone()["c"]
            rows = conn.execute(
                f"SELECT * FROM audit_log{clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                args + [page_size, (page - 1) * page_size],
            ).fetchall()
        finally:
            conn.close()
        items = [
            {
                "log_id": int(r["id"]), "action": r["action"], "defense_rule_id": r["defense_rule_id"],
                "ip": r["target_ip"], "result": r["result"], "detail": r["detail"],
                "operator": r["operator"], "run_mode": r["run_mode"], "created_at": r["action_time"],
            }
            for r in rows
        ]
        return _ok({"items": items, **paginate(int(total), page, page_size)})

    # ================================================================ 配置
    @app.get("/api/config/run-mode", dependencies=[Depends(check_auth)])
    def get_run_mode():
        return _ok({"mode": load_runtime()["mode"]})

    @app.put("/api/config/run-mode", dependencies=[Depends(check_auth)])
    def put_run_mode(req: RunModeRequest):
        if req.mode not in ("simulated", "real"):
            raise HTTPException(status_code=400, detail="mode 只能是 simulated 或 real")
        runtime = load_runtime()
        runtime["mode"] = req.mode
        save_runtime(runtime)
        return _ok({"mode": req.mode})

    @app.get("/api/config/ban-duration", dependencies=[Depends(check_auth)])
    def get_ban_duration():
        return _ok(load_runtime()["ban_duration"])

    @app.put("/api/config/ban-duration", dependencies=[Depends(check_auth)])
    def put_ban_duration(req: BanDurationRequest):
        max_minutes = int(cfg["defense"].get("max_ban_seconds", 86400)) // 60
        levels = {"low", "medium", "high"}
        if not isinstance(req.default_minutes, int) or not 1 <= req.default_minutes <= max_minutes:
            raise HTTPException(status_code=400, detail=f"default_minutes 必须在 1~{max_minutes} 分钟")
        if set(req.by_risk_level) != levels:
            raise HTTPException(status_code=400, detail="by_risk_level 必须包含 low/medium/high")
        for k, v in req.by_risk_level.items():
            if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= max_minutes:
                raise HTTPException(status_code=400, detail=f"{k} 时长必须在 1~{max_minutes} 分钟")
        runtime = load_runtime()
        runtime["ban_duration"] = {
            "default_minutes": req.default_minutes,
            "by_risk_level": req.by_risk_level,
        }
        save_runtime(runtime)
        return _ok(runtime["ban_duration"])

    # ================================================================ 前端静态托管（生产构建）
    # 把 frontend/dist 挂在后端同一端口：只需启动一个进程，打开 http://127.0.0.1:8000/ 即可
    from fastapi.responses import FileResponse
    from fastapi.staticfiles import StaticFiles

    dist_dir = Path(__file__).resolve().parents[3] / "frontend" / "dist"
    if (dist_dir / "index.html").exists():
        assets_dir = dist_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa_fallback(full_path: str):
            if full_path.startswith("api/") or full_path == "api":
                raise HTTPException(status_code=404, detail="接口不存在")
            candidate = dist_dir / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(dist_dir / "index.html")

    return app
