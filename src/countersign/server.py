"""Countersign v2 FastAPI Network API (Blueprint Sections 13.2 and 14.6).

Every state-changing route passes through ONE verification function:
`verify_request(raw_req, endpoint_template, conn, now)` in `transport.py`.
Zero server custody of agent private keys: verifiers sign verdicts client-side.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from countersign.artifacts import ArtifactStore
from countersign.checks import ALL_TASK_CLASSES, CHECK_ID_T1, corpus_for_class
from countersign.config import DEFAULT_ARTIFACTS_DIR, DEFAULT_DB_PATH, DEFAULT_KEYS_DIR
from countersign.crypto import KeyPair, normalize_kid
from countersign.db import init_db
from countersign.discovery import evaluate_candidates, form_team_plan
from countersign.gateway import ToolGateway
from countersign.identity import RegistryError, RegistryService, now_ts, utc_iso
from countersign.interop import InteropService
from countersign.jcs import jcs_str
from countersign.ledger import POOL_INSURANCE, LedgerService
from countersign.log import LogService, verify_signed_head
from countersign.reason_codes import ReasonCode
from countersign.reputation import compute_agent_reputation, compute_economics
from countersign.tasks import TaskError, TaskService
from countersign.transport import RawHTTPRequest, VerifiedRequest, verify_request


class TokenBucket:
    """Lightweight per-key rate limiter (Blueprint Section 16.10)."""

    def __init__(self, capacity: float = 300.0, refill_per_sec: float = 150.0) -> None:
        self.capacity = capacity
        self.refill_per_sec = refill_per_sec
        self._state: dict[str, tuple[float, float]] = {}

    def allow(self, key: str, now_monotonic: float | None = None) -> bool:
        t = time.monotonic() if now_monotonic is None else now_monotonic
        tokens, last = self._state.get(key, (self.capacity, t))
        tokens = min(self.capacity, tokens + (t - last) * self.refill_per_sec)
        if tokens < 1.0:
            self._state[key] = (tokens, t)
            return False
        self._state[key] = (tokens - 1.0, t)
        return True


def _err_response(code: ReasonCode | str, detail: str = "", status_code: int = 400) -> JSONResponse:
    c = code.value if isinstance(code, ReasonCode) else str(code)
    return JSONResponse(status_code=status_code, content={"ok": False, "reason_code": c, "detail": detail or c})


def create_app(
    *,
    db_path: Path = DEFAULT_DB_PATH,
    artifacts_dir: Path = DEFAULT_ARTIFACTS_DIR,
    keys_dir: Path = DEFAULT_KEYS_DIR,
    operator_kp: KeyPair | None = None,
    registry_kp: KeyPair | None = None,
    clock_fn: Callable[[], int] | None = None,
) -> FastAPI:
    """Construct a complete Countersign v2 FastAPI app bound to a SQLite WAL database."""
    op_kp = operator_kp or KeyPair.from_seed_label("countersign-operator-log-key")
    reg_kp = registry_kp or KeyPair.from_seed_label("countersign-registry-key")
    get_now = clock_fn or now_ts
    limiter = TokenBucket()

    corpora_by_hash: dict[str, Any] = {}
    for cls in ALL_TASK_CLASSES:
        c = corpus_for_class(cls)
        corpora_by_hash[c["input_hash"]] = c

    app = FastAPI(title="Countersign v2 Network API", version="0.3.0")
    app.state.db_path = Path(db_path)
    app.state.keys_dir = Path(keys_dir)
    app.state.operator_kp = op_kp
    app.state.registry_kp = reg_kp
    app.state.corpora = corpora_by_hash
    app.state.get_now = get_now
    app.state.custom_keys = {}

    def _rebind_conn(new_conn: sqlite3.Connection) -> None:
        app.state.conn = new_conn
        app.state.log = LogService(new_conn, operator_kp=op_kp)
        app.state.artifacts = ArtifactStore(artifacts_dir)
        app.state.registry = RegistryService(new_conn)
        app.state.ledger = LedgerService(new_conn)
        app.state.gateway = ToolGateway(new_conn, app.state.log)
        app.state.tasks = TaskService(new_conn, app.state.log, app.state.artifacts)
        app.state.interop = InteropService(new_conn)

    app.state.rebind_conn = _rebind_conn
    _rebind_conn(init_db(db_path))

    # Static assets & Jinja2 templates (100% offline, zero external CDNs)
    console_dir = Path(__file__).resolve().parent / "console"
    templates_dir = console_dir / "templates"
    static_dir = console_dir / "static"
    if static_dir.exists():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")
    templates = Jinja2Templates(directory=str(templates_dir)) if templates_dir.exists() else None
    app.state.templates = templates

    async def _verify_route(
        request: Request,
        endpoint_template: str,
        *,
        task_id: str | None = None,
        allow_bootstrap: bool = False,
    ) -> tuple[VerifiedRequest | None, JSONResponse | None]:
        raw_body = await request.body()
        raw_headers = dict(request.headers)
        target_uri = str(request.url)
        current = int(app.state.get_now())

        def _log_uncovered(keyid: str, hdr: str) -> None:
            app.state.log.append(
                "security.uncovered_header",
                keyid or "unknown",
                {"header": hdr, "reason_code": ReasonCode.UNCOVERED_HEADER_IGNORED.value, "endpoint": endpoint_template},
                task_id=task_id,
                now=current,
            )

        vr = verify_request(
            RawHTTPRequest(
                method=request.method,
                target_uri=target_uri,
                headers=raw_headers,
                body=raw_body,
                task_id=task_id,
            ),
            endpoint_template,
            app.state.conn,
            now=current,
            allow_unregistered_bootstrap=allow_bootstrap,
            on_uncovered_header=_log_uncovered,
        )
        if not vr.ok:
            app.state.log.append(
                "security.rejected",
                vr.kid or "unauthenticated",
                {
                    "endpoint": endpoint_template,
                    "reason_code": vr.reason.value if vr.reason else "bad_signature",
                    "detail": vr.detail,
                },
                task_id=task_id,
                now=current,
            )
            return None, _err_response(vr.reason or ReasonCode.BAD_SIGNATURE, vr.detail, vr.http_status)

        if not limiter.allow(vr.kid):
            return None, _err_response("rate_limited", "Token bucket exhausted", 429)
        return vr, None

    def _check_idempotency(request: Request) -> dict[str, Any] | None:
        ikey = request.headers.get("idempotency-key")
        if not ikey:
            return None
        row = app.state.conn.execute("SELECT result FROM idempotency WHERE key = ?", (ikey,)).fetchone()
        return json.loads(row["result"]) if row else None

    def _save_idempotency(request: Request, result: dict[str, Any]) -> None:
        ikey = request.headers.get("idempotency-key")
        if not ikey:
            return
        app.state.conn.execute(
            "INSERT OR REPLACE INTO idempotency(key, result, ts) VALUES (?, ?, ?)",
            (ikey, jcs_str(result), utc_iso(int(app.state.get_now()))),
        )
        app.state.conn.commit()

    # =========================================================================
    # HEALTH & CLEAN REST INSPECTION ENDPOINTS
    # =========================================================================

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "service": "countersign-v2", "version": "0.3.0", "task_classes": list(ALL_TASK_CLASSES), "operator_kid": op_kp.kid}

    @app.get("/agents")
    async def api_list_agents() -> JSONResponse:
        current = int(app.state.get_now())
        rows = app.state.conn.execute("SELECT * FROM agents ORDER BY origin, handle").fetchall()
        out = []
        for a in rows:
            rep = compute_agent_reputation(app.state.conn, str(a["handle"]), now=current)
            out.append(
                {
                    "handle": a["handle"],
                    "kid": a["kid"],
                    "display_name": a["display_name"],
                    "owner_kid": a["owner_kid"],
                    "origin": a["origin"],
                    "hirable": bool(a["hirable"]),
                    "retired_at": a["retired_at"],
                    "balance": app.state.ledger.balance(f"agent:{a['kid']}"),
                    "reputation": rep,
                }
            )
        return JSONResponse({"ok": True, "agents": out})

    @app.get("/tasks")
    async def api_list_tasks() -> JSONResponse:
        rows = [dict(r) for r in app.state.conn.execute("SELECT * FROM tasks ORDER BY created_at DESC").fetchall()]
        return JSONResponse({"ok": True, "tasks": rows})

    @app.get("/tasks/{task_id}")
    async def api_get_task(task_id: str) -> JSONResponse:
        row = app.state.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None:
            return _err_response(ReasonCode.TASK_NOT_ACTIVE, f"Task {task_id!r} not found", 404)
        leases = [dict(r) for r in app.state.conn.execute("SELECT * FROM leases WHERE task_id = ? ORDER BY attempt, role", (task_id,)).fetchall()]
        bonds = [dict(r) for r in app.state.conn.execute("SELECT * FROM bonds WHERE task_id = ? ORDER BY attempt", (task_id,)).fetchall()]
        receipts = [dict(r) for r in app.state.conn.execute("SELECT * FROM receipts WHERE task_id = ? ORDER BY attempt", (task_id,)).fetchall()]
        events = [dict(r) for r in app.state.conn.execute("SELECT * FROM events WHERE task_id = ? ORDER BY seq ASC", (task_id,)).fetchall()]
        return JSONResponse({"ok": True, "task": dict(row), "leases": leases, "bonds": bonds, "receipts": receipts, "events": events})

    @app.get("/tasks/{task_id}/plan")
    async def api_get_task_plan(task_id: str) -> JSONResponse:
        row = app.state.conn.execute("SELECT plan_json FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if row is None or not row["plan_json"]:
            return _err_response(ReasonCode.TASK_NOT_ACTIVE, f"Plan for task {task_id!r} not found", 404)
        return JSONResponse({"ok": True, "task_id": task_id, "plan": json.loads(row["plan_json"])})

    @app.get("/receipts/{receipt_id}")
    async def api_get_receipt(receipt_id: str) -> JSONResponse:
        row = app.state.conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
        if row is None:
            return _err_response(ReasonCode.NO_VERIFIED_RECEIPT, f"Receipt {receipt_id!r} not found", 404)
        reviews = [dict(r) for r in app.state.conn.execute("SELECT * FROM reviews WHERE receipt_id = ?", (receipt_id,)).fetchall()]
        escs = [dict(r) for r in app.state.conn.execute("SELECT * FROM escalations WHERE receipt_id = ?", (receipt_id,)).fetchall()]
        return JSONResponse({"ok": True, "receipt": dict(row), "reviews": reviews, "escalations": escs})

    # =========================================================================
    # REGISTRY ENDPOINTS (RFC 9421 SIGNED)
    # =========================================================================

    @app.post("/registry/agents")
    async def api_register_agent(request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/registry/agents", allow_bootstrap=True)
        if err is not None:
            return err
        assert vr is not None
        cached = _check_idempotency(request)
        if cached is not None:
            return JSONResponse(cached)
        current = int(app.state.get_now())
        card = vr.payload.get("card")
        owner_cred = vr.payload.get("owner_credential")
        if not isinstance(card, dict) or not isinstance(owner_cred, dict):
            return _err_response(ReasonCode.SCHEMA, "Missing card or owner_credential", 400)
        try:
            if normalize_kid(str(card.get("agent", ""))) != vr.kid:
                app.state.log.append(
                    "security.rejected",
                    vr.kid,
                    {"endpoint": "/registry/agents", "reason_code": ReasonCode.CARD_KEY_MISMATCH.value},
                    now=current,
                )
                return _err_response(ReasonCode.CARD_KEY_MISMATCH, "HTTP signer does not match card agent key", 401)
        except ValueError:
            return _err_response(ReasonCode.CARD_KEY_MISMATCH, "Malformed card agent key", 401)

        try:
            agent = app.state.registry.register_agent(card, owner_cred, now=current)
        except RegistryError as exc:
            app.state.log.append(
                "security.rejected",
                vr.kid,
                {"endpoint": "/registry/agents", "reason_code": exc.code.value, "detail": exc.detail},
                now=current,
            )
            status = 409 if exc.code == ReasonCode.HANDLE_TAKEN else 400
            return _err_response(exc.code, exc.detail, status)

        app.state.log.append("registry.register", vr.kid, {"handle": agent["handle"], "owner_kid": agent["owner_kid"]}, now=current)
        out = {"ok": True, "agent": agent}
        _save_idempotency(request, out)
        return JSONResponse(out)

    @app.post("/registry/rotate")
    async def api_rotate(request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/registry/rotate")
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        stmt = vr.payload.get("statement") or vr.payload
        try:
            res = app.state.registry.submit_rotation(stmt, now=current)
        except RegistryError as exc:
            app.state.log.append(
                "security.rejected",
                vr.kid,
                {
                    "endpoint": "/registry/rotate",
                    "reason_code": exc.code.value,
                    "handle": stmt.get("handle"),
                    "old_kid": stmt.get("old_kid"),
                    "new_kid": stmt.get("new_kid"),
                },
                now=current,
            )
            return _err_response(exc.code, exc.detail, 403)
        app.state.log.append("registry.rotate", vr.kid, res, now=current)
        return JSONResponse({"ok": True, **res})

    @app.post("/registry/revoke")
    async def api_revoke(request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/registry/revoke")
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        try:
            target_kid = normalize_kid(str(vr.payload.get("kid", "")))
        except ValueError:
            return _err_response(ReasonCode.KEY_NOT_REGISTERED, "Malformed agent kid", 400)
        reason = str(vr.payload.get("reason", "owner_revoked"))
        row = app.state.conn.execute("SELECT handle, owner_kid FROM agents WHERE kid = ?", (target_kid,)).fetchone()
        if row is None:
            return _err_response(ReasonCode.KEY_NOT_REGISTERED, "Unknown agent kid", 404)
        if row["owner_kid"] != vr.kid:
            return _err_response(ReasonCode.OWNER_CREDENTIAL_INVALID, "Only pinned owner may revoke key", 403)
        app.state.conn.execute(
            "INSERT INTO credentials(id, typ, issuer, subject, claims, sig, iat, not_after) VALUES (?, 'revoke', ?, ?, ?, ?, ?, NULL)",
            (f"rev_{vr.nonce[:12]}", vr.kid, target_kid, jcs_str({"reason": reason}), "http-sig", current),
        )
        app.state.conn.execute("UPDATE key_history SET status = 'retired', to_seq = COALESCE(to_seq, from_seq) WHERE kid = ?", (target_kid,))
        app.state.conn.execute("UPDATE agents SET retired_at = ?, hirable = 0 WHERE kid = ?", (utc_iso(current), target_kid))
        app.state.conn.commit()
        app.state.log.append("registry.revoke", vr.kid, {"revoked_kid": target_kid, "handle": row["handle"], "reason": reason}, now=current)
        return JSONResponse({"ok": True, "revoked": True, "kid": target_kid, "handle": row["handle"]})

    @app.get("/registry/agents/{handle}")
    async def api_get_agent(handle: str) -> JSONResponse:
        current = int(app.state.get_now())
        try:
            agent = app.state.registry.get_agent_by_handle(handle, now=current)
        except RegistryError as exc:
            return _err_response(exc.code, exc.detail, 410 if exc.code == ReasonCode.STALE_CARD else 404)
        rep = compute_agent_reputation(app.state.conn, handle, now=current)
        return JSONResponse({"ok": True, "agent": agent, "reputation": rep})

    @app.post("/registry/qualify")
    async def api_qualify(request: Request) -> JSONResponse:
        """Registry-executed capability probes: agents CANNOT self-report passed=True!

        Callers must submit actual candidate `artifact` payloads inside `cases` (verified
        deterministically server-side via `run_check`), unless signed by `reg_kp` itself.
        """
        from countersign.checks import CHECK_REGISTRY, run_check

        vr, err = await _verify_route(request, "/registry/qualify")
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        try:
            target_kid = normalize_kid(str(vr.payload.get("kid", vr.kid)))
        except ValueError:
            return _err_response(ReasonCode.KEY_NOT_REGISTERED, "Malformed target kid", 400)
        check_id = str(vr.payload.get("check_id", CHECK_ID_T1))
        if check_id not in CHECK_REGISTRY:
            return _err_response(ReasonCode.CHECK_UNKNOWN, f"Unknown check_id {check_id!r}", 400)
        cases = vr.payload.get("cases")
        if not isinstance(cases, list) or not cases:
            return _err_response(ReasonCode.SCHEMA, "Non-empty cases list with candidate artifacts is required", 400)

        corpus = corpus_for_class(CHECK_REGISTRY[check_id])
        recorded = []
        passes = 0
        for item in cases:
            if not isinstance(item, dict) or "case" not in item:
                return _err_response(ReasonCode.SCHEMA, "Each probe case must include a 'case' name", 400)
            if "artifact" in item:
                res = run_check(check_id, corpus, item["artifact"])
                passed = res.passed
            elif vr.kid == reg_kp.kid:
                passed = bool(item.get("passed", False))
            else:
                return _err_response(
                    ReasonCode.OWNER_CREDENTIAL_INVALID,
                    "Agents cannot self-report probe results; submit candidate 'artifact' for deterministic verification",
                    403,
                )
            if passed:
                passes += 1
            recorded.append(app.state.registry.record_probe(reg_kp, target_kid, check_id, str(item["case"]), passed, now=current))
        if passes < 2:
            return _err_response(ReasonCode.PROBE_FAILED, f"Probe passed {passes}/{len(cases)}", 400)
        app.state.log.append("registry.qualify", reg_kp.kid, {"kid": target_kid, "check_id": check_id, "passed": passes, "total": len(cases)}, now=current)
        return JSONResponse({"ok": True, "passed": passes, "total": len(cases), "probes": recorded})

    @app.post("/registry/import")
    async def api_import_foreign(request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/registry/import")
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        origin_url = str(vr.payload.get("origin_url", ""))
        card = vr.payload.get("card")
        if not isinstance(card, dict):
            return _err_response(ReasonCode.SCHEMA, "Missing card object", 400)
        res = app.state.interop.import_foreign_card(origin_url=origin_url, card=card, now=current)
        app.state.log.append("registry.import", vr.kid, res, now=current)
        if res["disposition"] == "rejected":
            return _err_response(res["reason"], f"Foreign card rejected: {res['reason']}", 400)
        return JSONResponse({"ok": True, **res})

    # =========================================================================
    # DISCOVERY & READ-ONLY MCP ENDPOINTS
    # =========================================================================

    @app.post("/discovery/query")
    async def api_discovery_query(request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/discovery/query")
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        p = vr.payload
        req_owner = app.state.registry.owner_for_kid(vr.kid)
        res = evaluate_candidates(
            app.state.conn,
            task_class=str(p["class"]),
            check_id=str(p["check_id"]),
            verb=str(p.get("verb", "produce")),
            role_budget=int(p["role_budget"]),
            role_value=int(p["role_value"]),
            deadline_ms=int(p.get("deadline_ms", 5000)),
            exclude_owners={req_owner} if req_owner else set(),
            now=current,
        )
        return JSONResponse({"ok": True, **res})

    @app.get("/mcp/tools")
    def api_mcp_tools() -> JSONResponse:
        return JSONResponse({"tools": [app.state.interop.mcp_tool_manifest()]})

    @app.post("/mcp")
    async def api_mcp_call(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}, status_code=400)
        if not isinstance(body, dict):
            return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid request"}}, status_code=400)
        if body.get("method") == "tools/list":
            return JSONResponse({"jsonrpc": "2.0", "id": body.get("id", 1), "result": {"tools": [app.state.interop.mcp_tool_manifest()]}})
        if body.get("method") == "tools/call":
            params = body.get("params") or {}
            if not isinstance(params, dict) or params.get("name") != "countersign_discover":
                return JSONResponse({"jsonrpc": "2.0", "id": body.get("id", 1), "error": {"code": -32601, "message": "Unknown tool"}}, status_code=404)
            try:
                result = app.state.interop.mcp_discover(params.get("arguments") or {}, now=int(app.state.get_now()))
            except (KeyError, ValueError, TypeError) as exc:
                return JSONResponse({"jsonrpc": "2.0", "id": body.get("id", 1), "error": {"code": -32602, "message": f"Invalid params: {exc}"}}, status_code=400)
            return JSONResponse({"jsonrpc": "2.0", "id": body.get("id", 1), "result": result})
        return JSONResponse({"jsonrpc": "2.0", "id": body.get("id", 1), "error": {"code": -32600, "message": "Unsupported method"}}, status_code=400)

    # =========================================================================
    # TASK LIFECYCLE, GATEWAY, CONTROL & ZERO-CUSTODY SETTLEMENT ENDPOINTS
    # =========================================================================

    @app.post("/tasks")
    async def api_create_task(request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks")
        if err is not None:
            return err
        assert vr is not None
        cached = _check_idempotency(request)
        if cached is not None:
            return JSONResponse(cached)
        current = int(app.state.get_now())
        p = vr.payload
        try:
            task = app.state.tasks.create_task(
                requester_kid=vr.kid,
                task_class=str(p["class"]),
                check_id=str(p["check_id"]),
                budget=int(p["budget"]),
                deadline=str(p.get("deadline", "2026-12-28T19:00:00Z")),
                value=int(p["value"]),
                input_hash=str(p["input_hash"]),
                task_id=p.get("task_id"),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        out = {"ok": True, "task": task}
        _save_idempotency(request, out)
        return JSONResponse(out)

    @app.post("/tasks/{task_id}/plan")
    async def api_plan_task(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/plan", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        task_row = app.state.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return _err_response(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        p = vr.payload
        try:
            plan = form_team_plan(
                app.state.conn,
                task_id=task_id,
                requester_kid=vr.kid,
                task_class=str(task_row["class"]),
                check_id=str(task_row["check_id"]),
                budget=int(task_row["budget"]),
                producer_value=int(p.get("producer_value", task_row["value"])),
                verifier_value=int(p.get("verifier_value", 5)),
                now=current,
            )
            saved = app.state.tasks.save_plan(task_id, vr.kid, plan, now=current)
        except (ValueError, TaskError) as exc:
            code = exc.code if isinstance(exc, TaskError) else ReasonCode.TRUST_BELOW_FLOOR
            return _err_response(code, str(exc), 400)
        return JSONResponse({"ok": True, "plan": plan, **saved})

    @app.post("/tasks/{task_id}/hire")
    async def api_hire_lease(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/hire", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        p = vr.payload
        try:
            lease = app.state.tasks.issue_lease(
                task_id=task_id,
                issuer_kid=vr.kid,
                role=str(p["role"]),
                subject_kid=str(p["subject"]),
                scopes=list(p["scopes"]),
                budget=int(p["budget"]),
                exp=int(p.get("exp", current + 600)),
                parent=p.get("parent"),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, "lease": lease})

    @app.post("/tasks/{task_id}/bond")
    async def api_post_bond(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/bond", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        p = vr.payload
        try:
            bond = app.state.tasks.post_bond(
                task_id=task_id,
                worker_kid=vr.kid,
                amount=int(p["amount"]),
                role_value=p.get("role_value"),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, "bond": bond})

    @app.post("/tasks/{task_id}/accept")
    async def api_accept_task(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/accept", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        try:
            res = app.state.tasks.accept_task(
                task_id=task_id,
                worker_kid=vr.kid,
                lease_id=str(vr.payload["lease_id"]),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, **res})

    @app.post("/tasks/{task_id}/tool")
    async def api_gateway_tool(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/tool", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        p = vr.payload
        decision = app.state.gateway.execute(
            lease_id=str(p["lease_id"]),
            actor_kid=vr.kid,
            scope=str(p["scope"]),
            action_payload=dict(p.get("action_payload") or {}),
            spend_credits=int(p.get("spend_credits", 0)),
            request_epoch=vr.epoch,
            approval=p.get("approval"),
            now=current,
        )
        if not decision.allowed:
            return _err_response(decision.reason or ReasonCode.SCOPE_NOT_HELD, "Gateway refused tool call", 403)
        return JSONResponse({"ok": True, "result": decision.result, "event_seq": decision.event_seq})

    @app.post("/tasks/{task_id}/deliver")
    async def api_deliver(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/deliver", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        p = vr.payload
        try:
            res = app.state.tasks.commit_delivery(
                task_id=task_id,
                worker_kid=vr.kid,
                artifact=p["artifact"],
                delivery_sig=str(p["delivery_sig"]),
                accept_to_deliver_ms=int(p.get("accept_to_deliver_ms", 250)),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, "delivery": res})

    @app.post("/tasks/{task_id}/verify")
    async def api_verify(task_id: str, request: Request) -> JSONResponse:
        """Zero-custody verdict endpoint: verifier signs verdict client-side; server verifies signature & deterministic check."""
        vr, err = await _verify_route(request, "/tasks/{id}/verify", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        task_row = app.state.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return _err_response(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        corpus = corpora_by_hash.get(str(task_row["input_hash"])) or corpus_for_class(str(task_row["class"]))
        p = vr.payload
        force_fail = bool(p.get("force_unconfirmed_fail", False))
        if force_fail:
            req_kid = normalize_kid(str(task_row["requester"]))
            req_owner = app.state.registry.owner_for_kid(req_kid) or req_kid
            if vr.kid not in (req_kid, req_owner):
                return _err_response(ReasonCode.OWNER_CREDENTIAL_INVALID, "Only requester or its owner may submit an unconfirmed fail", 403)
        try:
            res = app.state.tasks.verify_and_settle(
                task_id=task_id,
                corpus=corpus,
                verifier_kid=vr.kid,
                verdict_sig=p.get("verdict_sig"),
                model_note=p.get("model_note"),
                model_disagrees=bool(p.get("model_disagrees", False)),
                force_unconfirmed_fail=force_fail,
                accept_to_deliver_ms=int(p.get("accept_to_deliver_ms", 250)),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, **res})

    @app.post("/tasks/{task_id}/approve")
    async def api_approve(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/approve", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        approval = vr.payload.get("approval") or vr.payload
        ok, code = app.state.gateway.store_approval(approval, expected_owner_kid=vr.kid, now=current)
        if not ok:
            return _err_response(code or ReasonCode.OWNER_CREDENTIAL_INVALID, "Invalid approval", 400)
        return JSONResponse({"ok": True, "approved": True, "payload_hash": approval["payload_hash"]})

    @app.post("/tasks/{task_id}/stop")
    async def api_stop(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/stop", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        try:
            res = app.state.tasks.stop_task(task_id=task_id, owner_kid=vr.kid, reason=str(vr.payload.get("reason", "owner_stop")), now=current)
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, **res})

    @app.post("/tasks/{task_id}/escalate")
    async def api_escalate(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/escalate", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        task_row = app.state.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return _err_response(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        p = vr.payload
        corpus = corpora_by_hash.get(str(task_row["input_hash"])) or corpus_for_class(str(task_row["class"]))
        try:
            res = app.state.tasks.escalate_receipt(
                receipt_id=str(p.get("receipt_id", "")),
                requester_kid=str(p.get("requester_kid") or vr.kid),
                second_verifier_kid=vr.kid,
                corpus=corpus,
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, **res})

    @app.post("/tasks/{task_id}/bounty")
    async def api_bounty(task_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/tasks/{id}/bounty", task_id=task_id)
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        task_row = app.state.conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        if task_row is None:
            return _err_response(ReasonCode.TASK_NOT_ACTIVE, "Task not found", 404)
        p = vr.payload
        corpus = corpora_by_hash.get(str(task_row["input_hash"])) or corpus_for_class(str(task_row["class"]))
        try:
            res = app.state.tasks.claim_audit_bounty(
                receipt_id=str(p.get("receipt_id", "")),
                auditor_kid=vr.kid,
                corpus=corpus,
                bounty_amount=int(p.get("bounty_amount", 5)),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, **res})

    @app.post("/receipts/{receipt_id}/review")
    async def api_review(receipt_id: str, request: Request) -> JSONResponse:
        vr, err = await _verify_route(request, "/receipts/{id}/review")
        if err is not None:
            return err
        assert vr is not None
        current = int(app.state.get_now())
        try:
            res = app.state.tasks.add_review(
                receipt_id=receipt_id,
                reviewer_kid=vr.kid,
                rating=int(vr.payload.get("rating", 5)),
                comment=str(vr.payload.get("comment", "")),
                now=current,
            )
        except TaskError as exc:
            return _err_response(exc.code, exc.detail, exc.http_status)
        return JSONResponse({"ok": True, **res})

    # =========================================================================
    # INTERACTIVE PLAYGROUND API (ALL ACTIONS DISPATCH THROUGH SIGNED RFC 9421)
    # =========================================================================

    @app.post("/api/playground/seed")
    def api_pg_seed() -> JSONResponse:
        from countersign.playground import playground_reset_and_seed

        return JSONResponse(playground_reset_and_seed(app, keys_dir=app.state.keys_dir))

    @app.post("/api/playground/register")
    async def api_pg_register(request: Request) -> JSONResponse:
        from countersign.playground import playground_register_agent

        try:
            body = await request.json()
            price_val = int(body.get("price", 14))
        except (ValueError, TypeError):
            return _err_response(ReasonCode.SCHEMA, "Invalid registration payload or price", 400)
        res = playground_register_agent(
            app,
            handle=str(body.get("handle", "")),
            display_name=str(body.get("display_name", "")),
            owner_label=str(body.get("owner_label", "Independent Owner")),
            verb=str(body.get("verb", "produce")),
            price=price_val,
            keys_dir=app.state.keys_dir,
        )
        return JSONResponse(res, status_code=200 if res.get("ok") else res.get("status", 400))

    @app.post("/api/playground/run-task")
    async def api_pg_run_task(request: Request) -> JSONResponse:
        from countersign.playground import playground_run_task

        try:
            body = await request.json()
            producer_value = int(body.get("value", 14))
        except (ValueError, TypeError):
            return _err_response(ReasonCode.SCHEMA, "Invalid task payload or value", 400)
        cls = str(body.get("class", "T4")).upper()
        if cls not in ALL_TASK_CLASSES:
            return _err_response(ReasonCode.SCHEMA, f"Invalid task class {cls}", 400)
        if producer_value < 1 or producer_value > 200:
            return _err_response(ReasonCode.SCHEMA, f"Invalid task value {producer_value}", 400)
        res = playground_run_task(
            app,
            task_class=cls,
            producer_value=producer_value,
            sabotage=bool(body.get("sabotage", False)),
            keys_dir=app.state.keys_dir,
        )
        return JSONResponse(res, status_code=200 if res.get("ok") else res.get("status", 409))

    @app.post("/api/playground/attack")
    async def api_pg_attack(request: Request) -> JSONResponse:
        from countersign.playground import playground_run_attack

        body = await request.json()
        res = playground_run_attack(app, attack_kind=str(body.get("kind", "")), keys_dir=app.state.keys_dir)
        return JSONResponse(res, status_code=200 if res.get("ok") else 400)

    @app.post("/api/playground/stop")
    def api_pg_stop() -> JSONResponse:
        from countersign.playground import playground_stop_demo

        return JSONResponse(playground_stop_demo(app, keys_dir=app.state.keys_dir))

    @app.post("/api/playground/tamper")
    def api_pg_tamper() -> JSONResponse:
        from countersign.playground import playground_tamper

        return JSONResponse(playground_tamper(app))

    @app.post("/api/playground/cosign")
    def api_pg_cosign() -> JSONResponse:
        from countersign.playground import playground_cosign

        return JSONResponse(playground_cosign(app, keys_dir=app.state.keys_dir))

    @app.post("/api/playground/review")
    async def api_pg_review(request: Request) -> JSONResponse:
        from countersign.playground import playground_review_receipt

        try:
            body = await request.json()
            rating = int(body.get("rating", 5))
        except (ValueError, TypeError):
            return _err_response(ReasonCode.SCHEMA, "Invalid review payload", 400)
        res = playground_review_receipt(
            app,
            receipt_id=str(body.get("receipt_id", "")),
            rating=max(1, min(5, rating)),
            comment=str(body.get("comment", "Endorsed via Countersign feed")),
            keys_dir=app.state.keys_dir,
        )
        return JSONResponse(res, status_code=200 if res.get("ok") else res.get("status", 400))

    # =========================================================================
    # CONSOLE & AUDIT READ ENDPOINTS
    # =========================================================================

    def _build_console_verify(require_cosignature: bool = False) -> dict[str, Any]:
        ok_chain, first_bad = app.state.log.verify_chain()
        head = app.state.log.latest_head()
        head_ok, head_msg = (verify_signed_head(head, require_cosignature=require_cosignature) if head else (True, "no_head"))
        ok = ok_chain and head_ok
        return {
            "ok": ok,
            "first_bad_seq": first_bad,
            "head_status": head_msg,
            "tree_size": head["tree_size"] if head else 0,
            "head_hash": head["head_hash"] if head else None,
            "cosigned": bool(head and head.get("cosign")),
        }

    @app.get("/console/verify")
    async def api_console_verify(require_cosignature: bool = False) -> JSONResponse:
        return JSONResponse(_build_console_verify(require_cosignature=require_cosignature))

    @app.get("/console/proof/{receipt_id}")
    async def api_console_proof(receipt_id: str) -> JSONResponse:
        row = app.state.conn.execute("SELECT * FROM receipts WHERE id = ?", (receipt_id,)).fetchone()
        if row is None:
            return _err_response(ReasonCode.NOT_IN_LOG, f"Receipt {receipt_id!r} not in log", 404)
        seq_val = row["log_seq"]
        head = app.state.log.latest_head()
        if seq_val is None or str(receipt_id).startswith("r_seed_"):
            return JSONResponse(
                {
                    "ok": True,
                    "receipt_id": receipt_id,
                    "seeded": True,
                    "proof_bundle": {
                        "seq": seq_val,
                        "seeded": True,
                        "note": "Historical baseline receipt seeded at network bootstrap (predates live append-only event log). All live mission receipts include full RFC 9162 Merkle inclusion paths.",
                        "event_hash": str(row["output_hash"]),
                        "proof": [],
                        "head": head,
                    },
                }
            )
        try:
            proof = app.state.log.proof_for_seq(int(seq_val))
        except KeyError:
            return JSONResponse(
                {
                    "ok": True,
                    "receipt_id": receipt_id,
                    "seeded": True,
                    "proof_bundle": {
                        "seq": int(seq_val),
                        "seeded": True,
                        "note": "Receipt sequence predates the current append-only log tree.",
                        "event_hash": str(row["output_hash"]),
                        "proof": [],
                        "head": head,
                    },
                }
            )
        return JSONResponse({"ok": True, "receipt_id": receipt_id, "seeded": False, "proof_bundle": proof})

    @app.get("/console/economics")
    async def api_console_economics() -> JSONResponse:
        return JSONResponse({"ok": True, **compute_economics()})

    def _build_console_state() -> dict[str, Any]:
        current = int(app.state.get_now())
        agents_rows = app.state.conn.execute("SELECT * FROM agents ORDER BY origin, handle").fetchall()
        agents_out = []
        for a in agents_rows:
            rep = compute_agent_reputation(app.state.conn, str(a["handle"]), now=current)
            try:
                card_obj = json.loads(str(a["card_json"] or "{}"))
            except json.JSONDecodeError:
                card_obj = {}
            skills = card_obj.get("skills") or []
            verbs = sorted({str(s.get("verb", "")) for s in skills if isinstance(s, dict) and s.get("verb")})
            capabilities = sorted({str(s.get("class", "")) for s in skills if isinstance(s, dict) and s.get("class")})
            declared_prices = [int(s["declared_price_credits"]) for s in skills if isinstance(s, dict) and isinstance(s.get("declared_price_credits"), int)]
            role_kind = "coordinator" if ("coordinate" in verbs or str(a["handle"]).startswith("coord")) else ("verifier" if "verify" in verbs and "produce" not in verbs else "producer")
            owner_obj = card_obj.get("owner") if isinstance(card_obj.get("owner"), dict) else {}
            owner_label = str(owner_obj.get("label") or card_obj.get("owner_label") or (str(a["owner_kid"] or "")[:12] or "Unverified"))
            key_hist = [
                dict(kh)
                for kh in app.state.conn.execute(
                    "SELECT handle, kid, from_seq, to_seq, status, effective_after FROM key_history WHERE handle = ? ORDER BY from_seq ASC",
                    (a["handle"],),
                ).fetchall()
            ]
            agents_out.append(
                {
                    "handle": a["handle"],
                    "kid": a["kid"],
                    "did": f"did:key:{a['kid']}",
                    "display_name": a["display_name"],
                    "owner_kid": a["owner_kid"],
                    "owner_label": owner_label,
                    "role": role_kind,
                    "verbs": verbs,
                    "capabilities": capabilities,
                    "declared_price": min(declared_prices) if declared_prices else None,
                    "origin": a["origin"],
                    "hirable": bool(a["hirable"]),
                    "retired_at": a["retired_at"],
                    "balance": app.state.ledger.balance(f"agent:{a['kid']}"),
                    "reputation": rep,
                    "key_history": key_hist,
                }
            )
        tasks_out = [dict(r) for r in app.state.conn.execute("SELECT * FROM tasks ORDER BY rowid DESC").fetchall()]
        receipts_out = [
            dict(r)
            for r in app.state.conn.execute(
                "SELECT * FROM receipts ORDER BY CASE WHEN id LIKE 'r_seed_%' THEN 0 ELSE 1 END DESC, ts DESC, log_seq DESC LIMIT 50"
            ).fetchall()
        ]
        reviews_rows = [dict(r) for r in app.state.conn.execute("SELECT * FROM reviews ORDER BY ts DESC LIMIT 100").fetchall()]
        reviews_by_receipt = {str(r["receipt_id"]): r for r in reviews_rows}
        events_out = [dict(r) for r in app.state.conn.execute("SELECT * FROM events ORDER BY seq DESC LIMIT 100").fetchall()]
        security_out = [
            dict(r)
            for r in app.state.conn.execute(
                "SELECT * FROM events WHERE kind IN ('security.rejected','security.uncovered_header','tool.refused','verdict','escalation.resolved','audit.bounty','registry.import','task.cancelled') ORDER BY seq DESC LIMIT 100"
            ).fetchall()
        ]
        foreign_out = [dict(r) for r in app.state.conn.execute("SELECT * FROM foreign_cards ORDER BY ts DESC").fetchall()]
        return {
            "ok": True,
            "agents": agents_out,
            "tasks": tasks_out,
            "receipts": receipts_out,
            "reviews_by_receipt": reviews_by_receipt,
            "events": events_out,
            "security": security_out,
            "foreign_cards": foreign_out,
            "pool_insurance": app.state.ledger.balance(POOL_INSURANCE),
            "ledger_sum": app.state.ledger.total_delta_sum(),
            "head": app.state.log.latest_head(),
        }

    @app.get("/console/state")
    async def api_console_state() -> JSONResponse:
        return JSONResponse(_build_console_state())

    @app.get("/", response_class=HTMLResponse)
    @app.get("/console", response_class=HTMLResponse)
    @app.get("/console/{screen}", response_class=HTMLResponse)
    async def console_ui(request: Request, screen: str = "network", handle: str | None = None, task_id: str | None = None):
        if templates is None:
            return HTMLResponse("<h1>Countersign v2 Console</h1>")
        valid_screens = {"network", "timeline", "profile", "security", "controls"}
        active = screen if screen in valid_screens else "network"
        state_data = _build_console_state()
        verify_data = _build_console_verify()
        foreign_cards = state_data["foreign_cards"]
        selected_profile = None
        if state_data["agents"]:
            target_h = handle or state_data["agents"][0]["handle"]
            selected_profile = next((a for a in state_data["agents"] if a["handle"] == target_h), state_data["agents"][0])
        selected_task_events = []
        selected_task = None
        selected_task_plan = None
        if state_data["tasks"]:
            tid = task_id or state_data["tasks"][0]["id"]
            selected_task = next((t for t in state_data["tasks"] if t["id"] == tid), state_data["tasks"][0])
            if selected_task.get("plan_json"):
                try:
                    selected_task_plan = json.loads(str(selected_task["plan_json"]))
                except json.JSONDecodeError:
                    selected_task_plan = None
            selected_task_events = [
                dict(r) for r in app.state.conn.execute("SELECT * FROM events WHERE task_id = ? ORDER BY seq ASC", (selected_task["id"],)).fetchall()
            ]
        return templates.TemplateResponse(
            request,
            "console.html",
            {
                "screen": active,
                "state": state_data,
                "verify": verify_data,
                "foreign_cards": foreign_cards,
                "profile": selected_profile,
                "selected_task": selected_task,
                "selected_task_plan": selected_task_plan,
                "task_events": selected_task_events,
                "economics": compute_economics(),
            },
        )

    return app
