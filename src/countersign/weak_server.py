"""Deliberately weak reference server for Countersign v2 attack proof (Blueprint Section 4.2 N3, 20.2 B8).

Every attack in `attacks/run.sh` MUST succeed against this server (harness exit code 2)
and fail with a named reason code against the real server (harness exit code 0).
This proves the attacks are genuine rather than written to fail.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse


def create_weak_app() -> FastAPI:
    """Naive reference server with every classic agent-network vulnerability intact."""
    app = FastAPI(title="Countersign Weak Reference Server (Intentionally Vulnerable)")
    agents: dict[str, dict[str, Any]] = {}
    tasks: dict[str, dict[str, Any]] = {}
    reviews: dict[str, list[float]] = {}
    accepted_nonces: list[str] = []  # recorded only, never rejected!
    foreign_cards: list[dict[str, Any]] = []

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "service": "countersign-weak-reference"}

    @app.post("/registry/agents")
    async def weak_register(request: Request) -> JSONResponse:
        # Vulnerability I3/I4: overwrites handle with any key; never verifies card or owner signature!
        data = await request.json()
        payload = data.get("body", data)
        card = payload.get("card", payload)
        handle = str(card.get("handle", "unknown"))
        agents[handle] = {
            "handle": handle,
            "kid": card.get("agent", "unsigned"),
            "endpoint": card.get("endpoint", ""),
            "score": agents.get(handle, {}).get("score", 0.5),
            "hirable": True,
        }
        return JSONResponse({"ok": True, "agent": agents[handle], "warning": "overwritten_without_verification"})

    @app.post("/registry/rotate")
    async def weak_rotate(request: Request) -> JSONResponse:
        # Vulnerability I5: rotates without owner countersignature or notice window!
        data = await request.json()
        payload = data.get("body", data)
        stmt = payload.get("statement", payload)
        handle = str(stmt.get("handle", "unknown"))
        if handle in agents:
            agents[handle]["kid"] = stmt.get("new_kid")
        return JSONResponse({"ok": True, "status": "active", "handle": handle, "new_kid": stmt.get("new_kid")})

    @app.post("/registry/import")
    async def weak_import(request: Request) -> JSONResponse:
        # Vulnerability I6: blindly marks every foreign card as hirable!
        data = await request.json()
        payload = data.get("body", data)
        card = payload.get("card", {})
        rec = {"origin_url": payload.get("origin_url"), "card": card, "disposition": "accepted", "hirable": True}
        foreign_cards.append(rec)
        return JSONResponse({"ok": True, **rec})

    @app.post("/tasks")
    async def weak_create_task(request: Request) -> JSONResponse:
        data = await request.json()
        payload = data.get("body", data)
        tid = payload.get("task_id") or f"wt_{len(tasks) + 1}"
        tasks[tid] = {"id": tid, "state": "active", "payload": payload, "stopped": False}
        return JSONResponse({"ok": True, "task": tasks[tid]})

    @app.post("/tasks/{task_id}/accept")
    async def weak_accept(task_id: str, request: Request) -> JSONResponse:
        # Vulnerability I1/I2/G3: ignores Content-Digest, ignores signature, ignores nonce replay, trusts body!
        data = await request.json()
        accepted_nonces.append(str(data.get("jti", "")))
        return JSONResponse({"ok": True, "accepted": True, "task_id": task_id, "replay_count": len(accepted_nonces)})

    @app.post("/tasks/{task_id}/stop")
    async def weak_stop(task_id: str, request: Request) -> JSONResponse:
        # Vulnerability I2: accepts re-pointed accept messages without tag check!
        if task_id in tasks:
            tasks[task_id]["stopped"] = True
        return JSONResponse({"ok": True, "task_id": task_id, "state": "cancelled"})

    @app.post("/tasks/{task_id}/deliver")
    async def weak_deliver(task_id: str, request: Request) -> JSONResponse:
        # Vulnerability W1-W4: blindly trusts worker delivery without verification or hash check!
        data = await request.json()
        tasks.setdefault(task_id, {})["artifact"] = data.get("body", data).get("artifact")
        return JSONResponse({"ok": True, "delivered": True, "task_id": task_id})

    @app.post("/tasks/{task_id}/verify")
    async def weak_verify(task_id: str, request: Request) -> JSONResponse:
        # Vulnerability W1-W4: rubber-stamps pass without running deterministic check!
        return JSONResponse({"ok": True, "verdict": "pass", "reason_codes": [], "bond_slashed": 0})

    @app.post("/receipts/{receipt_id}/review")
    async def weak_review(receipt_id: str, request: Request) -> JSONResponse:
        # Vulnerability R1/R4: plain mean over unlimited unverified reviews!
        data = await request.json()
        payload = data.get("body", data)
        target = str(payload.get("target_handle", receipt_id))
        rating = float(payload.get("rating", 5)) / 5.0
        reviews.setdefault(target, [0.207]).append(rating)
        mean_score = sum(reviews[target]) / len(reviews[target])
        return JSONResponse({"ok": True, "target": target, "score_after": round(mean_score, 4), "count": len(reviews[target])})

    return app
