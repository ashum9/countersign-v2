"""Block B11 verification gate: Five-screen Mission Control console renders strictly from log/DB with zero external CDNs."""

from __future__ import annotations

import warnings
from pathlib import Path

warnings.filterwarnings("ignore", message=".*starlette.testclient.*", category=DeprecationWarning)
from fastapi.testclient import TestClient

from countersign.agents.runner import BASE_URL, run_task_class_demo, seed_network
from countersign.db import reset_runtime
from countersign.server import create_app


def test_b11_all_five_console_screens_render_from_log_offline(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    art_dir = tmp_path / "artifacts"
    keys_dir = tmp_path / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    app = create_app(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir)
    try:
        with TestClient(app, base_url=BASE_URL) as client:
            keys = seed_network(app, client, keys_dir=keys_dir)
            run_task_class_demo(app, client, keys, "T1")
            run_task_class_demo(app, client, keys, "T4")

            for screen, expected_marker in (
                ("network", "Network Registry"),
                ("timeline", "Task Timeline"),
                ("profile", "Score Decomposition"),
                ("security", "Security Screen"),
                ("controls", "Owner Controls"),
            ):
                resp = client.get(f"/console/{screen}")
                assert resp.status_code == 200
                html = resp.text
                assert expected_marker in html
                # Verify strictly offline: zero external script/stylesheet URLs!
                assert "https://" not in html and "http://cdn" not in html
                assert "CHAIN VALID" in html
                # Native dialog modal for live agent registration (no role="dialog" / aria-modal)
                assert '<dialog id="register-dialog"' in html
                assert 'role="dialog"' not in html and 'aria-modal=' not in html

            # Network screen includes interactive SVG topology & T4 task launcher
            net_html = client.get("/console/network").text
            assert 'id="trust-network-svg"' in net_html
            assert "skill_audit.v1" in net_html

            # Timeline screen shows structured discovery plan for T4 task
            tl_html = client.get("/console/timeline").text
            assert "Discovery Plan" in tl_html
            assert "producer-1" in tl_html

            # Security screen includes T4 economics row & live attack lab buttons
            sec_html = client.get("/console/security").text
            assert "skill_audit.v1" in sec_html
            assert 'data-attack-kind="bad_work_t4"' in sec_html

            # Verify offline CSS & JS assets serve cleanly with zero external URLs
            css = client.get("/static/console.css")
            assert css.status_code == 200 and "--accent" in css.text and "[hidden]" in css.text and "https://" not in css.text
            js = client.get("/static/console.js")
            assert js.status_code == 200 and "renderNetworkGraph" in js.text and "pb.head?.tree_size" in js.text and "https://" not in js.text
    finally:
        app.state.conn.close()


def test_b11_console_playground_controls_work_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "countersign.db"
    art_dir = tmp_path / "artifacts"
    keys_dir = tmp_path / "keys"
    reset_runtime(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir, clean_keys=True)
    app = create_app(db_path=db_path, artifacts_dir=art_dir, keys_dir=keys_dir)
    try:
        with TestClient(app, base_url=BASE_URL) as client:
            assert client.post("/api/playground/seed", json={}).status_code == 200
            r_reg = client.post(
                "/api/playground/register",
                json={"handle": "agent-007", "display_name": "Agent 007", "owner_label": "Owner F", "verb": "produce", "price": 5},
            )
            assert r_reg.status_code == 200 and r_reg.json()["handle"] == "agent-007"

            # Profile & Network screens reflect newly minted agent-007
            prof = client.get("/console/profile?handle=agent-007")
            assert prof.status_code == 200 and "agent-007" in prof.text and "Handle Key History" in prof.text

            # At 5 cr Newcomer Probation tier, agent-007 gets hired and earns its first receipt!
            r_prob = client.post("/api/playground/run-task", json={"class": "T4", "value": 5, "sabotage": False})
            assert r_prob.status_code == 200
            assert r_prob.json()["producer"] == "agent-007"
            assert r_prob.json()["verdict"] == "pass"
            assert r_prob.json()["score_after"] > 0.0

            # Live sabotaged T4 task + live cosign + live stop + live tamper detection
            r_t4 = client.post("/api/playground/run-task", json={"class": "T4", "sabotage": True})
            assert r_t4.status_code == 200 and r_t4.json()["recovery_attempt"]["verdict"] == "pass"

            # Repeated sabotages dropping both producers below trust floor return structured 409 (never 500)
            saw_409 = False
            for _ in range(6):
                r_try = client.post("/api/playground/run-task", json={"class": "T4", "sabotage": True})
                if r_try.status_code == 409:
                    assert r_try.json()["reason_code"] == "trust_below_floor"
                    saw_409 = True
                    break
            assert saw_409, "Expected clean 409 trust_below_floor after repeated bond slashes"

            r_cosign = client.post("/api/playground/cosign", json={})
            assert r_cosign.status_code == 200 and r_cosign.json()["offline_verify"]["valid"] is True
            assert "COSIGNED" in client.get("/console/controls").text

            r_stop = client.post("/api/playground/stop", json={})
            assert r_stop.status_code == 200 and r_stop.json()["executed_after_stop"] == 0

            r_tamper = client.post("/api/playground/tamper", json={})
            assert r_tamper.status_code == 200 and r_tamper.json()["chain_ok"] is False
            assert "TAMPER AT seq=" in client.get("/console/controls").text
    finally:
        app.state.conn.close()
