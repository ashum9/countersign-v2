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

            # Network screen includes interactive SVG topology, teamwork stage, social feed, theater, inspector sheet & T4 task launcher
            net_html = client.get("/console/network").text
            assert 'id="trust-network-svg"' in net_html
            assert 'id="teamwork-stage"' in net_html
            assert 'id="social-feed-list"' in net_html
            assert 'id="mission-theater"' in net_html
            assert 'id="inspector-sheet"' in net_html
            assert 'id="kpi-agents-count">5<' in net_html
            assert "quarantined" not in net_html.split('id="kpi-tasks-sub"')[1].split("</div>")[0]
            assert "skill_audit.v1" in net_html

            # Console state returns real owner org labels (not truncated key strings), capabilities & reviews map
            state = client.get("/console/state").json()
            p1 = next(a for a in state["agents"] if a["handle"] == "producer-1")
            assert p1["owner_label"] == "Owner B"
            assert isinstance(p1["capabilities"], list) and len(p1["capabilities"]) > 0
            assert "reviews_by_receipt" in state
            # Live receipts must always sort above historical r_seed_* receipts
            assert not str(state["receipts"][0]["id"]).startswith("r_seed_")

            # Proof endpoint handles both live RFC 9162 receipts AND historical seeded receipts without 500
            live_rid = state["receipts"][0]["id"]
            pr_live = client.get(f"/console/proof/{live_rid}")
            assert pr_live.status_code == 200 and pr_live.json()["seeded"] is False
            assert pr_live.json()["proof_bundle"]["head"]["tree_size"] >= 1
            pr_seed = client.get("/console/proof/r_seed_producer-1_0")
            assert pr_seed.status_code == 200 and pr_seed.json()["seeded"] is True

            # Timeline screen shows structured discovery plan for T4 task
            tl_html = client.get("/console/timeline").text
            assert "Discovery Plan" in tl_html
            assert "producer-1" in tl_html

            # Security screen includes animated defense pipeline, T4 economics row & live attack lab buttons
            sec_html = client.get("/console/security").text
            assert 'id="attack-defense-stage"' in sec_html
            assert "skill_audit.v1" in sec_html
            assert 'data-attack-kind="bad_work_t4"' in sec_html

            # Controls screen includes animated 20-step kill switch conveyor, hold-to-stop & hash chain
            ctrl_html = client.get("/console/controls").text
            assert 'id="human-control-stage"' in ctrl_html
            assert 'id="hold-stop-trigger"' in ctrl_html
            assert 'id="stop-conveyor"' in ctrl_html
            assert 'id="chain-strip"' in ctrl_html

            # Verify offline CSS, JS, GSAP vendor bundle, and bespoke daylight images serve cleanly with zero external URLs
            css = client.get("/static/console.css")
            assert (
                css.status_code == 200
                and "color-scheme: light" in css.text
                and "--accent" in css.text
                and "--ease-in-out" in css.text
                and "[hidden]" in css.text
                and "transition: all" not in css.text
                and "https://" not in css.text
            )
            js = client.get("/static/console.js")
            assert (
                js.status_code == 200
                and "renderNetworkGraph" in js.text
                and "renderSocialFeed" in js.text
                and "playTeamworkAnimation" in js.text
                and "playAttackDefenseAnimation" in js.text
                and "playStopConveyorAnimation" in js.text
                and "pb.head?.tree_size" in js.text
                and "https://" not in js.text
            )
            assert client.get("/static/vendor/gsap.min.js").status_code == 200
            for img_name in ("hero-network.jpg", "hero-defense.jpg", "hero-control.jpg"):
                img_resp = client.get(f"/static/img/{img_name}")
                assert img_resp.status_code == 200 and len(img_resp.content) > 10_000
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

            # Live signed 5-star review on agent-007's receipt must carry weight=0.0 and zero score change
            rec_id = r_prob.json()["receipt_id"]
            r_rev = client.post(
                "/api/playground/review",
                json={"receipt_id": rec_id, "rating": 5, "comment": "Fast AST audit"},
            )
            assert r_rev.status_code == 200
            rev_body = r_rev.json()
            assert rev_body["weight"] == 0.0
            assert rev_body["score_before"] == rev_body["score_after"]
            assert rev_body["delta"] == 0.0
            # Duplicate review by same requester on same receipt is rejected cleanly (409)
            r_rev_dup = client.post(
                "/api/playground/review",
                json={"receipt_id": rec_id, "rating": 5, "comment": "Duplicate spam"},
            )
            assert r_rev_dup.status_code == 409
            assert r_rev_dup.json()["reason_code"] == "already_reviewed"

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
