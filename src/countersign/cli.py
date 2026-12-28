"""Command-line entrypoints for Countersign v2: reset, demo, economics, verify_receipt, serve."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from countersign.agents.runner import run_full_offline_demo
from countersign.config import DEFAULT_DB_PATH, DEFAULT_HOST, DEFAULT_PORT
from countersign.db import reset_runtime
from countersign.jcs import jcs_bytes
from countersign.log import compute_event_hash, verify_merkle_inclusion, verify_signed_head
from countersign.reputation import compute_economics


def main_reset() -> int:
    t0 = time.perf_counter()
    db_path = reset_runtime(DEFAULT_DB_PATH, clean_keys=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Countersign v2 runtime reset complete: {db_path} ({dt_ms:.1f} ms)")
    return 0


def main_demo() -> int:
    t0 = time.perf_counter()
    summary = run_full_offline_demo()
    elapsed = time.perf_counter() - t0
    print("=== Countersign v2 Offline Demo (3 Owners, 4 Task Classes, Synthetic Credits) ===")
    print("Note: Three simulated owners on one laptop; offline scripted policies; zero external API calls.\n")
    for task in summary["tasks"]:
        print(
            f"[{task['class']} · {task['check_id']}] task={task['task_id']} "
            f"producer={task['producer']} (alt={task['producer_alt']}) "
            f"verifier={task['verifier']} (probation={task['verifier_on_probation']}) "
            f"bond={task['bond_credits']} verdict={task['verdict']} "
            f"score: {task['score_before']:.3f} -> {task['score_after']:.3f} ({task['score_delta']:+.3f}) "
            f"receipt={task['receipt_id']} seq={task['log_seq']}"
        )
    v = summary["chain_verify"]
    print(
        f"\nLog verification: ok={v['ok']} tree_size={v['tree_size']} "
        f"ledger_sum={summary['ledger_sum']} pool:insurance={summary['pool_insurance']} "
        f"elapsed={elapsed:.2f}s"
    )
    print(f"Portable receipt exported: {summary['portable_receipt_path']}")
    print(f"Signed tree head exported: {summary['tree_head_path']}")
    return 0 if summary["ok"] else 1


def main_economics() -> int:
    econ = compute_economics()
    print("=== Countersign v2 Bond & Verification Economics (Computed Live) ===")
    print(
        f"BOND_FRAC={econ['bond_frac']:.2f} | NETWORK_FEE={econ['network_fee']:.2f} | "
        f"Break-even catch rate p* = {econ['break_even_p_star']:.3f} | "
        f"Controls: {econ['controls']['passed']}/{econ['controls']['total']} (0 false positives)\n"
    )
    print(f"{'Class':<6} {'Check ID':<18} {'Caught':<8} {'Measured p':<11} {'Break-even p*':<14} {'EV(v=200)':<10} {'Status'}")
    print("-" * 78)
    for r in econ["classes"]:
        status = "DETERRED" if r["deterred"] else "VULNERABLE"
        print(
            f"{r['class']:<6} {r['check_id']:<18} {r['caught']:>2}/{r['total']:<5} "
            f"{r['measured_catch_rate']:<11.3f} {r['break_even_p_star']:<14.3f} {r['ev_at_ref']:<10.1f} {status}"
        )
    print("\nBond sizing sensitivity (p*):")
    print("  " + " | ".join(f"bond={s['bond_frac']:.2f} -> p*={s['break_even_p_star']:.3f}" for s in econ["sensitivity"]))
    print("\nNamed verification residuals (honest misses):")
    for r in econ["classes"]:
        for esc in r["residuals"]:
            print(f"  - [{r['class']}] {esc['name']}: {esc['description']}")
    return 0


def verify_receipt_offline(
    receipt_path: Path,
    head_path: Path | None = None,
    *,
    require_cosignature: bool = False,
    expected_witness_kid: str | None = None,
) -> tuple[bool, str]:
    """Offline RFC 9162 inclusion + head signature + optional witness cosignature verifier."""
    try:
        bundle = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    except Exception as exc:
        return False, f"cannot_read_receipt:{exc}"

    head = bundle.get("head")
    if head_path is not None:
        try:
            head = json.loads(Path(head_path).read_text(encoding="utf-8"))
        except Exception as exc:
            return False, f"cannot_read_head:{exc}"
    if not isinstance(head, dict):
        return False, "missing_head"

    ok_head, head_msg = verify_signed_head(
        head,
        require_cosignature=require_cosignature,
        expected_witness_kid=expected_witness_kid,
    )
    if not ok_head:
        return False, head_msg

    try:
        recomputed_event_hash = compute_event_hash(
            str(bundle["event_prev_hash"]),
            int(bundle["seq"]),
            str(bundle["event_kind"]),
            str(bundle["event_actor"]),
            jcs_bytes(bundle["event_payload"]),
        )
    except Exception as exc:
        return False, f"event_hash_error:{exc}"

    if recomputed_event_hash != str(bundle.get("event_hash")):
        return False, "event_hash_mismatch"

    ok_incl = verify_merkle_inclusion(
        bytes.fromhex(recomputed_event_hash),
        int(bundle["leaf_index"]),
        int(head["tree_size"]),
        list(bundle["proof"]),
        str(head["root"]),
    )
    if not ok_incl:
        return False, "merkle_inclusion_failed"

    return True, "ok"


def main_verify_receipt(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="verify_receipt", description="Offline Countersign receipt verifier")
    parser.add_argument("receipt", help="Path to portable receipt proof bundle JSON")
    parser.add_argument("--head", default=None, help="Path to signed/cosigned tree head JSON")
    parser.add_argument("--require-cosignature", action="store_true", help="Require independent witness cosignature")
    parser.add_argument("--witness-kid", default=None, help="Optional expected witness kid")
    args = parser.parse_args(argv)

    ok, detail = verify_receipt_offline(
        Path(args.receipt),
        Path(args.head) if args.head else None,
        require_cosignature=args.require_cosignature,
        expected_witness_kid=args.witness_kid,
    )
    if ok:
        print("VALID")
        return 0
    print(f"INVALID: {detail}")
    return 1


def main_serve(host: str, port: int, weak: bool = False) -> int:
    import uvicorn

    from countersign.server import create_app
    from countersign.weak_server import create_weak_app

    app = create_weak_app() if weak else create_app()
    mode = "WEAK reference server" if weak else "Mission Control"
    print(f"Countersign v2 {mode} running at http://{host}:{port}/console/network (Ctrl+C to stop)", flush=True)
    uvicorn.run(app, host=host, port=port, log_level="warning")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="countersign")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("reset")
    sub.add_parser("demo")
    sub.add_parser("economics")
    p_srv = sub.add_parser("serve")
    p_srv.add_argument("--host", default=DEFAULT_HOST)
    p_srv.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_srv.add_argument("--weak", action="store_true")
    p_ver = sub.add_parser("verify-receipt")
    p_ver.add_argument("receipt")
    p_ver.add_argument("--head", default=None)
    p_ver.add_argument("--require-cosignature", action="store_true")
    p_ver.add_argument("--witness-kid", default=None)

    args = parser.parse_args(argv)
    if args.cmd == "reset":
        return main_reset()
    if args.cmd == "demo":
        return main_demo()
    if args.cmd == "economics":
        return main_economics()
    if args.cmd == "serve":
        return main_serve(args.host, args.port, weak=args.weak)
    if args.cmd == "verify-receipt":
        return main_verify_receipt(
            [
                args.receipt,
                *(["--head", args.head] if args.head else []),
                *(["--require-cosignature"] if args.require_cosignature else []),
                *(["--witness-kid", args.witness_kid] if args.witness_kid else []),
            ]
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
