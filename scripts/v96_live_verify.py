"""Live desktop verification suite for VeriPane v0.96.0 (Round 94 — 91 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 91st Zero-Coordinate Primitive `read_windows_certificate_store_and_trust_posture`:
   - Queries live Windows LocalMachine Root/CA/TrustedPublisher/Disallowed & CurrentUser MY store
     counts via Microsoft-signed `crypt32.dll` (`CertOpenStore` read-only), HKCU user custom root
     count, `CryptSvc` live service status via pre-bound `advapi32.dll` SCM, and non-elevated
     AuthRoot/WinTrust policies — zero elevation, zero screenshots, zero cursor movement, zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_certificate_store_and_trust_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. O(1) Low-Level Dispatch (`_LOW_LEVEL_ACTION_TYPES`) + Direct Rust `ACTION_VALIDATOR` +
   `AuditLogger` Post-Encode C-Speed Secret Gate + Playbook Linter O(1) `_RISK_AUDIT_KINDS` Guard
   + 100.0% Repo-Wide (`>= 207`, `0` unslotted) Slotted Dataclasses benchmark.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_certificate_store_and_trust_posture`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import dataclasses
import importlib
import inspect
import json
import os
import pkgutil
import statistics
import sys
import tempfile
import time
from ctypes import wintypes
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

import veripane_brain  # noqa: E402
import veripane_core_py  # noqa: E402
from veripane_brain.audit import _FAST_JSON_ENCODE, _sanitize  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import (  # noqa: E402
    _LOW_LEVEL_ACTION_TYPES,
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _RISK_AUDIT_KINDS, _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
from veripane_brain.protocol import ACTION_ADAPTER, ACTION_VALIDATOR  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_certificate_store_and_trust_posture  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_o1_dispatch_audit_and_slotted() -> dict[str, Any]:
    total_slotted = 0
    total_unslotted = 0
    for pkg in (veripane_core_py, veripane_brain):
        for m in pkgutil.iter_modules(pkg.__path__):
            mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
            for _cname, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                    continue
                if "__slots__" in obj.__dict__:
                    total_slotted += 1
                else:
                    total_unslotted += 1

    low_level_8 = [
        {"kind": "click", "x": 500, "y": 500, "button": "left", "clicks": 1},
        {"kind": "move", "x": 300, "y": 400},
        {"kind": "drag", "from_x": 100, "from_y": 100, "to_x": 500, "to_y": 500, "button": "left", "duration_ms": 200},
        {"kind": "scroll", "x": 500, "y": 500, "delta_x": 0, "delta_y": -360},
        {"kind": "type_text", "text": "Hello VeriPane"},
        {"kind": "hotkey", "keys": ["ctrl", "c"]},
        {"kind": "key_press", "key": "enter"},
        {"kind": "wait", "ms": 100},
    ]
    pb_low30 = {"name": "low30", "actions": (low_level_8 * 4)[:30]}

    def _med_ms(fn: Any, reps: int) -> float:
        for _ in range(25):
            fn()
        ts = []
        for _ in range(7):
            t0 = time.perf_counter()
            for _ in range(reps):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return round(ts[3], 3)

    adapter_ms = _med_ms(lambda: [ACTION_ADAPTER.validate_python(a) for a in low_level_8], 1000)
    direct_ms = _med_ms(lambda: [ACTION_VALIDATOR(a) for a in low_level_8], 1000)
    lint_low30_ms = _med_ms(lambda: validate_playbook_payload(pb_low30), 400)

    details_20 = {
        "requested_count": 20,
        "executed_count": 20,
        "ok": True,
        "results": [
            {
                "step": i + 1,
                "action": {"kind": "click", "x": 500, "y": 500, "button": "left"},
                "ok": True,
                "tier": "tier_0_default_open",
                "message": "dry_run",
                "verification": {"applicable": False, "ok": None, "status": "skipped", "metrics": {}},
            }
            for i in range(20)
        ],
    }

    def _audit_old() -> str:
        return _FAST_JSON_ENCODE({"details": _sanitize(details_20)})

    def _audit_new() -> str:
        enc = _FAST_JSON_ENCODE({"details": details_20})
        if "sk-" in enc or "AIza" in enc or "ghp_" in enc or "github_pat_" in enc:
            enc = _FAST_JSON_ENCODE({"details": _sanitize(details_20)})
        return enc

    audit_old_ms = _med_ms(_audit_old, 1000)
    audit_new_ms = _med_ms(_audit_new, 1000)

    sample_raw = read_win32_windows_certificate_store_and_trust_posture()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    ts_raw = []
    for _ in range(7):
        t0 = time.perf_counter()
        res_raw = read_win32_windows_certificate_store_and_trust_posture()
        assert isinstance(res_raw, dict)
        ts_raw.append((time.perf_counter() - t0) * 1000.0)
    ts_raw.sort()
    raw_cert_ms = round(ts_raw[3], 4)

    return {
        "passed": bool(
            total_slotted >= 207
            and total_unslotted == 0
            and direct_ms < adapter_ms
            and audit_new_ms < audit_old_ms
            and len(_LOW_LEVEL_ACTION_TYPES) == 8
            and len(_RISK_AUDIT_KINDS) == 9
        ),
        "repo_slotted_dataclass_count": total_slotted,
        "repo_unslotted_dataclass_count": total_unslotted,
        "uniform_read_dispatch_count": len(_UNIFORM_READ_DISPATCH),
        "uniform_control_dispatch_count": len(_UNIFORM_CONTROL_DISPATCH),
        "low_level_o1_types_count": len(_LOW_LEVEL_ACTION_TYPES),
        "action_adapter_8x1000_ms": adapter_ms,
        "action_validator_direct_8x1000_ms": direct_ms,
        "action_validator_speedup_x": round(adapter_ms / max(0.001, direct_ms), 2),
        "lint_low30_x400_ms": lint_low30_ms,
        "audit_cpu_recursive_x1000_ms": audit_old_ms,
        "audit_cpu_post_encode_x1000_ms": audit_new_ms,
        "audit_cpu_speedup_x": round(audit_old_ms / max(0.001, audit_new_ms), 2),
        "raw_cert_store_posture_warm_ms": raw_cert_ms,
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v96_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v96 live verification local grant",
            selected_scope="all",
            selected_duration="session",
            dialog_shown=False,
        )

    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=True,
        enable_overlay=False,
        enable_hud=False,
        audit_log_path=tmp_dir / "audit.jsonl",
        memory_path=tmp_dir / "mem.json",
        consent_handler=_local_approve,
    )

    report: dict[str, Any] = {
        "host": os.environ.get("COMPUTERNAME", "unknown"),
        "version": "0.96.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v96-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 91st Primitive `read_windows_certificate_store_and_trust_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_certificate_store_and_trust_posture",
                    "expect_trust_store_healthy": True,
                    "expect_cryptsvc_running": True,
                    "expect_root_auto_update_enabled": True,
                    "expect_min_lm_root_ca_count": 10,
                }
            ],
            verify_after=False,
        )
        cs1 = ((r1.get("results") or [{}])[0]).get("certificate_trust_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v96_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_certificate_store_and_trust_posture"}],
            verify_after=False,
        )
        ro_cs = ((ro_r.get("results") or [{}])[0]).get("certificate_trust_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v96-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(cs1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("cn=", "ou=", "thumbprint", "serial", "digicert", "globalsign", "verisign", "@", "c:\\")
        )
        t1_ok = bool(
            r1.get("ok")
            and cs1.get("ok")
            and ro_r.get("ok")
            and ro_cs.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and cs1.get("cryptsvc_service_state") == "running"
            and int(cs1.get("lm_root_ca_count") or 0) >= 10
            and cs1.get("trust_store_healthy") is True
            and len(_SEMANTIC_PARSERS) >= 91
        )
        report["tests"]["read_windows_certificate_store_and_trust_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(cs1.get("elapsed_ms") or 0.0), 2),
            "cryptsvc_service_state": cs1.get("cryptsvc_service_state"),
            "cryptsvc_start_type": cs1.get("cryptsvc_start_type"),
            "lm_root_ca_count": cs1.get("lm_root_ca_count"),
            "lm_intermediate_ca_count": cs1.get("lm_intermediate_ca_count"),
            "lm_trusted_publisher_count": cs1.get("lm_trusted_publisher_count"),
            "lm_disallowed_cert_count": cs1.get("lm_disallowed_cert_count"),
            "user_custom_root_ca_count": cs1.get("user_custom_root_ca_count"),
            "user_personal_cert_count": cs1.get("user_personal_cert_count"),
            "root_auto_update_enabled": cs1.get("root_auto_update_enabled"),
            "disallowed_cert_auto_update_enabled": cs1.get("disallowed_cert_auto_update_enabled"),
            "strict_authenticode_padding_check_enabled": cs1.get("strict_authenticode_padding_check_enabled"),
            "trust_store_healthy": cs1.get("trust_store_healthy"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_cs.get("ok")),
            "readonly_ms": round(float(ro_cs.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: O(1) Low-Level Dispatch, Post-Encode Audit Gate & 207 Slotted
        # ------------------------------------------------------------------
        report["tests"]["o1_dispatch_audit_gate_and_slotted_bench"] = _bench_o1_dispatch_audit_and_slotted()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_certificate_store_and_trust_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v96_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V96Run1」，在Edge搜「VeriPane v0.96 91 Primitives」，用计算器算 96*5 并读回结果", "480"),
            ("在记事本写「V96Run2」，在Edge搜「VeriPane read_windows_certificate_store_and_trust_posture」，用计算器算 515+5 并读回结果", "520"),
            ("在记事本写「V96Run3」，在Edge搜「VeriPane O1 low-level dispatch audit gate」，用计算器算 940+20 并读回结果", "960"),
            ("在记事本写「V96Run4」，在Edge搜「VeriPane crypt32 CryptSvc trust posture」，用计算器算 1440/15 并读回结果", "96"),
            ("在记事本写「V96Run5」，在Edge搜「VeriPane 91 zero-coord primitives」，用计算器算 91+9 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for idx, (g, exp_calc) in enumerate(goals, 1):
            t0 = time.perf_counter()
            res = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dur = round((time.perf_counter() - t0) * 1000.0, 1)
            subs = res.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            rb = str(calc_sub.get("readback", ""))
            ok_r = bool(res.get("ok")) and bool(res.get("all_passed")) and (exp_calc in rb)
            runs.append({"run": idx, "ok": ok_r, "duration_ms": dur, "calc_readback": rb})
        prompts_after = runtime._one_time_prompt_count + runtime._danger_prompt_count
        pass_cnt = sum(1 for r in runs if r["ok"])
        warm_durs = [r["duration_ms"] for r in runs[1:]]

        await runtime.shutdown()
        await asyncio.sleep(0.35)
        edge_after = _count_proc_windows("msedge.exe")
        warm_edge_closed = edge_after <= edge_before

        t3_ok = bool(
            es_status == "blocked_by_emergency_stop"
            and rem_status == "denied_remote_reset"
            and pass_cnt == 5
            and (prompts_after - prompts_before) == 0
            and warm_edge_closed
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_status": es_status,
            "remote_safety_reset_status": rem_status,
            "local_safety_reset_ok": bool(loc_reset.get("ok")),
            "three_app_pass_count": pass_cnt,
            "three_app_total": len(runs),
            "prompt_delta": prompts_after - prompts_before,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_min_ms": min(warm_durs),
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_max_ms": max(warm_durs),
            "runs": runs,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
        }

        report["all_passed"] = all(bool(v.get("passed")) for v in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


def main() -> int:
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
