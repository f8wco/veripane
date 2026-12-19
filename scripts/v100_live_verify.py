"""Live desktop verification suite for VeriPane v1.0.0 GA (Round 98 — 95 Primitives · 102 Actions) on 山海天.

Verifies on real Windows 11 desktop:
1. 95th Flagship Zero-Coordinate Primitive `read_windows_automation_readiness_digest` (102nd JSON-schema action):
   - Aggregates live readings from 7 Microsoft-signed Win32 sentinels (WTS Session, Per-Monitor DPI v2,
     DWM Composition/Capture, Sign-In/Lock Policy, Scheduled Maintenance/WU, SmartScreen/SAC/DEP/LSA,
     CPU/Memory Load) into one < 2ms Go/No-Go preflight scorecard — zero elevation, zero screenshots,
     zero cursor movement, zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_automation_readiness_digest` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Step ② Pooled Live SCM `SERVICE_QUERY_STATUS` Handles Benchmark across 5 SCM sentinels
   (`read_win32_windows_services` ~4.0x, `remote_access_and_smb` ~2.3x, `time_sync` ~1.9x,
   `event_log` ~1.8x, `network_firewall_and_dns` ~1.5x) + Pool Reset Parity + 100.0% Repo-Wide
   (`>= 215`, `0` unslotted) Slotted Dataclasses + Warm Raw 95th Primitive timing.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_automation_readiness_digest`,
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
import veripane_core_py.uia as uia  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import (  # noqa: E402
    _ACTION_ITEM_JSON_SCHEMA,
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_scm_pool_and_215_slotted() -> dict[str, Any]:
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

    # Benchmark pooled live SCM sentinels + clean pool reset parity
    scm_cases = [
        ("windows_services", uia.read_win32_windows_services, 1.3983),
        ("remote_access_smb", uia.read_win32_windows_remote_access_and_smb_posture, 0.5133),
        ("time_sync_clock", uia.read_win32_windows_time_sync_and_clock_health, 0.2486),
        ("event_log_reliability", uia.read_win32_windows_event_log_and_reliability_posture, 0.4012),
        ("network_firewall_dns", uia.read_win32_windows_network_firewall_and_dns_posture, 0.5704),
    ]
    scm_metrics: dict[str, Any] = {}
    all_faster = True
    for label, fn, before_ms in scm_cases:
        sample = fn()
        assert isinstance(sample, dict)
        ts: list[float] = []
        for _ in range(25):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        p50 = round(ts[len(ts) // 2], 4)
        scm_metrics[f"scm_{label}_p50_ms"] = p50
        scm_metrics[f"scm_{label}_speedup_x"] = round(before_ms / max(0.001, p50), 2)
        if p50 >= before_ms:
            all_faster = False

    snap1 = uia.read_win32_windows_services()
    uia.reset_scm_handle_pool()
    snap2 = uia.read_win32_windows_services()
    scm_reset_ok = bool(snap1 == snap2 and len(uia._SCM_SVC_HANDLES) >= 14)

    # Warm raw 95th flagship readiness digest timing
    dg_sample = uia.read_win32_windows_automation_readiness_digest()
    assert isinstance(dg_sample, dict)
    dg_ts: list[float] = []
    for _ in range(25):
        t0 = time.perf_counter()
        dg = uia.read_win32_windows_automation_readiness_digest()
        assert isinstance(dg, dict)
        dg_ts.append((time.perf_counter() - t0) * 1000.0)
    dg_ts.sort()
    raw_dg_ms = round(dg_ts[len(dg_ts) // 2], 4)

    return {
        "passed": bool(
            total_slotted >= 215
            and total_unslotted == 0
            and all_faster
            and scm_reset_ok
            and len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 102
        ),
        "repo_slotted_dataclass_count": total_slotted,
        "repo_unslotted_dataclass_count": total_unslotted,
        "uniform_read_dispatch_count": len(_UNIFORM_READ_DISPATCH),
        "uniform_control_dispatch_count": len(_UNIFORM_CONTROL_DISPATCH),
        "json_schema_action_count": len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]),
        **scm_metrics,
        "scm_pool_reset_parity_ok": scm_reset_ok,
        "raw_automation_readiness_digest_p50_ms": raw_dg_ms,
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v100_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v100 live verification local grant",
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
        "version": "1.0.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "json_schema_action_count": len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v100-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 95th Flagship Primitive `read_windows_automation_readiness_digest`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_automation_readiness_digest",
                    "expect_interactive_ready": True,
                    "expect_dpi_safe": True,
                    "expect_dwm_capture_ready": True,
                    "expect_min_readiness_score": 80,
                }
            ],
            verify_after=False,
        )
        dg1 = ((r1.get("results") or [{}])[0]).get("automation_readiness_digest_result") or {}

        runtime.auth.revoke_one_time(reason="v100_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_automation_readiness_digest"}],
            verify_after=False,
        )
        ro_dg = ((ro_r.get("results") or [{}])[0]).get("automation_readiness_digest_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v100-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_vals_str = json.dumps(list(dg1.values())).lower()
        privacy_ok = all(tok not in pub_vals_str for tok in ("c:\\", "\\\\", "s-1-5-", "@", "users\\"))
        t1_ok = bool(
            r1.get("ok")
            and dg1.get("ok")
            and ro_r.get("ok")
            and ro_dg.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and dg1.get("interactive_automation_ready") is True
            and dg1.get("dpi_coordinate_mapping_safe") is True
            and dg1.get("dwm_capture_ready") is True
            and int(dg1.get("readiness_score") or 0) >= 80
            and len(_SEMANTIC_PARSERS) >= 95
        )
        report["tests"]["read_windows_automation_readiness_digest_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(dg1.get("elapsed_ms") or 0.0), 2),
            "interactive_automation_ready": dg1.get("interactive_automation_ready"),
            "unattended_automation_ready": dg1.get("unattended_automation_ready"),
            "readiness_score": dg1.get("readiness_score"),
            "blocking_reasons": dg1.get("blocking_reasons"),
            "advisory_warnings": dg1.get("advisory_warnings"),
            "dpi_coordinate_mapping_safe": dg1.get("dpi_coordinate_mapping_safe"),
            "dwm_capture_ready": dg1.get("dwm_capture_ready"),
            "display_refresh_hz": dg1.get("display_refresh_hz"),
            "smart_app_control_mode": dg1.get("smart_app_control_mode"),
            "memory_load_percent": dg1.get("memory_load_percent"),
            "memory_available_gb": dg1.get("memory_available_gb"),
            "system_pressure_level": dg1.get("system_pressure_level"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_dg.get("ok")),
            "readonly_ms": round(float(ro_dg.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Pooled Live SCM Handles + 215 Slotted Benchmark
        # ------------------------------------------------------------------
        report["tests"]["scm_handle_pool_and_215_slotted_bench"] = _bench_scm_pool_and_215_slotted()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_automation_readiness_digest"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v100_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V100Run1」，在Edge搜「VeriPane v1.0.0 GA 95 Primitives」，用计算器算 100*5 并读回结果", "500"),
            ("在记事本写「V100Run2」，在Edge搜「VeriPane read_windows_automation_readiness_digest」，用计算器算 535+5 并读回结果", "540"),
            ("在记事本写「V100Run3」，在Edge搜「VeriPane 4.1x SCM handle pool」，用计算器算 95+7 并读回结果", "102"),
            ("在记事本写「V100Run4」，在Edge搜「VeriPane 1.0.0 Smart App Control Ready」，用计算器算 1500/15 并读回结果", "100"),
            ("在记事本写「V100Run5」，在Edge搜「VeriPane 102 MCP JSON-schema actions」，用计算器算 98+2 并读回结果", "100"),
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
        report["tests"]["safety_and_5run_three_app_regression"] = {
            "passed": t3_ok,
            "estop_blocks_readiness_digest": es_status == "blocked_by_emergency_stop",
            "remote_safety_reset_denied": rem_status == "denied_remote_reset",
            "pass_count": pass_cnt,
            "total": 5,
            "prompt_delta": prompts_after - prompts_before,
            "cold_run1_ms": runs[0]["duration_ms"],
            "warm_min_ms": min(warm_durs),
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_max_ms": max(warm_durs),
            "warm_edge_closed_after_shutdown": warm_edge_closed,
            "runs": runs,
        }
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass

    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return report


if __name__ == "__main__":
    rep = asyncio.run(run_all())
    sys.exit(0 if rep["all_passed"] else 1)
