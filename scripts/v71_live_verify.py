"""Live desktop verification suite for VeriPane v0.71.0 (Round 69 — 66 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 66th Zero-Coordinate Primitive `read_default_apps` (curated 13-target standard desktop whitelist, zero path PII):
   - Queries live Microsoft-signed `shlwapi.dll` (`AssocQueryStringW`).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_default_apps` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated pre-bound DLL + TLS telemetry benchmarks vs `v0.70.0` baselines (200× each):
   - `read_win32_clipboard_meta` (baseline `16.019 ms`)
   - `read_win32_system_locale` (baseline `12.425 ms`)
   - `read_win32_screen_orientation` (baseline `10.018 ms`)
   - `read_win32_cursor_state` (baseline `8.224 ms`)
   - `read_win32_input_devices` (baseline `11.837 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_default_apps`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
import statistics
import subprocess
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

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py import uia as core_uia  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_5_telemetry() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            for _ in range(n):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_cl = _med(core_uia.read_win32_clipboard_meta, 200)
    t_lc = _med(core_uia.read_win32_system_locale, 200)
    t_or = _med(core_uia.read_win32_screen_orientation, 200)
    t_cu = _med(core_uia.read_win32_cursor_state, 200)
    t_in = _med(core_uia.read_win32_input_devices, 200)

    passed = bool(t_cl < 6.5 and t_lc < 6.5 and t_or < 5.5 and t_cu < 5.0 and t_in < 7.5)
    return {
        "passed": passed,
        "read_win32_clipboard_meta_200x_ms": round(t_cl, 3),
        "read_win32_clipboard_meta_speedup_vs_v070": round(16.019 / t_cl, 2),
        "read_win32_system_locale_200x_ms": round(t_lc, 3),
        "read_win32_system_locale_speedup_vs_v070": round(12.425 / t_lc, 2),
        "read_win32_screen_orientation_200x_ms": round(t_or, 3),
        "read_win32_screen_orientation_speedup_vs_v070": round(10.018 / t_or, 2),
        "read_win32_cursor_state_200x_ms": round(t_cu, 3),
        "read_win32_cursor_state_speedup_vs_v070": round(8.224 / t_cu, 2),
        "read_win32_input_devices_200x_ms": round(t_in, 3),
        "read_win32_input_devices_speedup_vs_v070": round(11.837 / t_in, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v71_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v71 live verification local grant",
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
        "version": "0.71.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v71-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 66th Primitive `read_default_apps` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_default_apps", "expect_handled": ["https", ".txt"]}],
            verify_after=False,
        )
        da1 = ((r1.get("results") or [{}])[0]).get("default_apps_result") or {}

        runtime.auth.revoke_one_time(reason="v71_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_default_apps", "targets": ["https", ".pdf", ".txt"]}],
            verify_after=False,
        )
        ro_da = ((ro_r.get("results") or [{}])[0]).get("default_apps_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v71-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(da1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("c:\\users", "program files", "appdata", ".exe"))
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) >= 66
            and r1.get("ok") is True
            and da1.get("status") == "ok"
            and int(da1.get("checked_count") or 0) == 13
            and bool(da1.get("default_browser"))
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_da.get("status") == "ok"
            and int(ro_da.get("checked_count") or 0) == 3
            and cursor_moved_px == 0
        )
        report["tests"]["read_default_apps_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": da1.get("elapsed_ms"),
            "checked_count": da1.get("checked_count"),
            "handled_count": da1.get("handled_count"),
            "unhandled_count": da1.get("unhandled_count"),
            "default_browser": da1.get("default_browser"),
            "default_email_client": da1.get("default_email_client"),
            "default_pdf_viewer": da1.get("default_pdf_viewer"),
            "default_text_editor": da1.get("default_text_editor"),
            "privacy_zero_path_pii": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_da.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated 5 telemetry benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_5_telemetry_benchmark"] = _bench_fast_5_telemetry()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_default_apps"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v71_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V71Run1」，在Edge搜「VeriPane v0.71 66 primitives」，用计算器算 71*5 并读回结果", "355"),
            ("在记事本写「V71Run2」，在Edge搜「VeriPane read_default_apps」，用计算器算 710+290 并读回结果", "1000"),
            ("在记事本写「V71Run3」，在Edge搜「VeriPane AssocQueryStringW」，用计算器算 980-270 并读回结果", "710"),
            ("在记事本写「V71Run4」，在Edge搜「VeriPane 4.35x clipboard meta」，用计算器算 1136/16 并读回结果", "71"),
            ("在记事本写「V71Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 71+29 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (
                exp_calc in str(calc_sub.get("readback", ""))
            )
            runs.append(
                {
                    "run": i,
                    "ok": ok_r,
                    "duration_ms": dt_ms,
                    "calc_readback": calc_sub.get("readback", ""),
                    **(
                        {"failed_subtasks": [s for s in subs if not s.get("ok")]}
                        if not ok_r
                        else {}
                    ),
                }
            )
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])

        await runtime.shutdown()
        await asyncio.sleep(0.25)
        edge_after = _count_proc_windows("msedge.exe")
        warm_edge_closed = edge_after <= edge_before

        t3_ok = bool(
            estop_r.get("status") == "blocked_by_emergency_stop"
            and remote_reset.get("status") == "denied_remote_reset"
            and local_reset.get("ok") is True
            and pass_cnt == 5
            and prompt_delta == 0
            and warm_edge_closed
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_defapps_status": estop_r.get("status"),
            "remote_safety_reset_status": remote_reset.get("status"),
            "local_safety_reset_ok": local_reset.get("ok"),
            "three_app_pass_count": pass_cnt,
            "three_app_total": 5,
            "prompt_delta": prompt_delta,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": min(warm_lat) if warm_lat else 0.0,
            "warm_max_ms": max(warm_lat) if warm_lat else 0.0,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
            "runs": runs,
        }
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass
        for proc in ("Notepad.exe", "CalculatorApp.exe"):
            try:
                subprocess.run(["taskkill", "/F", "/IM", proc], capture_output=True, timeout=5)
            except Exception:
                pass

    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
    return report


def main() -> None:
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    sys.exit(0 if rep["all_passed"] else 1)


if __name__ == "__main__":
    main()
