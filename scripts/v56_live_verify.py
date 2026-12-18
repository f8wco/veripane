"""Live desktop verification suite for VeriPane v0.56.0 (Round 54 — 51 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 51st Zero-Coordinate Primitive `read_process_list` (read-only safe, zero command-line exposure):
   - Queries live Windows Toolhelp32 process table + `K32GetProcessMemoryInfo` (`explorer.exe` running +
     nonexistent process `expect_not_running=True`), asserting ZERO `cmdline`/`exe_path` keys leaked!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_process_list` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `brain/veripane_brain/som.py:build_som_elements` benchmarks vs `v0.55.0` baselines
   (`304.897 ms` UIA 2k×, `528.982 ms` UIA+OCR 2k×).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_process_list`, remote `safety_reset` denied) +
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
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.som import build_som_elements  # noqa: E402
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


def _bench_fast_som() -> dict[str, Any]:
    uia_els = [
        UiaElementInfo(
            name=f"Control {i % 25}",
            control_type="Button" if i % 3 == 0 else ("Edit" if i % 3 == 1 else "Text"),
            automation_id=f"aid_{i}",
            bbox_px=((i * 37) % 900, (i * 23) % 900, ((i * 37) % 900) + 60, ((i * 23) % 900) + 28),
            bbox_norm=((i * 37) % 900, (i * 23) % 900, ((i * 37) % 900) + 60, ((i * 23) % 900) + 28),
            is_enabled=True,
        )
        for i in range(60)
    ]
    ocr_els = [
        UiaElementInfo(
            name=f"OCR Word {i % 20}",
            control_type="Text",
            automation_id=f"ocr_{i}",
            bbox_px=((i * 41) % 900, (i * 29) % 900, ((i * 41) % 900) + 55, ((i * 29) % 900) + 22),
            bbox_norm=((i * 41) % 900, (i * 29) % 900, ((i * 41) % 900) + 55, ((i * 29) % 900) + 22),
            is_enabled=True,
        )
        for i in range(40)
    ]

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_uia = _med(lambda: [build_som_elements(uia_els, foreground_hwnd=1001, max_marks=60) for _ in range(2000)])
    t_mix = _med(
        lambda: [
            build_som_elements(uia_els, ocr_elements=ocr_els, foreground_hwnd=1001, max_marks=60)
            for _ in range(2000)
        ]
    )

    passed = bool(t_uia < 220.0 and t_mix < 420.0)
    return {
        "passed": passed,
        "som_uia_2k_60els_ms": round(t_uia, 3),
        "som_uia_speedup_vs_v055": round(304.897 / t_uia, 2),
        "som_uia_ocr_2k_100els_ms": round(t_mix, 3),
        "som_uia_ocr_speedup_vs_v055": round(528.982 / t_mix, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v56_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v56 live verification local grant",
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
        "version": "0.56.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v56-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 51st Primitive `read_process_list` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_process_list",
                    "name": "explorer.exe",
                    "match_mode": "exact",
                    "include_memory": True,
                    "require_running": True,
                    "expect_min_count": 1,
                },
                {
                    "kind": "read_process_list",
                    "name": "veripane_nonexistent_xyz_999.exe",
                    "match_mode": "exact",
                    "expect_not_running": True,
                },
            ],
            verify_after=False,
        )
        pl1 = ((r1.get("results") or [{}])[0]).get("process_list_result") or {}
        pl2 = ((r1.get("results") or [{}, {}])[1]).get("process_list_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v56_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_process_list",
                    "top_by_memory": True,
                    "max_items": 5,
                    "expect_min_count": 1,
                }
            ],
            verify_after=False,
        )
        ro_pl = ((ro_r.get("results") or [{}])[0]).get("process_list_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v56-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        all_items = list(pl1.get("items") or []) + list(ro_pl.get("items") or [])
        privacy_ok = all(
            ("cmdline" not in it and "exe_path" not in it and "command_line" not in it)
            for it in all_items
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 51
            and r1.get("ok") is True
            and pl1.get("status") == "ok"
            and pl1.get("is_running") is True
            and int(pl1.get("matched_count") or 0) >= 1
            and int(pl1.get("total_system_processes") or 0) >= 20
            and pl2.get("status") == "ok"
            and pl2.get("is_running") is False
            and privacy_ok
            and ro_r.get("ok") is True
            and int(ro_pl.get("returned_count") or 0) >= 1
            and cursor_moved_px == 0
        )
        report["tests"]["read_process_list_live_and_readonly"] = {
            "passed": t1_ok,
            "explorer_live_ms": pl1.get("elapsed_ms"),
            "explorer_matched_count": pl1.get("matched_count"),
            "explorer_working_set_mb": pl1.get("total_working_set_mb"),
            "total_system_processes": pl1.get("total_system_processes"),
            "nonexistent_assertion_ok": pl2.get("ok"),
            "privacy_zero_cmdline_or_path": privacy_ok,
            "readonly_top5_ok": ro_r.get("ok"),
            "readonly_top5_ms": ro_pl.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated som.py build_som_elements benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_som_builder_benchmark"] = _bench_fast_som()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_process_list", "name": "explorer.exe"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v56_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V56Run1」，在Edge搜「VeriPane v0.56 read_process_list」，用计算器算 56*5 并读回结果", "280"),
            ("在记事本写「V56Run2」，在Edge搜「VeriPane 51 primitives」，用计算器算 720+180 并读回结果", "900"),
            ("在记事本写「V56Run3」，在Edge搜「VeriPane fast SoM builder」，用计算器算 840-340 并读回结果", "500"),
            ("在记事本写「V56Run4」，在Edge搜「VeriPane Toolhelp32」，用计算器算 960/16 并读回结果", "60"),
            ("在记事本写「V56Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 56+44 并读回结果", "100"),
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
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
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
            "estop_blocked_read_process_list_status": estop_r.get("status"),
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

        report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass
        for pname in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", pname], capture_output=True)


if __name__ == "__main__":
    out = asyncio.run(run_all())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out.get("all_passed") else 1)
