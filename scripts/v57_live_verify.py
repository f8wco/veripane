"""Live desktop verification suite for VeriPane v0.57.0 (Round 55 — 52 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 52nd Zero-Coordinate Primitive `read_disk_space` (read-only safe, zero label/serial/UNC exposure):
   - Queries live Windows `kernel32.dll` `C:` drive (`require_drive=True, expect_min_free_gb=1.0`) +
     all fixed drives, asserting ZERO `volume_label`/`serial_number`/`unc_path` keys leaked!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_disk_space` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `brain/veripane_brain/nl_planner.py` 100%-uncached benchmarks vs `v0.56.0` baselines
   (`154.742 ms` for 3,000 unique `parse_natural_goal`, `16.850 ms` for 2,000 unique `eval_math_expression`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_disk_space`, remote `safety_reset` denied) +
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
from veripane_brain.nl_planner import (  # noqa: E402
    eval_math_expression,
    parse_chinese_number,
    parse_natural_goal,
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


def _bench_fast_nl_planner() -> dict[str, Any]:
    goals = (
        [f"在记事本写「Run {i}」，在Edge搜「VeriPane {i}」，用计算器算 {1000+i}*{2+(i%9)} 并读回结果" for i in range(1000)]
        + [f"呃那个麻烦你帮我记一下明天开会{i}点，哦对了顺便上网查查北京天气{i}度，最后算一下{2000+i}加{300+i}等于多少呀" for i in range(1000)]
        + [f"please jot down note {i} in notepad, then search for benchmark {i} on edge, and calculate {3000+i} times {3+(i%7)}" for i in range(1000)]
    )
    exprs = [f"{1000+i}*{2+(i%9)}" for i in range(1000)] + [f"({100+i}+{200+i})*{2+(i%5)}" for i in range(1000)]

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            eval_math_expression.cache_clear()
            parse_chinese_number.cache_clear()
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_nl = _med(lambda: [parse_natural_goal(g) for g in goals])
    t_ev = _med(lambda: [eval_math_expression(e) for e in exprs])

    passed = bool(t_nl < 120.0 and t_ev < 9.0)
    return {
        "passed": passed,
        "parse_natural_goal_3k_unique_uncached_ms": round(t_nl, 3),
        "parse_natural_goal_speedup_vs_v056": round(154.742 / t_nl, 2),
        "eval_math_2k_unique_uncached_ms": round(t_ev, 3),
        "eval_math_speedup_vs_v056": round(16.850 / t_ev, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v57_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v57 live verification local grant",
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
        "version": "0.57.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v57-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 52nd Primitive `read_disk_space` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_disk_space",
                    "drive": "C:",
                    "require_drive": True,
                    "expect_min_free_gb": 1.0,
                },
                {
                    "kind": "read_disk_space",
                    "require_drive": True,
                },
            ],
            verify_after=False,
        )
        ds_c = ((r1.get("results") or [{}])[0]).get("disk_space_result") or {}
        ds_all = ((r1.get("results") or [{}, {}])[1]).get("disk_space_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v57_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_disk_space", "drive": "C:", "require_drive": True}],
            verify_after=False,
        )
        ro_ds = ((ro_r.get("results") or [{}])[0]).get("disk_space_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v57-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        all_drives = list(ds_c.get("drives") or []) + list(ds_all.get("drives") or [])
        privacy_ok = all(
            ("volume_label" not in d and "serial_number" not in d and "unc_path" not in d)
            for d in all_drives
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 52
            and r1.get("ok") is True
            and ds_c.get("status") == "ok"
            and ds_c.get("drive_count") == 1
            and float(ds_c.get("total_gb") or 0.0) > 10.0
            and int(ds_all.get("drive_count") or 0) >= 1
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_ds.get("drive_count") == 1
            and cursor_moved_px == 0
        )
        report["tests"]["read_disk_space_live_and_readonly"] = {
            "passed": t1_ok,
            "c_drive_live_ms": ds_c.get("elapsed_ms"),
            "c_total_gb": ds_c.get("total_gb"),
            "c_free_gb": ds_c.get("free_gb"),
            "c_free_pct": ds_c.get("min_free_pct"),
            "fixed_drive_count": ds_all.get("drive_count"),
            "fixed_drives": [d.get("drive") for d in (ds_all.get("drives") or [])],
            "privacy_zero_label_serial_unc": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_ds.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated nl_planner.py uncached benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_nl_planner_benchmark"] = _bench_fast_nl_planner()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_disk_space", "drive": "C:"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v57_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V57Run1」，在Edge搜「VeriPane v0.57 read_disk_space」，用计算器算 57*5 并读回结果", "285"),
            ("在记事本写「V57Run2」，在Edge搜「VeriPane 52 primitives」，用计算器算 640+260 并读回结果", "900"),
            ("在记事本写「V57Run3」，在Edge搜「VeriPane fast nl_planner」，用计算器算 850-350 并读回结果", "500"),
            ("在记事本写「V57Run4」，在Edge搜「VeriPane zero-AST math」，用计算器算 960/12 并读回结果", "80"),
            ("在记事本写「V57Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 57+43 并读回结果", "100"),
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
            "estop_blocked_read_disk_space_status": estop_r.get("status"),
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
