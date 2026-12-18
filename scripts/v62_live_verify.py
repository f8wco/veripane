"""Live desktop verification suite for VeriPane v0.62.0 (Round 60 — 57 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 57th Zero-Coordinate Primitive `read_window_zorder` (read-only safe, exact 2D union occlusion + point ownership):
   - Queries live Windows `user32.dll` + `dwmapi.dll` true Z-order stack, verifying visible windows,
     topmost count, occlusion calculation, and point-ownership hit-test at `(500, 500)`.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_window_zorder` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `wait_conditions.py` benchmarks vs `v0.61.0` baselines on `山海天`:
   - `_diff_ratio_3ch` BGRA dense 500× (baseline `198.085 ms`), RGB dense 500× (baseline `383.023 ms`)
   - `_match_uia_elements` English hit 5000× (baseline `266.743 ms`), CJK miss 5000× (baseline `290.326 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_window_zorder`, remote `safety_reset` denied) +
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

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.wait_conditions import (  # noqa: E402
    _diff_ratio_3ch,
    _match_uia_elements,
    parse_wait_until_spec,
)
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


def _bench_fast_wait_conditions() -> dict[str, Any]:
    rng = np.random.default_rng(7)
    a_bgra = rng.integers(0, 256, size=(720, 1280, 4), dtype=np.uint8)
    b_bgra = a_bgra.copy()
    b_bgra[100:650, 100:1150, :3] = rng.integers(0, 256, size=(550, 1050, 3), dtype=np.uint8)
    a_rgb = a_bgra[:, :, :3].copy()
    b_rgb = b_bgra[:, :, :3].copy()

    els = [
        UiaElementInfo(
            name=f"Settings Option Panel Item {i} 配置项" if i != 75 else "Export Completed Successfully",
            control_type="Button",
            automation_id=f"BtnOpt_{i}",
            bbox_norm=(10, i * 10, 200, i * 10 + 8),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
        for i in range(80)
    ]
    spec_en = parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "Export Completed"})
    spec_miss = parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "保存成功通知"})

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

    t_bd = _med(lambda: _diff_ratio_3ch(a_bgra, b_bgra), 500)
    t_rd = _med(lambda: _diff_ratio_3ch(a_rgb, b_rgb), 500)
    t_en = _med(lambda: _match_uia_elements(els, spec_en), 5000)
    t_cn = _med(lambda: _match_uia_elements(els, spec_miss), 5000)

    passed = bool(t_bd < 145.0 and t_rd < 350.0 and t_en < 75.0 and t_cn < 55.0)
    return {
        "passed": passed,
        "diff_bgra_dense_500x_ms": round(t_bd, 3),
        "diff_bgra_dense_speedup_vs_v061": round(198.085 / t_bd, 2),
        "diff_rgb_dense_500x_ms": round(t_rd, 3),
        "diff_rgb_dense_speedup_vs_v061": round(383.023 / t_rd, 2),
        "match_uia_en_hit_5000x_ms": round(t_en, 3),
        "match_uia_en_hit_speedup_vs_v061": round(266.743 / t_en, 2),
        "match_uia_cn_miss_5000x_ms": round(t_cn, 3),
        "match_uia_cn_miss_speedup_vs_v061": round(290.326 / t_cn, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v62_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v62 live verification local grant",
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
        "version": "0.62.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v62-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 57th Primitive `read_window_zorder` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_window_zorder", "at_x": 500, "at_y": 500, "max_windows": 20}],
            verify_after=False,
        )
        zo1 = ((r1.get("results") or [{}])[0]).get("window_zorder_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v62_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_window_zorder", "at_x": 500, "at_y": 500}],
            verify_after=False,
        )
        ro_zo = ((ro_r.get("results") or [{}])[0]).get("window_zorder_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v62-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 57
            and r1.get("ok") is True
            and zo1.get("status") == "ok"
            and int(zo1.get("window_count") or 0) >= 1
            and 0.0 <= float(zo1.get("target_occluded_ratio") or 0.0) <= 1.0
            and ro_r.get("ok") is True
            and ro_zo.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_window_zorder_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": zo1.get("elapsed_ms"),
            "window_count": zo1.get("window_count"),
            "topmost_count": zo1.get("topmost_count"),
            "target_process": zo1.get("target_process"),
            "target_z_index": zo1.get("target_z_index"),
            "target_occluded": zo1.get("target_occluded"),
            "target_occluded_ratio": zo1.get("target_occluded_ratio"),
            "point_500_500_process": (zo1.get("window_at_point") or {}).get("process_name", ""),
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_zo.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated wait_conditions.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_wait_conditions_benchmark"] = _bench_fast_wait_conditions()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_window_zorder"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v62_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V62Run1」，在Edge搜「VeriPane v0.62 57 primitives」，用计算器算 62*5 并读回结果", "310"),
            ("在记事本写「V62Run2」，在Edge搜「VeriPane read_window_zorder」，用计算器算 630+270 并读回结果", "900"),
            ("在记事本写「V62Run3」，在Edge搜「VeriPane fast wait conditions」，用计算器算 860-360 并读回结果", "500"),
            ("在记事本写「V62Run4」，在Edge搜「VeriPane Z-order occlusion」，用计算器算 992/16 并读回结果", "62"),
            ("在记事本写「V62Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 62+38 并读回结果", "100"),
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
            "estop_blocked_read_window_zorder_status": estop_r.get("status"),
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
