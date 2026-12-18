"""Live desktop verification suite for VeriPane v0.63.0 (Round 61 — 58 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 58th Zero-Coordinate Primitive `read_power_profile` (read-only safe, zero GUID/serial/custom-name PII):
   - Queries live Windows `powrprof.dll` + `kernel32.dll`, verifying active power plan category, AC mains status,
     platform role, uptime seconds, and ZERO raw GUIDs / serials / custom plan names exposed!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_power_profile` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated `control_state.py` benchmarks vs `v0.62.0` baselines on `山海天`:
   - `_match_snapshot_elements` hit 5000× (baseline `337.715 ms`), ct-filter 5000× (baseline `152.508 ms`)
   - `_sanitize_tree_node` 85-node tree 2000× (baseline `135.384 ms`)
3. Safety invariants (`EMERGENCY_STOP` blocks `read_power_profile`, remote `safety_reset` denied) +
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
from veripane_brain.control_state import (  # noqa: E402
    _match_snapshot_elements,
    _sanitize_tree_node,
    parse_read_control_state_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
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


def _bench_fast_control_state() -> dict[str, Any]:
    els = [
        UiaElementInfo(
            name=f"Control Label Item {i} 设置项" if i != 92 else "Enable Dark Theme Toggle",
            control_type="Button" if i % 3 else "CheckBox",
            automation_id=f"CtrlId_{i}",
            bbox_norm=(10, i * 8, 200, i * 8 + 6),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
        for i in range(100)
    ]
    spec_hit = parse_read_control_state_spec({"kind": "read_control_state", "target": "Dark Theme"})
    spec_ct = parse_read_control_state_spec({"kind": "read_control_state", "control_type": "CheckBox", "target": "不存在"})

    def make_tree(depth: int = 3, fanout: int = 4, prefix: str = "n") -> dict[str, Any]:
        return {
            "name": f"Panel {prefix} Configuration",
            "control_type": "Group" if depth > 0 else "Button",
            "automation_id": f"id_{prefix}",
            "value": f"Normal text value {prefix}" if depth == 0 else "",
            "bbox_norm": [0, 0, 100, 50],
            "is_enabled": True,
            "password_control_detected": False,
            "children": [make_tree(depth - 1, fanout, f"{prefix}_{j}") for j in range(fanout)] if depth > 0 else [],
        }

    tree = make_tree(3, 4)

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

    t_hit = _med(lambda: _match_snapshot_elements(els, spec_hit), 5000)
    t_ct = _med(lambda: _match_snapshot_elements(els, spec_ct), 5000)
    t_san = _med(lambda: _sanitize_tree_node(tree), 2000)

    passed = bool(t_hit < 150.0 and t_ct < 75.0 and t_san < 115.0)
    return {
        "passed": passed,
        "match_snapshot_hit_5000x_ms": round(t_hit, 3),
        "match_snapshot_hit_speedup_vs_v062": round(337.715 / t_hit, 2),
        "match_snapshot_ct_5000x_ms": round(t_ct, 3),
        "match_snapshot_ct_speedup_vs_v062": round(152.508 / t_ct, 2),
        "sanitize_tree_85n_2000x_ms": round(t_san, 3),
        "sanitize_tree_speedup_vs_v062": round(135.384 / t_san, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v63_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v63 live verification local grant",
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
        "version": "0.63.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v63-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 58th Primitive `read_power_profile` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_power_profile", "expect_ac_online": True, "expect_min_uptime_seconds": 1}],
            verify_after=False,
        )
        pp1 = ((r1.get("results") or [{}])[0]).get("power_profile_result") or {}

        runtime.auth.revoke_one_time(reason="v63_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_power_profile", "expect_min_uptime_seconds": 1}],
            verify_after=False,
        )
        ro_pp = ((ro_r.get("results") or [{}])[0]).get("power_profile_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v63-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        privacy_ok = all(
            k not in pp1 for k in ("guid", "scheme_guid", "scheme_name", "battery_serial", "manufacturer")
        )
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 58
            and r1.get("ok") is True
            and pp1.get("status") == "ok"
            and pp1.get("ac_online") is True
            and int(pp1.get("uptime_seconds") or 0) >= 1
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_pp.get("status") == "ok"
            and cursor_moved_px == 0
        )
        report["tests"]["read_power_profile_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": pp1.get("elapsed_ms"),
            "power_plan": pp1.get("power_plan"),
            "ac_line_status": pp1.get("ac_line_status"),
            "has_battery": pp1.get("has_battery"),
            "battery_saver_active": pp1.get("battery_saver_active"),
            "platform_role": pp1.get("platform_role"),
            "uptime_seconds": pp1.get("uptime_seconds"),
            "privacy_zero_guid_or_serial": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_pp.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated control_state.py benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_control_state_benchmark"] = _bench_fast_control_state()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_power_profile"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v63_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V63Run1」，在Edge搜「VeriPane v0.63 58 primitives」，用计算器算 63*5 并读回结果", "315"),
            ("在记事本写「V63Run2」，在Edge搜「VeriPane read_power_profile」，用计算器算 640+260 并读回结果", "900"),
            ("在记事本写「V63Run3」，在Edge搜「VeriPane O1 MCP dispatch」，用计算器算 870-370 并读回结果", "500"),
            ("在记事本写「V63Run4」，在Edge搜「VeriPane fast control state」，用计算器算 1008/16 并读回结果", "63"),
            ("在记事本写「V63Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 63+37 并读回结果", "100"),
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
            "estop_blocked_read_power_profile_status": estop_r.get("status"),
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
