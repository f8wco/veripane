"""Live desktop verification suite for VeriPane v0.34.0 (Round 32) on 山海天.

Verifies on real Windows 11 desktop:
1. 29th Zero-Coordinate Primitive `set_value` on real Windows 11 `msinfo32.exe` Find bar:
   - Records physical Win32 `GetCursorPos` AND Windows clipboard BEFORE and AFTER!
   - Calls `set_value(target="查找什么", control_type="Edit", value="VeriPaneV34零光标直写")` -> asserts
     `status == "set"`, `after_value == "VeriPaneV34零光标直写"`, `cursor_moved == False`, `clipboard_touched == False`!
   - Calls identical `set_value` a second time -> asserts idempotent `status == "already_at_value"` (`changed == False`)!
   - Clears control via `set_value(..., value="")` -> asserts `after_value == ""`!
   - Proves physical `cursor_moved_px == 0` AND `clipboard_unchanged == True`!
   - Verifies live `PasswordBox` hard-deny, `read_only_mode` block, and clean `msinfo32.exe` close (`0` leftovers).
2. Apples-to-apples `wait_conditions` benchmark (`_diff_ratio_3ch` sparse/dense + `_match_uia_elements`) vs v0.33.0.
3. Safety invariants (`EMERGENCY_STOP` blocks `set_value`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `0` extra popups, `warm_edge_closed_after_shutdown: true`).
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
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
from veripane_brain.wait_conditions import (  # noqa: E402
    WaitUntilSpec,
    _diff_ratio_3ch,
    _match_uia_elements,
)
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.input_exec import _clip_read_unicode  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_wait_conditions() -> dict[str, Any]:
    rng = np.random.default_rng(42)
    a4 = rng.integers(0, 256, size=(720, 1280, 4), dtype=np.uint8)
    a4[:, :, 3] = 255
    b4_sparse = a4.copy()
    b4_sparse[100:220, 200:460, :3] ^= 80
    b4_dense = a4.copy()
    b4_dense[:400, :, :3] ^= 80

    els = [
        UiaElementInfo(
            name=f"Status Panel Element {i}" if i != 115 else "操作已完成 Ready",
            control_type="Text",
            automation_id=f"elem_{i}",
            bbox_norm=(10, 10, 100, 30),
            bbox_px=(0, 0, 0, 0),
            is_enabled=True,
        )
        for i in range(120)
    ]
    spec = WaitUntilSpec(condition="uia_text", value="操作已完成", match_mode="contains")

    _diff_ratio_3ch(a4, b4_sparse)
    _diff_ratio_3ch(a4, b4_dense)
    _match_uia_elements(els, spec)

    t_sp, t_dn, t_mu = [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(200):
            r_sp = _diff_ratio_3ch(a4, b4_sparse)
        t_sp.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(200):
            r_dn = _diff_ratio_3ch(a4, b4_dense)
        t_dn.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(1000):
            r_mu = _match_uia_elements(els, spec)
        t_mu.append((time.perf_counter() - t0) * 1000.0)

    t_sp.sort()
    t_dn.sort()
    t_mu.sort()
    passed = bool(
        abs(r_sp - 0.03385) < 0.0005
        and abs(r_dn - 0.55556) < 0.0005
        and r_mu == "操作已完成 Ready"
        and t_sp[1] < 45.0
        and t_dn[1] < 115.0
        and t_mu[1] < 70.0
    )
    return {
        "passed": passed,
        "diff_sparse_720p_x200_ms": round(t_sp[1], 3),
        "diff_sparse_speedup_vs_v033": round(169.183 / t_sp[1], 2),
        "diff_dense_720p_x200_ms": round(t_dn[1], 3),
        "diff_dense_speedup_vs_v033": round(166.033 / t_dn[1], 2),
        "match_uia_120el_x1000_ms": round(t_mu[1], 3),
        "match_uia_speedup_vs_v033": round(123.993 / t_mu[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v34_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v34 live verification local grant",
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
        "version": "0.34.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v34-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Cursor, Zero-Clipboard `set_value` on `msinfo32.exe`
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "process_name", "value": "msinfo32.exe", "timeout_ms": 5000},
                {"kind": "wait", "ms": 200},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"msinfo32 launch failed: {launch_r}"

        pos_before = _get_cursor_pos()
        _clip_ok0, clip_before = _clip_read_unicode()
        target_str = "VeriPaneV34零光标直写"
        t_sv0 = time.perf_counter()
        sv_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": target_str},
                {"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": target_str},
                {"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": ""},
            ],
            verify_after=False,
        )
        sv_total_ms = round((time.perf_counter() - t_sv0) * 1000.0, 2)
        pos_after = _get_cursor_pos()
        _clip_ok1, clip_after = _clip_read_unicode()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])
        clipboard_unchanged = (clip_before == clip_after)

        sres = sv_r.get("results") or []
        sv1 = sres[0].get("set_value_result") or {} if len(sres) >= 1 else {}
        sv2 = sres[1].get("set_value_result") or {} if len(sres) >= 2 else {}
        sv3 = sres[2].get("set_value_result") or {} if len(sres) >= 3 else {}

        pwd_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "set_value", "control_type": "PasswordBox", "value": "test"}],
            verify_after=False,
        )

        runtime.auth.revoke_one_time(reason="v34_ro_probe")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "set_value", "target": "查找什么", "control_type": "Edit", "value": "blocked"}],
            verify_after=False,
        )
        regrant = await runtime.local_grant_one_time_auth(
            client_name="v34-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "close_window", "process_name": "msinfo32.exe", "allow_missing": True}],
            verify_after=False,
        )
        msinfo_left = _count_proc_windows("msinfo32.exe")

        t1_ok = bool(
            sv_r.get("ok") is True
            and sv1.get("status") == "set"
            and sv1.get("after_value") == target_str
            and sv1.get("cursor_moved") is False
            and sv1.get("clipboard_touched") is False
            and sv2.get("status") == "already_at_value"
            and sv2.get("changed") is False
            and sv3.get("status") == "set"
            and sv3.get("after_value") == ""
            and cursor_moved_px == 0
            and clipboard_unchanged
            and pwd_r.get("ok") is False and pwd_r.get("status") == "denied"
            and ro_r.get("ok") is False and ro_r.get("status") == "read_only_mode"
            and msinfo_left == 0
        )
        report["tests"]["set_value_zero_cursor_zero_clipboard_live"] = {
            "passed": t1_ok,
            "write_idempotent_clear_total_ms": sv_total_ms,
            "step1_write_status": sv1.get("status"),
            "step1_write_ms": sv1.get("elapsed_ms"),
            "step1_after_value": sv1.get("after_value"),
            "step2_idempotent_status": sv2.get("status"),
            "step2_idempotent_ms": sv2.get("elapsed_ms"),
            "step3_clear_status": sv3.get("status"),
            "step3_after_value": sv3.get("after_value"),
            "cursor_before": list(pos_before),
            "cursor_after": list(pos_after),
            "cursor_moved_px": cursor_moved_px,
            "clipboard_unchanged": clipboard_unchanged,
            "password_box_blocked_status": pwd_r.get("status"),
            "read_only_blocked_status": ro_r.get("status"),
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized Wait Conditions Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_wait_conditions_diff_and_uia"] = _bench_wait_conditions()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_sv = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "set_value", "control_type": "Edit", "value": "blocked"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v34_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V34Run1」，在Edge搜「VeriPane v0.34 set_value」，用计算器算 16*7 并读回结果", "112"),
            ("在记事本写「V34Run2」，在Edge搜「zero clipboard ValuePattern」，用计算器算 310+90 并读回结果", "400"),
            ("在记事本写「V34Run3」，在Edge搜「VeriPane 29 primitives」，用计算器算 750-225 并读回结果", "525"),
            ("在记事本写「V34Run4」，在Edge搜「VeriPane fast wait_until」，用计算器算 960/8 并读回结果", "120"),
            ("在记事本写「V34Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 28+72 并读回结果", "100"),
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
        t3_ok = bool(
            es_sv["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_set_value_status": es_sv["status"],
            "remote_reset_status": rem_rst["status"],
            "pass_count": pass_cnt,
            "total_runs": 5,
            "cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": round(min(warm_lat), 1) if warm_lat else 0.0,
            "extra_popups": prompt_delta,
            "runs": runs,
        }
    finally:
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_proc_windows("msedge.exe")
    report["tests"]["safety_and_three_app_regression_5x"]["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    if edge_after > edge_before:
        report["tests"]["safety_and_three_app_regression_5x"]["passed"] = False

    report["all_passed"] = all(t["passed"] for t in report["tests"].values())
    report["total_elapsed_sec"] = round(time.perf_counter() - t_start, 2)
    return report


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
