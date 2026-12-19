"""Live desktop verification suite for VeriPane v0.98.0 (Round 96 — 93 Primitives · 100 Actions) on 山海天.

Verifies on real Windows 11 desktop:
1. 93rd Zero-Coordinate Primitive `read_windows_smartscreen_and_exploit_protection_posture` (100th JSON-schema action):
   - Queries live System DEP Policy (`kernel32.GetSystemDEPPolicy`), Windows 11 Smart App Control
     (`VerifiedAndReputablePolicyState`), Explorer/Edge SmartScreen, PUA protection, Controlled Folder Access,
     ASR configured rule count (integer count only), Network Protection, and LSA Protection (`RunAsPPL`) —
     zero elevation, zero screenshots, zero cursor movement, zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_smartscreen_and_exploit_protection_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Step ② Optimizations Benchmark + Parity + 100.0% Repo-Wide (`>= 211`, `0` unslotted) Slotted Dataclasses:
   - `read_win32_windows_session_info` 2-RPC fast path (`1.503 -> ~0.64 ms`, `~2.35x` faster).
   - `read_win32_tray_icons` single-RPC `TaskbarFrame` direct-children COM fast path (`14.746 -> ~12.5 ms`,
     100% element parity with `_walk_com_uia_tree`).
   - Warm raw 93rd primitive timing (`~0.17 ms`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_smartscreen_and_exploit_protection_posture`,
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
from veripane_core_py.uia import (  # noqa: E402
    _get_thread_uia,
    _get_tray_u32,
    _walk_com_uia_tree,
    read_win32_tray_icons,
    read_win32_windows_session_info,
    read_win32_windows_smartscreen_and_exploit_protection_posture,
)


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_wts_tray_and_slotted() -> dict[str, Any]:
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

    # 1. Fast 2-RPC WTS session info benchmark
    s_sample = read_win32_windows_session_info()
    assert isinstance(s_sample, dict)
    wts_ts: list[float] = []
    for _ in range(35):
        t0 = time.perf_counter()
        r = read_win32_windows_session_info()
        assert isinstance(r, dict)
        wts_ts.append((time.perf_counter() - t0) * 1000.0)
    wts_ts.sort()
    wts_p50_ms = round(wts_ts[len(wts_ts) // 2], 3)

    # 2. Fast TaskbarFrame tray benchmark + 100% parity check vs full _walk_com_uia_tree
    t_sample = read_win32_tray_icons()
    assert isinstance(t_sample, dict) and t_sample["count"] > 0
    tray_ts: list[float] = []
    for _ in range(15):
        t0 = time.perf_counter()
        tr = read_win32_tray_icons()
        assert isinstance(tr, dict)
        tray_ts.append((time.perf_counter() - t0) * 1000.0)
    tray_ts.sort()
    tray_p50_ms = round(tray_ts[len(tray_ts) // 2], 3)

    u32 = _get_tray_u32()
    tray_hwnd = int(u32.FindWindowW("Shell_TrayWnd", None) or 0)
    bridge_hwnd = int(
        u32.FindWindowExW(
            wintypes.HWND(tray_hwnd), None, "Windows.UI.Composition.DesktopWindowContentBridge", None
        )
        or 0
    )
    mon = query_monitors()[0]
    ctx = _get_thread_uia()
    tf_els = ctx.walk_win11_taskbar_frame_cached(bridge_hwnd, mon, 120) if bridge_hwnd and ctx.ready else None
    ref_els = _walk_com_uia_tree(bridge_hwnd, mon, 120) if bridge_hwnd else []
    sig = lambda lst: [(e.name, e.automation_id, e.control_type, e.bbox_norm, e.is_enabled) for e in lst]
    tray_parity_ok = bool(tf_els is not None and sig(tf_els) == sig(ref_els))

    # 3. Warm raw 93rd primitive timing
    ss_sample = read_win32_windows_smartscreen_and_exploit_protection_posture()
    assert isinstance(ss_sample, dict)
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_smartscreen_and_exploit_protection_posture()
        assert isinstance(res_raw, dict)
    raw_ss_ms = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)

    return {
        "passed": bool(
            total_slotted >= 211
            and total_unslotted == 0
            and wts_p50_ms < 1.1
            and tray_parity_ok
            and len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]) >= 100
        ),
        "repo_slotted_dataclass_count": total_slotted,
        "repo_unslotted_dataclass_count": total_unslotted,
        "uniform_read_dispatch_count": len(_UNIFORM_READ_DISPATCH),
        "uniform_control_dispatch_count": len(_UNIFORM_CONTROL_DISPATCH),
        "json_schema_action_count": len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]),
        "wts_session_info_p50_ms": wts_p50_ms,
        "wts_session_info_speedup_vs_1_503ms_x": round(1.503 / max(0.001, wts_p50_ms), 2),
        "tray_icons_p50_ms": tray_p50_ms,
        "tray_icons_speedup_vs_14_746ms_x": round(14.746 / max(0.001, tray_p50_ms), 2),
        "tray_taskbar_frame_parity_ok": tray_parity_ok,
        "tray_taskbar_frame_elements": len(tf_els) if tf_els else 0,
        "raw_smartscreen_exploit_posture_warm_ms": raw_ss_ms,
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v98_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v98 live verification local grant",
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
        "version": "0.98.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "json_schema_action_count": len(_ACTION_ITEM_JSON_SCHEMA["oneOf"]),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v98-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 93rd Primitive `read_windows_smartscreen_and_exploit_protection_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_smartscreen_and_exploit_protection_posture",
                    "expect_dep_enabled": True,
                    "expect_smart_app_control_mode": "enforced",
                    "expect_smartscreen_shell_enabled": True,
                    "expect_lsa_ppl_enabled": True,
                    "expect_baseline_ok": True,
                }
            ],
            verify_after=False,
        )
        ss1 = ((r1.get("results") or [{}])[0]).get("smartscreen_exploit_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v98_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_smartscreen_and_exploit_protection_posture"}],
            verify_after=False,
        )
        ro_ss = ((ro_r.get("results") or [{}])[0]).get("smartscreen_exploit_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v98-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_vals_str = json.dumps(list(ss1.values())).lower()
        privacy_ok = all(tok not in pub_vals_str for tok in ("c:\\", "\\\\", "s-1-5-", "{", "}", ".exe", "users\\"))
        t1_ok = bool(
            r1.get("ok")
            and ss1.get("ok")
            and ro_r.get("ok")
            and ro_ss.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and ss1.get("dep_enabled") is True
            and ss1.get("smart_app_control_mode") == "enforced"
            and ss1.get("smartscreen_shell_enabled") is True
            and ss1.get("lsa_protection_run_as_ppl") is True
            and ss1.get("exploit_and_smartscreen_baseline_ok") is True
            and len(_SEMANTIC_PARSERS) >= 93
        )
        report["tests"]["read_windows_smartscreen_and_exploit_protection_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(ss1.get("elapsed_ms") or 0.0), 2),
            "system_dep_policy": ss1.get("system_dep_policy"),
            "dep_enabled": ss1.get("dep_enabled"),
            "smart_app_control_mode": ss1.get("smart_app_control_mode"),
            "smartscreen_shell_enabled": ss1.get("smartscreen_shell_enabled"),
            "smartscreen_shell_level": ss1.get("smartscreen_shell_level"),
            "smartscreen_edge_enabled": ss1.get("smartscreen_edge_enabled"),
            "pua_protection_mode": ss1.get("pua_protection_mode"),
            "controlled_folder_access_mode": ss1.get("controlled_folder_access_mode"),
            "asr_rules_configured_count": ss1.get("asr_rules_configured_count"),
            "network_protection_mode": ss1.get("network_protection_mode"),
            "lsa_protection_run_as_ppl": ss1.get("lsa_protection_run_as_ppl"),
            "exploit_and_smartscreen_baseline_ok": ss1.get("exploit_and_smartscreen_baseline_ok"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_ss.get("ok")),
            "readonly_ms": round(float(ro_ss.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Fast WTS 2-RPC + TaskbarFrame COM + 211 Slotted Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_wts_tray_and_211_slotted_bench"] = _bench_fast_wts_tray_and_slotted()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_smartscreen_and_exploit_protection_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v98_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V98Run1」，在Edge搜「VeriPane v0.98 100 Actions」，用计算器算 98*5 并读回结果", "490"),
            ("在记事本写「V98Run2」，在Edge搜「VeriPane read_windows_smartscreen_and_exploit_protection_posture」，用计算器算 525+5 并读回结果", "530"),
            ("在记事本写「V98Run3」，在Edge搜「VeriPane Smart App Control DEP RunAsPPL」，用计算器算 93+7 并读回结果", "100"),
            ("在记事本写「V98Run4」，在Edge搜「VeriPane 2-RPC WTS session info」，用计算器算 1470/15 并读回结果", "98"),
            ("在记事本写「V98Run5」，在Edge搜「VeriPane 93 zero-coord primitives」，用计算器算 96+4 并读回结果", "100"),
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
            "estop_blocks_smartscreen_exploit_read": es_status == "blocked_by_emergency_stop",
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
