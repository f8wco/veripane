"""Live desktop verification suite for VeriPane v0.76.0 (Round 74 — 71 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 71st Zero-Coordinate Primitive `read_windows_session_info`:
   - Queries live Windows Terminal Services session ID, active Console session, Console vs RDP
     protocol, connect state, lock-screen state (`WTSSessionInfoEx`), and aggregate session counts
     via pure Microsoft-signed `wtsapi32.dll` + `kernel32.dll`.
   - Strict zero PII (zero usernames, domain names, client hostnames, IP addresses, or station paths).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs `read_windows_session_info` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for all 7 semantic spec parsers (`wait_conditions.py` + `text_grounding.py`).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_session_info`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import os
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

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.text_grounding import (  # noqa: E402
    parse_hover_text_spec,
    parse_read_text_spec,
    parse_scroll_until_spec,
    parse_select_option_spec,
    parse_set_toggle_spec,
)
from veripane_brain.wait_conditions import parse_assert_screen_spec, parse_wait_until_spec  # noqa: E402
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


def _bench_fast_7_parsers() -> dict[str, Any]:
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

    t_w = _med(lambda: parse_wait_until_spec({"kind": "wait_until", "condition": "uia_text", "value": "Done"}), 10000)
    t_a = _med(lambda: parse_assert_screen_spec({"kind": "assert_screen", "condition": "uia_text", "value": "Ready"}), 10000)
    t_s = _med(lambda: parse_scroll_until_spec({"kind": "scroll_until", "value": "Footer"}), 10000)
    t_h = _med(lambda: parse_hover_text_spec({"kind": "hover_text", "text": "Help"}), 10000)
    t_r = _med(lambda: parse_read_text_spec({"kind": "read_text"}), 10000)
    t_tg = _med(lambda: parse_set_toggle_spec({"kind": "set_toggle", "target": "Dark mode", "state": "on"}), 10000)
    t_so = _med(lambda: parse_select_option_spec({"kind": "select_option", "target": "Language", "option": "English"}), 10000)

    passed = bool(
        t_w < 24.0
        and t_a < 15.0
        and t_s < 23.0
        and t_h < 19.0
        and t_r < 14.0
        and t_tg < 22.0
        and t_so < 22.0
    )
    return {
        "passed": passed,
        "parse_wait_until_10k_ms": round(t_w, 3),
        "parse_wait_until_speedup": round(33.661 / t_w, 2),
        "parse_assert_screen_10k_ms": round(t_a, 3),
        "parse_assert_screen_speedup": round(15.751 / t_a, 2),
        "parse_scroll_until_10k_ms": round(t_s, 3),
        "parse_scroll_until_speedup": round(35.958 / t_s, 2),
        "parse_hover_text_10k_ms": round(t_h, 3),
        "parse_hover_text_speedup": round(29.621 / t_h, 2),
        "parse_read_text_10k_ms": round(t_r, 3),
        "parse_read_text_speedup": round(20.948 / t_r, 2),
        "parse_set_toggle_10k_ms": round(t_tg, 3),
        "parse_set_toggle_speedup": round(29.332 / t_tg, 2),
        "parse_select_option_10k_ms": round(t_so, 3),
        "parse_select_option_speedup": round(28.768 / t_so, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v76_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v76 live verification local grant",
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
        "version": "0.76.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v76-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 71st Primitive `read_windows_session_info`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_session_info"}],
            verify_after=False,
        )
        ws1 = ((r1.get("results") or [{}])[0]).get("windows_session_info_result") or {}

        runtime.auth.revoke_one_time(reason="v76_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_session_info"}],
            verify_after=False,
        )
        ro_ws = ((ro_r.get("results") or [{}])[0]).get("windows_session_info_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v76-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ws1).lower()
        privacy_ok = all(tok not in pub_str for tok in ("username", "domain", "client_name", "client_ip", "winstation", "c:\\"))
        t1_ok = bool(
            r1.get("ok")
            and ws1.get("ok")
            and ro_r.get("ok")
            and ro_ws.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and ws1.get("interactive_desktop_ready") is True
            and ws1.get("session_locked") is False
        )
        report["tests"]["read_windows_session_info_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(ws1.get("elapsed_ms") or 0.0), 2),
            "current_session_id": ws1.get("current_session_id"),
            "active_console_session_id": ws1.get("active_console_session_id"),
            "is_console_session": ws1.get("is_console_session"),
            "protocol_type": ws1.get("protocol_type"),
            "connect_state": ws1.get("connect_state"),
            "session_locked": ws1.get("session_locked"),
            "interactive_desktop_ready": ws1.get("interactive_desktop_ready"),
            "total_session_count": ws1.get("total_session_count"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_ws.get("ok")),
            "readonly_ms": round(float(ro_ws.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated 7-Parser Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_7_parsers_benchmarks"] = _bench_fast_7_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_session_info"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v76_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V76Run1」，在Edge搜「VeriPane v0.76 Round 74」，用计算器算 76*5 并读回结果", "380"),
            ("在记事本写「V76Run2」，在Edge搜「VeriPane read_windows_session_info」，用计算器算 760+240 并读回结果", "1000"),
            ("在记事本写「V76Run3」，在Edge搜「VeriPane wtsapi32 session」，用计算器算 960-200 并读回结果", "760"),
            ("在记事本写「V76Run4」，在Edge搜「VeriPane 71 primitives」，用计算器算 1140/15 并读回结果", "76"),
            ("在记事本写「V76Run5」，在Edge搜「VeriPane fast parsers」，用计算器算 76+24 并读回结果", "100"),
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
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_min_ms": min(warm_durs),
            "warm_max_ms": max(warm_durs),
            "warm_edge_closed_after_shutdown": warm_edge_closed,
            "runs": runs,
        }

        report["all_passed"] = all(v.get("passed") for v in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


if __name__ == "__main__":
    out = asyncio.run(run_all())
    print(json.dumps(out, ensure_ascii=False, indent=2))
    sys.exit(0 if out.get("all_passed") else 1)
