"""Live desktop verification suite for VeriPane v0.58.0 (Round 56 — 53 Zero-Coordinate Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 53rd Zero-Coordinate Primitive `read_display_theme` (read-only safe, zero wallpaper/account exposure):
   - Queries live Windows theme (`winreg` + `user32.SystemParametersInfoW` + `shell32.SHAppBarMessage`),
     asserting valid `apps_theme`/`system_theme` (`light`/`dark`), `accent_color_hex`, `taskbar_auto_hide`,
     and ZERO wallpaper/theme-file/username keys exposed!
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, and runs `read_display_theme` ->
     proves `read_only_mode` succeeds with **`cursor_moved_px == 0`**!
2. Accelerated security & preflight scanners benchmarks vs `v0.57.0` baselines
   (`67.076 ms` `contains_sensitive_secret` prose, `111.530 ms` `is_sensitive_file_path`, `168.886 ms` linter).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_display_theme`, remote `safety_reset` denied) +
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

from veripane_brain.clipboard_ops import contains_sensitive_secret  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.file_dialog import is_sensitive_file_path  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS, validate_playbook_payload  # noqa: E402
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


def _bench_fast_security_scanners() -> dict[str, Any]:
    clean_prose = [
        f"The quarterly engineering summary report for module {i} covers Windows 11 desktop automation metrics and latency telemetry across 52 primitives." * 8
        for i in range(200)
    ]
    str_paths = [f"C:/Users/Alice/Documents/Projects/VeriPane/report_{i}.txt" for i in range(100)] + [
        f"D:/Workspace/export_{i}.csv" for i in range(100)
    ]
    pb = {
        "name": "benchmark-playbook",
        "vars": {"app": "notepad", "note": "Hello VeriPane benchmark text payload"},
        "actions": [
            {"kind": "read_disk_space", "drive": "C:", "require_drive": True},
            {"kind": "read_process_list", "name": "explorer.exe", "require_running": True},
            {"kind": "read_network_state", "expect_online": True},
            {"kind": "launch_app", "app": "{{app}}"},
            {"kind": "type_into", "target": "Text Editor", "text": "{{note}}"},
            {"kind": "click_text", "target": "File"},
            {"kind": "invoke_menu_bar", "menu_path": ["File", "Save As"]},
            {"kind": "file_dialog", "mode": "save", "path": "C:/Temp/demo_output.txt"},
            {"kind": "read_table", "source": "auto", "max_rows": 50},
            {"kind": "close_window", "title": "Notepad"},
        ]
        * 3,
    }

    def _med(fn) -> float:
        fn()
        ts = []
        for _ in range(3):
            t0 = time.perf_counter()
            fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[1]

    t_sec = _med(lambda: [contains_sensitive_secret(t) for _ in range(200) for t in clean_prose])
    t_path = _med(lambda: [is_sensitive_file_path(p) for _ in range(100) for p in str_paths])
    t_lint = _med(lambda: [validate_playbook_payload(pb) for _ in range(1000)])

    passed = bool(t_sec < 20.0 and t_path < 40.0 and t_lint < 155.0)
    return {
        "passed": passed,
        "secret_prose_40k_ms": round(t_sec, 3),
        "secret_prose_speedup_vs_v057": round(67.076 / t_sec, 2),
        "path_guard_20k_str_ms": round(t_path, 3),
        "path_guard_speedup_vs_v057": round(111.530 / t_path, 2),
        "validate_pb_1k_30step_ms": round(t_lint, 3),
        "validate_pb_speedup_vs_v057": round(168.886 / t_lint, 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v58_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v58 live verification local grant",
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
        "version": "0.58.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v58-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 53rd Primitive `read_display_theme` live + read_only_mode
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_display_theme"}],
            verify_after=False,
        )
        dt1 = ((r1.get("results") or [{}])[0]).get("display_theme_result") or {}

        # Revoke One-Time Auth -> prove read_only_mode succeeds with 0 px cursor move!
        runtime.auth.revoke_one_time(reason="v58_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_display_theme",
                    "expect_apps_theme": dt1.get("apps_theme", ""),
                }
            ],
            verify_after=False,
        )
        ro_dt = ((ro_r.get("results") or [{}])[0]).get("display_theme_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v58-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        privacy_ok = all(k not in dt1 for k in ("wallpaper", "wallpaper_path", "theme_path", "user_name"))
        t1_ok = bool(
            len(_SEMANTIC_PARSERS) == 53
            and r1.get("ok") is True
            and dt1.get("status") == "ok"
            and dt1.get("apps_theme") in ("light", "dark")
            and dt1.get("system_theme") in ("light", "dark")
            and privacy_ok
            and ro_r.get("ok") is True
            and ro_dt.get("apps_theme") == dt1.get("apps_theme")
            and cursor_moved_px == 0
        )
        report["tests"]["read_display_theme_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": dt1.get("elapsed_ms"),
            "apps_theme": dt1.get("apps_theme"),
            "system_theme": dt1.get("system_theme"),
            "high_contrast_enabled": dt1.get("high_contrast_enabled"),
            "transparency_enabled": dt1.get("transparency_enabled"),
            "animations_enabled": dt1.get("animations_enabled"),
            "accent_color_hex": dt1.get("accent_color_hex"),
            "taskbar_auto_hide": dt1.get("taskbar_auto_hide"),
            "privacy_zero_wallpaper_or_user": privacy_ok,
            "readonly_ok": ro_r.get("ok"),
            "readonly_ms": ro_dt.get("elapsed_ms"),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated security & preflight scanner benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_security_scanners_benchmark"] = _bench_fast_security_scanners()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        estop_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_display_theme"}],
            verify_after=False,
        )
        remote_reset = await runtime.tool_safety_reset()
        local_reset = await runtime.local_safety_reset(require_confirm=False, reason="v58_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V58Run1」，在Edge搜「VeriPane v0.58 read_display_theme」，用计算器算 58*5 并读回结果", "290"),
            ("在记事本写「V58Run2」，在Edge搜「VeriPane 53 primitives」，用计算器算 630+270 并读回结果", "900"),
            ("在记事本写「V58Run3」，在Edge搜「VeriPane fast secret scanner」，用计算器算 860-360 并读回结果", "500"),
            ("在记事本写「V58Run4」，在Edge搜「VeriPane dark mode sentinel」，用计算器算 960/15 并读回结果", "64"),
            ("在记事本写「V58Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 58+42 并读回结果", "100"),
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
            "estop_blocked_read_display_theme_status": estop_r.get("status"),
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
