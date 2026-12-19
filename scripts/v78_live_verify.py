"""Live desktop verification suite for VeriPane v0.78.0 (Round 76 — 73 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 73rd Zero-Coordinate Primitive `read_font_and_cleartype_settings`:
   - Queries live Windows font smoothing, ClearType subpixel rendering, contrast gamma, RGB/BGR
     subpixel orientation, system DPI scale, and non-client UI font sizes via pure Microsoft-signed
     `user32.dll` + `gdi32.dll` with zero screenshots and strict zero PII (never touches font names/paths).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_font_and_cleartype_settings` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for all 9 standalone semantic action parsers
   (`form_filler`, `menu_bar`, `tree_control`, `slider_control`, `tab_control`,
   `context_menu`, `file_dialog`, `clipboard_ops`, `table_reader`) vs pre-Round-76 baselines.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_font_and_cleartype_settings`, remote
   `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`, `prompt_delta == 0`,
   `warm_edge_closed_after_shutdown: true`).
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

from veripane_brain.clipboard_ops import parse_clipboard_ops_spec  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.context_menu import parse_context_menu_spec  # noqa: E402
from veripane_brain.file_dialog import parse_file_dialog_spec  # noqa: E402
from veripane_brain.form_filler import parse_fill_form_spec  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.menu_bar import parse_menu_bar_spec  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.slider_control import parse_set_slider_spec  # noqa: E402
from veripane_brain.tab_control import parse_select_tab_spec  # noqa: E402
from veripane_brain.table_reader import parse_read_table_spec  # noqa: E402
from veripane_brain.tree_control import parse_expand_tree_spec  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_font_and_cleartype_settings  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_9_parsers() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(200):
            fn()
        ts = []
        for _ in range(5):
            t0 = time.perf_counter()
            for _ in range(n):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        return ts[2]

    cases = [
        ("fill_form", lambda: parse_fill_form_spec({"kind": "fill_form", "fields": [{"target": "Name", "value": "Alice"}, {"target": "Email", "value": "alice@example.com"}]}), 64.220, 46.0),
        ("menu_bar", lambda: parse_menu_bar_spec({"kind": "invoke_menu_bar", "path": ["File", "Save"]}), 34.692, 24.0),
        ("expand_tree", lambda: parse_expand_tree_spec({"kind": "expand_tree", "path": ["This PC", "Documents"]}), 28.344, 21.0),
        ("set_slider", lambda: parse_set_slider_spec({"kind": "set_slider", "target": "Volume", "percent": 50}), 25.227, 20.0),
        ("select_tab", lambda: parse_select_tab_spec({"kind": "select_tab", "target": "Settings"}), 14.948, 12.0),
        ("context_menu", lambda: parse_context_menu_spec({"kind": "context_menu", "target": "readme.txt", "item": "Properties"}), 33.424, 24.0),
        ("file_dialog", lambda: parse_file_dialog_spec({"kind": "file_dialog", "mode": "open", "path": r"C:\Temp\demo.txt"}), 18.628, 15.0),
        ("clipboard_ops", lambda: parse_clipboard_ops_spec({"kind": "clipboard_ops", "op": "write", "text": "hello world"}), 18.870, 15.0),
        ("read_table", lambda: parse_read_table_spec({"kind": "read_table", "max_rows": 30}), 23.530, 18.0),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_font_and_cleartype_settings()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_font_and_cleartype_settings()
        assert isinstance(res_raw, dict)
    out["raw_font_cleartype_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v78_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v78 live verification local grant",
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
        "version": "0.78.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v78-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 73rd Primitive `read_font_and_cleartype_settings`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_font_and_cleartype_settings",
                    "expect_font_smoothing": True,
                    "expect_cleartype": True,
                }
            ],
            verify_after=False,
        )
        fc1 = ((r1.get("results") or [{}])[0]).get("font_cleartype_result") or {}

        runtime.auth.revoke_one_time(reason="v78_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_font_and_cleartype_settings"}],
            verify_after=False,
        )
        ro_fc = ((ro_r.get("results") or [{}])[0]).get("font_cleartype_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v78-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(fc1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("facename", "segoe", "font_path", "c:\\windows", "installed_fonts")
        )
        t1_ok = bool(
            r1.get("ok")
            and fc1.get("ok")
            and ro_r.get("ok")
            and ro_fc.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and fc1.get("cleartype_enabled") is True
            and fc1.get("ocr_text_rendering_quality") == "crisp_cleartype"
        )
        report["tests"]["read_font_and_cleartype_settings_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(fc1.get("elapsed_ms") or 0.0), 2),
            "font_smoothing_enabled": fc1.get("font_smoothing_enabled"),
            "smoothing_type": fc1.get("smoothing_type"),
            "cleartype_enabled": fc1.get("cleartype_enabled"),
            "cleartype_contrast": fc1.get("cleartype_contrast"),
            "subpixel_orientation": fc1.get("subpixel_orientation"),
            "dpi_scale_percent": fc1.get("dpi_scale_percent"),
            "ui_message_font_size_pt": fc1.get("ui_message_font_size_pt"),
            "scrollbar_width_px": fc1.get("scrollbar_width_px"),
            "ocr_text_rendering_quality": fc1.get("ocr_text_rendering_quality"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_fc.get("ok")),
            "readonly_ms": round(float(ro_fc.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated 9-Parser Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_9_parsers_benchmarks"] = _bench_fast_9_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_font_and_cleartype_settings"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v78_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V78Run1」，在Edge搜「VeriPane v0.78 Round 76」，用计算器算 78*5 并读回结果", "390"),
            ("在记事本写「V78Run2」，在Edge搜「VeriPane read_font_and_cleartype_settings」，用计算器算 780+220 并读回结果", "1000"),
            ("在记事本写「V78Run3」，在Edge搜「VeriPane ClearType OCR」，用计算器算 980-200 并读回结果", "780"),
            ("在记事本写「V78Run4」，在Edge搜「VeriPane 73 primitives」，用计算器算 1170/15 并读回结果", "78"),
            ("在记事本写「V78Run5」，在Edge搜「VeriPane fast 9 parsers」，用计算器算 78+22 并读回结果", "100"),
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
