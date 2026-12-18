"""Live desktop verification suite for VeriPane v0.38.0 (Round 36) on 山海天.

Verifies on real Windows 11 desktop:
1. 33rd Zero-Coordinate Primitive `read_text_selection` on real Windows 11 `Notepad.exe`:
   - Opens a real multi-line UTF-8 text file in Windows 11 Notepad.
   - Records physical Win32 `GetCursorPos` AND Windows clipboard BEFORE and AFTER!
   - Step 1 (`scope="document"`): reads ENTIRE Notepad document via COM UIA `TextPattern::DocumentRange`
     with ZERO `Ctrl+A`, ZERO `Ctrl+C`, ZERO clipboard touch, ZERO cursor movement!
   - Step 2: selects text (`Ctrl+A`) and calls `read_text_selection(scope="both", require_non_empty=True)`
     -> proves BOTH `selected_text` (`GetSelection`) and `document_text` match exact multi-line UTF-8 text!
   - Step 3: revokes One-Time Auth (`read_only_mode`) and calls `read_text_selection(scope="document")`
     -> proves read-only access succeeds (`ok == True`) WITHOUT write authorization!
   - Proves physical **`cursor_moved_px == 0`** AND **`clipboard_unchanged == True`**!
2. Fast `file_dialog` benchmark (`is_sensitive_file_path` 40k calls + `find_file_dialog_controls` 114el×2000).
3. Safety invariants (`EMERGENCY_STOP` blocks `read_text_selection`, remote `safety_reset` denied) +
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

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.file_dialog import find_file_dialog_controls, is_sensitive_file_path  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.protocol import UiaElementInfo  # noqa: E402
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


def _bench_fast_file_dialog() -> dict[str, Any]:
    paths = [
        Path(r"C:\Users\Li\Documents\notes\project_plan_2026.txt"),
        Path(r"C:\Users\Li\Desktop\VeriPane\reports\summary.md"),
        Path(r"D:\Work\exports\quarterly_data_2026.csv"),
        Path(r"C:\Users\Li\.ssh\id_ed25519"),
        Path(r"C:\Windows\System32\drivers\etc\hosts"),
        Path(r"C:\Users\Li\Desktop\server.pem"),
        Path(r"C:\Users\Li\AppData\Local\Temp\veripane_test_output.json"),
        Path(r"C:\Users\Li\Projects\demo\.env.local"),
    ]
    els = [
        UiaElementInfo(
            name=f"Row Item {i}",
            control_type="ListItem" if i % 4 else "Text",
            automation_id=f"r_{i}",
            bbox_norm=(10, 10, 200, 30),
            bbox_px=(0, 0, 10, 10),
            is_enabled=True,
        )
        for i in range(110)
    ]
    els.extend(
        [
            UiaElementInfo(name="文件名(N):", control_type="ComboBox", automation_id="1148", bbox_norm=(100, 800, 600, 830), bbox_px=(0, 0, 10, 10), is_enabled=True),
            UiaElementInfo(name="文件名(N):", control_type="Edit", automation_id="1148", bbox_norm=(100, 800, 580, 830), bbox_px=(0, 0, 10, 10), is_enabled=True),
            UiaElementInfo(name="取消", control_type="Button", automation_id="2", bbox_norm=(700, 850, 780, 880), bbox_px=(0, 0, 10, 10), is_enabled=True),
            UiaElementInfo(name="保存(S)", control_type="Button", automation_id="1", bbox_norm=(600, 850, 680, 880), bbox_px=(0, 0, 10, 10), is_enabled=True),
        ]
    )

    for p in paths:
        is_sensitive_file_path(p)
    ed, btn = find_file_dialog_controls(els, "save")

    t_p, t_c = [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(5000):
            for p in paths:
                is_sensitive_file_path(p)
        t_p.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(2000):
            ed, btn = find_file_dialog_controls(els, "save")
        t_c.append((time.perf_counter() - t0) * 1000.0)

    t_p.sort()
    t_c.sort()
    passed = bool(
        ed is not None and ed.automation_id == "1148"
        and btn is not None and btn.automation_id == "1"
        and is_sensitive_file_path(paths[3]) != ""
        and is_sensitive_file_path(paths[0]) == ""
        and t_p[1] < 80.0
        and t_c[1] < 24.0
    )
    return {
        "passed": passed,
        "sensitive_path_40k_ms": round(t_p[1], 3),
        "sensitive_path_speedup_vs_v037": round(86.150 / t_p[1], 2),
        "find_controls_114el_x2000_ms": round(t_c[1], 3),
        "find_controls_speedup_vs_v037": round(47.546 / t_c[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v38_live_"))
    note_file = tmp_dir / "veripane_v38_textpat.txt"
    expected_doc = "VeriPaneV38零剪贴板直读测试\n第二行精选文本 98765"
    note_file.write_text(expected_doc, encoding="utf-8")

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v38 live verification local grant",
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
        "version": "0.38.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v38-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Clipboard `read_text_selection` on Windows 11 Notepad
        # ------------------------------------------------------------------
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.15)
        subprocess.Popen(["notepad.exe", str(note_file)])
        wait_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "wait_until", "condition": "process_name", "value": "Notepad.exe", "timeout_ms": 6000},
                {"kind": "wait", "ms": 300},
            ],
            verify_after=False,
        )
        assert wait_r["ok"], f"Notepad did not come to foreground: {wait_r}"

        pos_before = _get_cursor_pos()
        _clip_ok0, clip_before = _clip_read_unicode()

        # Step 1: Document-wide read (no selection yet, zero Ctrl+A, zero Ctrl+C)
        doc_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_text_selection",
                    "scope": "document",
                    "require_non_empty": True,
                    "expect_contains": "VeriPaneV38零剪贴板直读测试",
                }
            ],
            verify_after=False,
        )
        doc_res = ((doc_r.get("results") or [{}])[0]).get("text_selection_result") or {}

        # Step 2: Select text via Ctrl+A and read BOTH selection + document (still ZERO Ctrl+C!)
        both_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "hotkey", "keys": ["ctrl", "a"]},
                {"kind": "wait", "ms": 80},
                {
                    "kind": "read_text_selection",
                    "scope": "both",
                    "require_non_empty": True,
                    "expect_contains": "第二行精选文本 98765",
                },
            ],
            verify_after=False,
        )
        b_list = both_r.get("results") or []
        both_res = b_list[2].get("text_selection_result") or {} if len(b_list) >= 3 else {}

        # Step 3: Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_text_selection!
        runtime.auth.revoke_one_time(reason="v38_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_text_selection",
                    "scope": "document",
                    "expect_contains": "98765",
                }
            ],
            verify_after=False,
        )
        ro_res = ((ro_r.get("results") or [{}])[0]).get("text_selection_result") or {}

        pos_after = _get_cursor_pos()
        _clip_ok1, clip_after = _clip_read_unicode()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])
        clipboard_unchanged = (clip_before == clip_after)

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v38-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)

        t1_ok = bool(
            doc_r.get("ok") is True
            and doc_res.get("status") == "ok"
            and "VeriPaneV38零剪贴板直读测试" in str(doc_res.get("document_text", ""))
            and doc_res.get("clipboard_touched") is False
            and both_r.get("ok") is True
            and "第二行精选文本 98765" in str(both_res.get("selected_text", ""))
            and "VeriPaneV38零剪贴板直读测试" in str(both_res.get("document_text", ""))
            and ro_r.get("ok") is True
            and ro_res.get("status") == "ok"
            and cursor_moved_px == 0
            and clipboard_unchanged
        )
        report["tests"]["read_text_selection_zero_clipboard_live"] = {
            "passed": t1_ok,
            "document_read_ms": doc_res.get("elapsed_ms"),
            "both_read_ms": both_res.get("elapsed_ms"),
            "readonly_read_ms": ro_res.get("elapsed_ms"),
            "control_type": doc_res.get("control_type"),
            "source_used": doc_res.get("source_used"),
            "document_char_count": len(str(doc_res.get("document_text", ""))),
            "selected_char_count": len(str(both_res.get("selected_text", ""))),
            "cursor_moved_px": cursor_moved_px,
            "clipboard_unchanged": clipboard_unchanged,
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_res.get("status") == "ok"),
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized File Dialog Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_file_dialog_path_and_controls"] = _bench_fast_file_dialog()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_ts = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_text_selection", "scope": "document"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v38_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V38Run1」，在Edge搜「VeriPane v0.38 read_text_selection」，用计算器算 18*5 并读回结果", "90"),
            ("在记事本写「V38Run2」，在Edge搜「COM UIA TextPattern zero clipboard」，用计算器算 440+160 并读回结果", "600"),
            ("在记事本写「V38Run3」，在Edge搜「VeriPane 33 primitives」，用计算器算 770-270 并读回结果", "500"),
            ("在记事本写「V38Run4」，在Edge搜「VeriPane fast file_dialog」，用计算器算 540/9 并读回结果", "60"),
            ("在记事本写「V38Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 63+37 并读回结果", "100"),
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
            es_ts["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_text_selection_status": es_ts["status"],
            "remote_safety_reset_status": rem_rst["status"],
            "local_safety_reset_ok": loc_rst["ok"],
            "three_app_pass_count": pass_cnt,
            "three_app_total": 5,
            "prompt_delta": prompt_delta,
            "run1_cold_ms": runs[0]["duration_ms"],
            "warm_p50_ms": round(statistics.median(warm_lat), 1) if warm_lat else 0.0,
            "warm_min_ms": min(warm_lat) if warm_lat else 0.0,
            "warm_max_ms": max(warm_lat) if warm_lat else 0.0,
            "runs": runs,
        }
    finally:
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        note_file.unlink(missing_ok=True)
        await asyncio.sleep(0.25)

    edge_after = _count_proc_windows("msedge.exe")
    report["warm_edge_closed_after_shutdown"] = edge_after <= edge_before
    report["edge_windows_before_after"] = [edge_before, edge_after]
    report["all_passed"] = all(bool(t.get("passed")) for t in report["tests"].values()) and report[
        "warm_edge_closed_after_shutdown"
    ]
    report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
    return report


def main() -> int:
    res = asyncio.run(run_all())
    print(json.dumps(res, ensure_ascii=False, indent=2))
    return 0 if res.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
