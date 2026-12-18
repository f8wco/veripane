"""Live desktop verification suite for VeriPane v0.19.0 on 山海天.

Verifies:
1. Live `clipboard_ops` (`write` -> `read` -> `clear` -> `copy_selection` with `restore_clipboard=True`
   on real Notepad + live high-confidence secret redaction), preserving the user's original clipboard.
2. Live multi-monitor `screen_observe(monitor_index=0, include_image=True)` + out-of-range
   `monitor_index=9` structured rejection.
3. Live Edge repeat-same-query fix (2 consecutive identical Edge searches pass without 11s timeout).
4. Live safety invariants + 5-run 3-app readback regression under One-Time Auth (`5/5 PASS`,
   0 extra popups, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.uia import read_clipboard_text, write_clipboard_text


def _count_edge_windows() -> int:
    from veripane_brain.window_manager import list_desktop_windows
    from veripane_core_py.dpi import query_monitors

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == "msedge.exe")


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v19_live_"))
    orig_clip = read_clipboard_text()

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return LocalConsentResult_compat()

    def LocalConsentResult_compat() -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v19 live verification local grant",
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
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_edge_windows()

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v19-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"], f"Failed local grant: {grant}"

        # ------------------------------------------------------------------
        # Test 1: Live `clipboard_ops` (`write`/`read`/`clear`/`copy_selection`/secret redaction)
        # ------------------------------------------------------------------
        sample_txt = "VeriPane v0.19 剪贴板语义原语 ✓ 2026"
        r_rwc = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "clipboard_ops", "op": "write", "text": sample_txt},
                {"kind": "clipboard_ops", "op": "read"},
                {"kind": "clipboard_ops", "op": "clear"},
                {"kind": "clipboard_ops", "op": "read"},
            ],
            verify_after=False,
        )
        read_after_write = (r_rwc["results"][1].get("clipboard_result") or {}).get("text", "") if len(r_rwc.get("results", [])) >= 2 else ""
        read_after_clear = (r_rwc["results"][3].get("clipboard_result") or {}).get("text", "X") if len(r_rwc.get("results", [])) >= 4 else "X"

        # Live copy_selection on a real Win11 Notepad window with restore_clipboard=True!
        note_file = tmp_dir / "clip_sel_test.txt"
        note_payload = "CopySelectionLive2026-中文测试"
        note_file.write_text(note_payload, encoding="utf-8")
        sentinel = "SENTINEL_PRIOR_CLIP_V19"
        write_clipboard_text(sentinel)

        copy_batch = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "notepad", "args": [str(note_file)], "reuse_existing": False, "wait_ms": 5000},
                {"kind": "wait", "ms": 220},
                {"kind": "hotkey", "keys": ["ctrl", "a"]},
                {"kind": "wait", "ms": 80},
                {"kind": "clipboard_ops", "op": "copy_selection", "timeout_ms": 1000, "restore_clipboard": True},
            ],
            verify_after=False,
        )
        copy_res = (
            copy_batch["results"][4].get("clipboard_result") or {}
            if len(copy_batch.get("results", [])) >= 5
            else {}
        )
        clip_restored_val = read_clipboard_text()
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)
        await asyncio.sleep(0.1)

        # Live secret redaction check (token built dynamically so zero literal secrets exist in repo)
        synth_secret = "ghp_" + "9z8y7x6w5v4u3t2s1r0q9p8o7n6m"
        write_clipboard_text(synth_secret)
        sec_res = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "clipboard_ops", "op": "read"}],
            verify_after=False,
        )
        sec_clip = (sec_res["results"][0].get("clipboard_result") or {}) if sec_res.get("results") else {}

        t1_ok = bool(
            r_rwc["ok"]
            and read_after_write == sample_txt
            and read_after_clear == ""
            and copy_batch["ok"]
            and copy_res.get("text", "").strip() == note_payload
            and copy_res.get("restored_previous") is True
            and clip_restored_val == sentinel
            and sec_res["ok"] is False
            and sec_res["status"] == "denied"
            and sec_clip.get("redacted") is True
            and sec_clip.get("text") == ""
        )
        report["tests"]["clipboard_ops_live"] = {
            "passed": t1_ok,
            "write_read_exact": read_after_write == sample_txt,
            "clear_empty_exact": read_after_clear == "",
            "copy_selection_text": copy_res.get("text", ""),
            "copy_selection_elapsed_ms": copy_res.get("elapsed_ms"),
            "clipboard_restored_exact": clip_restored_val == sentinel,
            "secret_redacted_denied": bool(sec_res["ok"] is False and sec_clip.get("redacted") is True and sec_clip.get("text") == ""),
        }

        # ------------------------------------------------------------------
        # Test 2: Live multi-monitor `screen_observe(monitor_index=...)`
        # ------------------------------------------------------------------
        obs0 = await runtime.tool_screen_observe(
            monitor_index=0, include_image=True, include_windows=True, max_uia=20, require_fresh=True
        )
        obs_oob = await runtime.tool_screen_observe(monitor_index=9, max_uia=0, require_fresh=False)
        t2_ok = bool(
            obs0["ok"]
            and obs0.get("observed_monitor_index") == 0
            and bool(obs0.get("image_base64"))
            and obs_oob["ok"] is False
            and obs_oob.get("error_code") == "monitor_index_out_of_range"
        )
        report["tests"]["multimonitor_observe_live"] = {
            "passed": t2_ok,
            "observed_monitor_index": obs0.get("observed_monitor_index"),
            "monitor_count": obs0.get("monitor_count"),
            "image_bytes": len(obs0.get("image_base64") or ""),
            "oob_error_code": obs_oob.get("error_code"),
        }

        # ------------------------------------------------------------------
        # Test 3: Live Edge repeat-same-query fix (2 identical queries back-to-back!)
        # ------------------------------------------------------------------
        rep_runs: list[dict[str, Any]] = []
        for k in (1, 2):
            tr = time.perf_counter()
            rg = await runtime.tool_desktop_execute_goal(goal="在Edge搜「VeriPane repeat query」")
            dt = round((time.perf_counter() - tr) * 1000.0, 1)
            rep_runs.append({"run": k, "ok": bool(rg.get("all_passed")), "duration_ms": dt, "readback": rg.get("readback_summary", "")})
        t3_ok = all(r["ok"] and r["duration_ms"] < 6000.0 for r in rep_runs)
        report["tests"]["edge_repeat_query_fix"] = {
            "passed": t3_ok,
            "runs": rep_runs,
        }

        # ------------------------------------------------------------------
        # Test 4: Safety invariants + 5-run 3-app readback regression under One-Time Auth
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_clip = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "clipboard_ops", "op": "write", "text": "blocked"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v19_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V19Run1」，在Edge搜「clipboard_ops」，用计算器算 14+26 并读回结果", "40"),
            ("在记事本写「V19Run2」，在Edge搜「scanline flood」，用计算器算 35*2 并读回结果", "70"),
            ("在记事本写「V19Run3」，在Edge搜「multi monitor」，用计算器算 99-33 并读回结果", "66"),
            ("在记事本写「V19Run4」，在Edge搜「Windows UIA」，用计算器算 144/12 并读回结果", "12"),
            ("在记事本写「V19Run5」，在Edge搜「VeriPane v0.19」，用计算器算 55+45 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append(
                {
                    "run": i,
                    "ok": ok_r,
                    "duration_ms": dt_ms,
                    "calc_readback": calc_sub.get("readback", ""),
                }
            )
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        t4_ok = bool(
            es_clip["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t4_ok,
            "estop_blocked_clipboard_status": es_clip["status"],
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
        # Always restore user's original clipboard!
        if orig_clip:
            write_clipboard_text(orig_clip)
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_edge_windows()
    if "safety_and_three_app_regression_5x" in report["tests"]:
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
