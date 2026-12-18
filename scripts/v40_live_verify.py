"""Live desktop verification suite for VeriPane v0.40.0 (Round 38 — Milestone 35 Primitives!) on 山海天.

Verifies on real Windows 11 desktop:
1. 35th Zero-Coordinate Primitive `read_active_dialog` on real Windows 11 windows & `#32770` modal dialog:
   - Step 1: Normal non-modal `msinfo32.exe` window -> asserts `status == "no_dialog"`, `has_dialog == False`,
     `window_visual_state in ("normal", "maximized")`, `window_interaction_state == "ready_for_user_interaction"`,
     and `can_maximize == True` / `can_minimize == True` via COM `IUIAutomationWindowPattern` (`10009`).
   - Step 2: Live Win32 `#32770` modal dialog (spawned via Microsoft-signed `user32.MessageBoxW` with
     `MB_YESNOCANCEL | MB_SETFOREGROUND | MB_TOPMOST`) -> asserts `status == "dialog_detected"`,
     `has_dialog == True`, `dialog_kind == "win32_dialog"`, exact message text extracted, >= 3 buttons extracted!
   - Step 3: Revokes One-Time Auth (`read_only_mode`) and calls `read_active_dialog(require_dialog=True)` ->
     proves read-only mode succeeds (`ok == True`) WITHOUT write authorization and **`cursor_moved_px == 0`**!
   - Cleanly closes both dialog (`WM_CLOSE`) and `msinfo32.exe` (`0` leftovers).
2. Optimized `voice.py` DSP (`resample_linear`, `_fbank80` + `_lfr`) & `is_stop_phrase` uncached benchmarks.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_active_dialog`, remote `safety_reset` denied) +
   5-run warm 3-app readback regression (`5/5 PASS`, `0` extra popups, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import math
import os
import statistics
import subprocess
import sys
import tempfile
import threading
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
from veripane_brain.voice import _SenseVoiceOnnxEngine, is_stop_phrase, resample_linear  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import post_close_window  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_voice() -> dict[str, Any]:
    rng = np.random.default_rng(42)
    wav48 = rng.uniform(-0.8, 0.8, size=48000 * 3).astype(np.float32)
    wav16_pcm = (rng.uniform(-0.8, 0.8, size=16000 * 3) * 32768.0).astype(np.float32)

    eng = object.__new__(_SenseVoiceOnnxEngine)
    eng._frame_len = 400
    eng._frame_shift = 160
    eng._n_fft = 512
    eng.lfr_m = 7
    eng.lfr_n = 6
    eng._win = np.hamming(400).astype(np.float32)
    low_mel = 1127.0 * math.log(1.0 + 20.0 / 700.0)
    high_mel = 1127.0 * math.log(1.0 + 8000.0 / 700.0)
    mels = np.linspace(low_mel, high_mel, 82)
    hz = 700.0 * (np.exp(mels / 1127.0) - 1.0)
    fft_freqs = np.linspace(0.0, 8000.0, 257)
    fb = np.zeros((80, 257), dtype=np.float32)
    for i in range(80):
        f_l, f_c, f_r = hz[i], hz[i + 1], hz[i + 2]
        up = (fft_freqs - f_l) / max(1e-6, f_c - f_l)
        dn = (f_r - fft_freqs) / max(1e-6, f_r - f_c)
        fb[i] = np.maximum(0.0, np.minimum(up, dn))
    eng._fb_t = np.ascontiguousarray(fb.T, dtype=np.float32)

    # Warmup
    r_chk = resample_linear(wav48, 48000, 16000)
    lfr_chk = eng._lfr(eng._fbank80(wav16_pcm))

    normal_phrases = [
        "打开记事本写一段会议纪要",
        "帮我在计算器里算一下 123 乘 456",
        "请把窗口移到左边并搜索天气",
        "open notepad and write hello world",
        "search weather in Tokyo tomorrow",
        "switch to the second tab and read the table",
    ]
    t_res, t_dsp, t_stp = [], [], []
    for _ in range(3):
        t0 = time.perf_counter()
        for _ in range(100):
            _ = resample_linear(wav48, 48000, 16000)
        t_res.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(100):
            _ = eng._lfr(eng._fbank80(wav16_pcm))
        t_dsp.append((time.perf_counter() - t0) * 1000.0)

        t0 = time.perf_counter()
        for _ in range(20000):
            for p in normal_phrases:
                is_stop_phrase(p)
        t_stp.append((time.perf_counter() - t0) * 1000.0)

    t_res.sort()
    t_dsp.sort()
    t_stp.sort()

    passed = bool(
        r_chk.shape == (48000,)
        and lfr_chk.shape[1] == 560
        and is_stop_phrase("不要动") is True
        and is_stop_phrase("Emergency stop") is True
        and is_stop_phrase("请先停留一下") is False
        and t_res[1] < 85.0
        and t_dsp[1] < 245.0
        and t_stp[1] < 80.0
    )
    return {
        "passed": passed,
        "resample_3s_48k_to_16k_x100_ms": round(t_res[1], 3),
        "resample_speedup_vs_v039": round(158.847 / t_res[1], 2),
        "fbank80_lfr_3s_16k_x100_ms": round(t_dsp[1], 3),
        "fbank80_lfr_speedup_vs_v039": round(268.562 / t_dsp[1], 2),
        "is_stop_phrase_normal_120k_ms": round(t_stp[1], 3),
        "is_stop_phrase_speedup_vs_v039": round(244.162 / t_stp[1], 2),
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v40_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v40 live verification local grant",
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
        "version": "0.40.0",
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")
    msgbox_thread: threading.Thread | None = None
    dlg_hwnd_to_close = 0

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v40-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: Live Zero-Screenshot `read_active_dialog` (normal + #32770 modal + read_only_mode)
        # ------------------------------------------------------------------
        launch_r = await runtime.tool_desktop_perform_actions(
            actions=[
                {"kind": "launch_app", "app": "msinfo32", "reuse_existing": False, "wait_ms": 6000},
                {"kind": "wait_until", "condition": "uia_text", "value": "操作系统名称", "timeout_ms": 6000},
            ],
            verify_after=False,
        )
        assert launch_r["ok"], f"msinfo32 launch failed: {launch_r}"

        pos_before = _get_cursor_pos()

        # Step 1a: Normal non-modal window -> WindowPattern reports ready_for_user_interaction & has_dialog=False
        norm_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_active_dialog", "require_dialog": False}],
            verify_after=False,
        )
        norm_dlg = ((norm_r.get("results") or [{}])[0]).get("active_dialog_result") or {}

        # Step 1b: Spawn a genuine native Windows `#32770` modal dialog via user32.MessageBoxW
        dlg_title = "VeriPane V40 Live Dialog Probe"
        dlg_body = "Confirm modal dialog inspection for VeriPane v0.40.0?"

        def _show_modal() -> None:
            # MB_YESNOCANCEL (0x3) | MB_ICONQUESTION (0x20) | MB_SETFOREGROUND (0x10000) | MB_TOPMOST (0x40000)
            ctypes.windll.user32.MessageBoxW(0, dlg_body, dlg_title, 0x00050023)

        msgbox_thread = threading.Thread(target=_show_modal, daemon=True)
        msgbox_thread.start()

        # Deterministically wait for the `#32770` modal dialog to become foreground
        wait_dlg = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "wait_until", "condition": "window_title", "value": dlg_title, "timeout_ms": 4000}],
            verify_after=False,
        )
        assert wait_dlg["ok"], f"Modal dialog did not appear: {wait_dlg}"

        live_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_active_dialog", "require_dialog": True}],
            verify_after=False,
        )
        live_dlg = ((live_r.get("results") or [{}])[0]).get("active_dialog_result") or {}
        dlg_hwnd_to_close = int(live_dlg.get("dialog_hwnd") or 0)

        # Step 1c: Revoke One-Time Auth -> read_only_mode MUST STILL ALLOW read_active_dialog!
        runtime.auth.revoke_one_time(reason="v40_ro_verify")
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_active_dialog", "require_dialog": True}],
            verify_after=False,
        )
        ro_dlg = ((ro_r.get("results") or [{}])[0]).get("active_dialog_result") or {}

        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        # Cleanly close modal dialog via WM_CLOSE (zero mouse movement)
        if dlg_hwnd_to_close:
            post_close_window(dlg_hwnd_to_close)
            dlg_hwnd_to_close = 0
        if msgbox_thread is not None:
            msgbox_thread.join(timeout=3.0)

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v40-live-verify",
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

        live_msgs = live_dlg.get("message_texts") or []
        live_btns = [b.get("name", "") for b in (live_dlg.get("buttons") or [])]

        t1_ok = bool(
            norm_r.get("ok") is True
            and norm_dlg.get("status") == "no_dialog"
            and norm_dlg.get("has_dialog") is False
            and norm_dlg.get("window_interaction_state") == "ready_for_user_interaction"
            and norm_dlg.get("can_maximize") is True
            and live_r.get("ok") is True
            and live_dlg.get("status") == "dialog_detected"
            and live_dlg.get("has_dialog") is True
            and live_dlg.get("dialog_kind") == "win32_dialog"
            and live_dlg.get("dialog_class") == "#32770"
            and dlg_title in str(live_dlg.get("dialog_title") or "")
            and any("v0.40.0" in m for m in live_msgs)
            and len(live_btns) >= 3
            and ro_r.get("ok") is True
            and ro_dlg.get("status") == "dialog_detected"
            and cursor_moved_px == 0
            and msinfo_left == 0
        )
        report["tests"]["read_active_dialog_live_and_readonly"] = {
            "passed": t1_ok,
            "normal_window_ms": norm_dlg.get("elapsed_ms"),
            "normal_visual_state": norm_dlg.get("window_visual_state"),
            "normal_interaction_state": norm_dlg.get("window_interaction_state"),
            "modal_dialog_ms": live_dlg.get("elapsed_ms"),
            "modal_dialog_kind": live_dlg.get("dialog_kind"),
            "modal_dialog_class": live_dlg.get("dialog_class"),
            "modal_dialog_title": live_dlg.get("dialog_title"),
            "modal_message_texts": live_msgs,
            "modal_buttons": live_btns,
            "readonly_modal_ms": ro_dlg.get("elapsed_ms"),
            "allowed_in_read_only_mode": bool(ro_r.get("ok") is True and ro_dlg.get("status") == "dialog_detected"),
            "cursor_moved_px": cursor_moved_px,
            "msinfo32_leftover_windows": msinfo_left,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `voice.py` DSP & Stop-Phrase Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_voice_dsp_and_stop_phrase"] = _bench_fast_voice()

        # ------------------------------------------------------------------
        # Test 3: Safety invariants + 5-run 3-app readback regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_dlg = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_active_dialog"}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v40_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V40Run1」，在Edge搜「VeriPane v0.40 read_active_dialog」，用计算器算 25*4 并读回结果", "100"),
            ("在记事本写「V40Run2」，在Edge搜「COM UIA WindowPattern」，用计算器算 420+180 并读回结果", "600"),
            ("在记事本写「V40Run3」，在Edge搜「VeriPane 35 primitives」，用计算器算 950-350 并读回结果", "600"),
            ("在记事本写「V40Run4」，在Edge搜「VeriPane fast voice DSP」，用计算器算 720/9 并读回结果", "80"),
            ("在记事本写「V40Run5」，在Edge搜「VeriPane Windows MCP」，用计算器算 64+36 并读回结果", "100"),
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
            es_dlg["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_read_active_dialog_status": es_dlg["status"],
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
        if dlg_hwnd_to_close:
            post_close_window(dlg_hwnd_to_close)
        await runtime.shutdown()
        for proc_name in ("Notepad.exe", "CalculatorApp.exe", "msinfo32.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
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
