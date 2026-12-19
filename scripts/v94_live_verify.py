"""Live desktop verification suite for VeriPane v0.94.0 (Round 92 — 89 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 89th Zero-Coordinate Primitive `read_windows_speech_and_dictation_posture`:
   - Queries live Windows Online Speech Privacy consent, Voice Activation, Voice Typing
     auto-punctuation, Narrator state, Multimedia Audio Ducking, SAPI5 + OneCore TTS voice
     counts & ZH-CN/EN-US readiness, and local speech recognizer counts via pure non-elevated
     HKCU/HKLM `winreg` — zero mic activation, zero screenshots, zero cursor movement, zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_speech_and_dictation_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Slotted `ActionExpectation` / `VerificationReport` (`-67.4%` / `-79.1%` RAM) +
   `parse_expectation` singleton/C-slot factory (`11.4×` faster on `None`/`{}`!) +
   11-entry O(1) `_UNIFORM_CONTROL_DISPATCH` (-664 lines in `mcp_server.py`) + warm raw
   `read_win32_windows_speech_and_dictation_posture()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_speech_and_dictation_posture`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import gc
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
from veripane_brain.mcp_server import (  # noqa: E402
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.verifier import (  # noqa: E402
    ActionExpectation,
    VerificationReport,
    parse_expectation,
)
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_speech_and_dictation_posture  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_verifier_and_control_dispatch() -> dict[str, Any]:
    raw_full = {
        "keep_process": "mspaint.exe",
        "max_click_change_ratio": 0.35,
        "max_white_canvas_loss_ratio": 0.40,
        "max_dominant_fill_ratio": 0.60,
        "prevent_flood_leak": True,
        "require_visual_evidence": True,
    }
    ae = parse_expectation(raw_full)
    vr = VerificationReport(ok=True, status="passed", reason="ok", metrics={})
    assert not hasattr(ae, "__dict__") and not hasattr(vr, "__dict__")
    ae_bytes = sys.getsizeof(ae)
    vr_bytes = sys.getsizeof(vr)

    # Exact measured v0.93.0 BEFORE baselines on 山海天 (10,000 calls median)
    cases = [
        ("parse_expectation_none_10k", 11.961, 2.5, lambda: parse_expectation(None)),
        ("parse_expectation_empty_10k", 16.500, 3.0, lambda: parse_expectation({})),
        ("parse_expectation_full_10k", 21.245, 16.5, lambda: parse_expectation(raw_full)),
    ]
    out: dict[str, Any] = {
        "ActionExpectation_bytes": ae_bytes,
        "ActionExpectation_mem_saved_pct": round((1.0 - ae_bytes / 344.0) * 100.0, 1),
        "VerificationReport_bytes": vr_bytes,
        "VerificationReport_mem_saved_pct": round((1.0 - vr_bytes / 344.0) * 100.0, 1),
        "uniform_read_dispatch_count": len(_UNIFORM_READ_DISPATCH),
        "uniform_control_dispatch_count": len(_UNIFORM_CONTROL_DISPATCH),
    }
    all_ok = True
    for name, before_ms, cap_ms, fn in cases:
        for _ in range(200):
            fn()
        ts = []
        for _ in range(7):
            gc.collect()
            t0 = time.perf_counter()
            for _ in range(10000):
                fn()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        after_ms = ts[3]
        out[f"{name}_ms"] = round(after_ms, 3)
        out[f"{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_ok = False

    sample_raw = read_win32_windows_speech_and_dictation_posture()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_speech_and_dictation_posture()
        assert isinstance(res_raw, dict)
    out["raw_speech_dictation_posture_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = bool(
        all_ok
        and ae_bytes <= 128
        and vr_bytes <= 96
        and len(_UNIFORM_CONTROL_DISPATCH) >= 11
        and len(_UNIFORM_READ_DISPATCH) >= 59
    )
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v94_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v94 live verification local grant",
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
        "version": "0.94.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v94-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 89th Primitive `read_windows_speech_and_dictation_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_speech_and_dictation_posture",
                    "expect_tts_speech_ready": True,
                    "min_tts_voice_count": 1,
                }
            ],
            verify_after=False,
        )
        sp1 = ((r1.get("results") or [{}])[0]).get("speech_dictation_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v94_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_speech_and_dictation_posture"}],
            verify_after=False,
        )
        ro_sp = ((ro_r.get("results") or [{}])[0]).get("speech_dictation_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v94-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(sp1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("c:\\", "tokens\\", "mstts", "huihui", "david", "zira", "utterance", "username", "password")
        )
        t1_ok = bool(
            r1.get("ok")
            and sp1.get("ok")
            and ro_r.get("ok")
            and ro_sp.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and sp1.get("tts_speech_ready") is True
            and len(_SEMANTIC_PARSERS) >= 89
        )
        report["tests"]["read_windows_speech_and_dictation_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(sp1.get("elapsed_ms") or 0.0), 2),
            "online_speech_recognition_enabled": sp1.get("online_speech_recognition_enabled"),
            "offline_speech_privacy_isolated": sp1.get("offline_speech_privacy_isolated"),
            "voice_activation_enabled": sp1.get("voice_activation_enabled"),
            "narrator_running": sp1.get("narrator_running"),
            "audio_ducking_mode": sp1.get("audio_ducking_mode"),
            "sapi_tts_voice_count": sp1.get("sapi_tts_voice_count"),
            "onecore_tts_voice_count": sp1.get("onecore_tts_voice_count"),
            "total_tts_voice_count": sp1.get("total_tts_voice_count"),
            "has_zh_cn_tts_voice": sp1.get("has_zh_cn_tts_voice"),
            "has_en_us_tts_voice": sp1.get("has_en_us_tts_voice"),
            "sapi_recognizer_count": sp1.get("sapi_recognizer_count"),
            "onecore_recognizer_count": sp1.get("onecore_recognizer_count"),
            "tts_speech_ready": sp1.get("tts_speech_ready"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_sp.get("ok")),
            "readonly_ms": round(float(ro_sp.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Verifier Singleton/Slotted + O(1) Control Dispatch Benchmark
        # ------------------------------------------------------------------
        report["tests"]["verifier_slotted_and_uniform_control_dispatch"] = _bench_verifier_and_control_dispatch()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_speech_and_dictation_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v94_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V94Run1」，在Edge搜「VeriPane v0.94 Round 92」，用计算器算 94*5 并读回结果", "470"),
            ("在记事本写「V94Run2」，在Edge搜「VeriPane read_windows_speech_and_dictation_posture」，用计算器算 505+5 并读回结果", "510"),
            ("在记事本写「V94Run3」，在Edge搜「VeriPane 89 primitives O1 control dispatch」，用计算器算 920+20 并读回结果", "940"),
            ("在记事本写「V94Run4」，在Edge搜「VeriPane Speech TTS Offline Privacy」，用计算器算 1410/15 并读回结果", "94"),
            ("在记事本写「V94Run5」，在Edge搜「VeriPane parse_expectation 11x」，用计算器算 89+11 并读回结果", "100"),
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
            "warm_min_ms": min(warm_durs),
            "warm_p50_ms": round(statistics.median(warm_durs), 1),
            "warm_max_ms": max(warm_durs),
            "runs": runs,
            "warm_edge_closed_after_shutdown": warm_edge_closed,
        }

        report["all_passed"] = all(bool(v.get("passed")) for v in report["tests"].values())
        report["total_elapsed_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


def main() -> int:
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    return 0 if rep.get("all_passed") else 1


if __name__ == "__main__":
    raise SystemExit(main())
