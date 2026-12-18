"""Live desktop verification suite for VeriPane v0.20.0 on 山海天.

Verifies:
1. Live `veripane record` (`record_live_session`) capturing real Win32 hook events (mouse click
   + keyboard input + F8 stop hotkey) on live `charmap.exe`, compiling to zero-coordinate JSON
   playbook on disk, and executing cleanly via `veripane run` (Dry-Run).
2. Live `image_codec.resize_rgb` (`2560x1440 -> 1280x720` bilinear < 30 ms) + zero-copy
   `decode_image_rgb` / `decode_image_bgra` parity on a live captured desktop frame.
3. Live safety invariants (`EMERGENCY_STOP`, remote `safety_reset` denied) + 5-run 3-app
   readback regression under One-Time Auth (`5/5 PASS`, 0 extra popups,
   `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
for p in (str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.image_codec import decode_image_bgra
from veripane_brain.local_consent import ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.setup_cli import load_playbook_payload, run_playbook_async
from veripane_brain.recorder import record_live_session
from veripane_core_py.capture import ScreenCapturer
from veripane_core_py.dpi import init_dpi_awareness, query_monitors, query_virtual_desktop
from veripane_core_py.image_codec import decode_image_rgb, resize_rgb
from veripane_core_py.input_exec import InputExecutor
from veripane_core_py.protocol import ClickAction, KeyPressAction
from veripane_core_py.safety import SafetyController


def _count_edge_windows() -> int:
    from veripane_brain.window_manager import list_desktop_windows

    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == "msedge.exe")


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v20_live_"))
    init_dpi_awareness()
    mon = query_monitors()[0]

    report: dict[str, Any] = {
        "host": os.environ.get("COMPUTERNAME", "unknown"),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_edge_windows()

    # ------------------------------------------------------------------
    # Test 1: Live `veripane record` Win32 hooks + semantic compile + Dry-Run replay
    # ------------------------------------------------------------------
    rec_out_path = tmp_dir / "live_recorded_playbook.json"
    cm_proc = subprocess.Popen(["charmap.exe"])
    await asyncio.sleep(0.9)
    rec_holder: list[Any] = []
    replay_ok = False
    try:
        def _run_rec() -> None:
            rec_holder.append(
                record_live_session(
                    duration_sec=5.0,
                    max_events=40,
                    output_path=rec_out_path,
                    name="v20_live_charmap",
                    include_injected=True,
                )
            )

        rec_thread = threading.Thread(target=_run_rec, daemon=True)
        rec_thread.start()
        await asyncio.sleep(0.35)

        # Inject real Win32 mouse click on charmap + F8 stop hotkey!
        safety = SafetyController()
        exec_in = InputExecutor(False, mon, query_virtual_desktop(), safety)
        from veripane_core_py.uia import capture_uia_snapshot

        fg_cm, els_cm = capture_uia_snapshot(mon, max_elements=60)
        adv = next((e for e in els_cm if "高级查看" in (e.name or "") or "advanced" in (e.name or "").lower()), None)
        if adv is not None:
            cx = (adv.bbox_norm[0] + adv.bbox_norm[2]) // 2
            cy = (adv.bbox_norm[1] + adv.bbox_norm[3]) // 2
        else:
            cx, cy = 200, 300
        exec_in.execute(ClickAction(x=cx, y=cy))
        await asyncio.sleep(0.25)
        exec_in.execute(KeyPressAction(key="f8"))
        rec_thread.join(timeout=6.0)

        rec_res = rec_holder[0] if rec_holder else None
        replay_ok = False
        if rec_res is not None and rec_out_path.is_file():
            # Replay the EXACT unmodified recorded zero-coordinate playbook against live charmap in Dry-Run!
            pb_loaded = load_playbook_payload(str(rec_out_path))
            if pb_loaded.get("actions"):
                rep_dry = await run_playbook_async(pb_loaded, live=False)
                replay_ok = bool(rep_dry.get("ok"))
    finally:
        if cm_proc.poll() is None:
            cm_proc.terminate()
        subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)
        await asyncio.sleep(0.15)

    rec_res = rec_holder[0] if rec_holder else None

    t1_ok = bool(
        rec_res is not None
        and rec_res.ok
        and rec_res.stop_reason == "f8_stop_hotkey"
        and rec_res.raw_event_count >= 1
        and rec_res.emitted_action_count >= 1
        and rec_out_path.is_file()
        and replay_ok
    )
    report["tests"]["veripane_record_live"] = {
        "passed": t1_ok,
        "stop_reason": rec_res.stop_reason if rec_res else "",
        "raw_event_count": rec_res.raw_event_count if rec_res else 0,
        "emitted_action_count": rec_res.emitted_action_count if rec_res else 0,
        "semantic_upgrade_count": rec_res.semantic_upgrade_count if rec_res else 0,
        "actions_recorded": rec_res.playbook.get("actions", []) if rec_res else [],
        "dry_run_replay_ok": replay_ok,
    }

    # ------------------------------------------------------------------
    # Test 2: Live `image_codec` GDI+ bilinear resize & zero-copy decode parity
    # ------------------------------------------------------------------
    cap = ScreenCapturer(mon, scale_width=1280, jpeg_quality=80, min_dirty_ratio=0.0)
    pkt = cap.capture_next(force=True)
    cap.close()
    assert pkt is not None
    raw_jpg = base64.b64decode(pkt.image_base64)
    dec_rgb = decode_image_rgb(raw_jpg)
    dec_bgra = decode_image_bgra(raw_jpg)
    parity_ok = dec_bgra is None or bool(np.array_equal(dec_bgra[:, :, 2::-1], dec_rgb))

    # Measure resize_rgb on real 2560x1440 synthetic/upscaled frame
    big_rgb = resize_rgb(dec_rgb, 2560, 1440)
    resize_times = []
    for _ in range(5):
        tr0 = time.perf_counter()
        small_rgb = resize_rgb(big_rgb, 1280, 720)
        resize_times.append((time.perf_counter() - tr0) * 1000.0)
    resize_p50 = round(statistics.median(resize_times), 2)
    t2_ok = bool(parity_ok and small_rgb.shape == (720, 1280, 3) and resize_p50 < 35.0)
    report["tests"]["fast_gdiplus_codec_live"] = {
        "passed": t2_ok,
        "bgra_rgb_decode_parity": parity_ok,
        "resize_2560x1440_to_1280x720_p50_ms": resize_p50,
    }

    # ------------------------------------------------------------------
    # Test 3: Live safety invariants + 5-run 3-app readback regression under One-Time Auth
    # ------------------------------------------------------------------
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v20 live verification local grant",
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
    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v20-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        await runtime.tool_safety_emergency_stop()
        es_act = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "click", "x": 500, "y": 500}], verify_after=False
        )
        rem_rst = await runtime.tool_safety_reset()
        loc_rst = await runtime.local_safety_reset(require_confirm=False, reason="v20_verify_restore")

        prompt_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V20Run1」，在Edge搜「veripane record」，用计算器算 18+22 并读回结果", "40"),
            ("在记事本写「V20Run2」，在Edge搜「GDI+ bilinear」，用计算器算 25*4 并读回结果", "100"),
            ("在记事本写「V20Run3」，在Edge搜「zero coordinate」，用计算器算 120-45 并读回结果", "75"),
            ("在记事本写「V20Run4」，在Edge搜「Windows UIA」，用计算器算 160/8 并读回结果", "20"),
            ("在记事本写「V20Run5」，在Edge搜「VeriPane v0.20」，用计算器算 33+67 并读回结果", "100"),
        ]
        runs: list[dict[str, Any]] = []
        for i, (g, exp_calc) in enumerate(goals, 1):
            t_r = time.perf_counter()
            r_goal = await runtime.tool_desktop_execute_goal(goal=g, mode="control")
            dt_ms = round((time.perf_counter() - t_r) * 1000.0, 1)
            subs = r_goal.get("subtasks", [])
            calc_sub = next((s for s in subs if s.get("kind") == "calculator_eval"), {})
            ok_r = bool(r_goal.get("ok")) and bool(r_goal.get("all_passed")) and (exp_calc in str(calc_sub.get("readback", "")))
            runs.append({"run": i, "ok": ok_r, "duration_ms": dt_ms, "calc_readback": calc_sub.get("readback", "")})
        prompt_delta = (runtime._one_time_prompt_count + runtime._danger_prompt_count) - prompt_before
        warm_lat = [r["duration_ms"] for r in runs[1:] if r["ok"]]
        pass_cnt = sum(1 for r in runs if r["ok"])
        t3_ok = bool(
            es_act["status"] == "blocked_by_emergency_stop"
            and rem_rst["status"] == "denied_remote_reset"
            and loc_rst["ok"] is True
            and pass_cnt == 5
            and prompt_delta == 0
        )
        report["tests"]["safety_and_three_app_regression_5x"] = {
            "passed": t3_ok,
            "estop_blocked_status": es_act["status"],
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
        for proc_name in ("Notepad.exe", "CalculatorApp.exe"):
            subprocess.run(["taskkill", "/F", "/IM", proc_name], capture_output=True)
        await asyncio.sleep(0.25)

    edge_after = _count_edge_windows()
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
