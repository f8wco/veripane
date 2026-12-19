"""Live desktop verification suite for VeriPane v0.82.0 (Round 80 — 77 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 77th Zero-Coordinate Primitive `read_usb_and_storage_topology`:
   - Queries live Windows logical drive types, filesystems, read-only flags, SSD vs HDD seek-penalty
     detection, and storage bus types (NVMe/SATA/USB) via pure Microsoft-signed `kernel32.dll`
     (`GetLogicalDrives`, `GetDriveTypeW`, `GetVolumeInformationW`, `DeviceIoControl(IOCTL_STORAGE_QUERY_PROPERTY)`)
     with zero admin elevation, zero screenshots, and strict zero PII (never queries volume labels,
     disk serial numbers, vendor/model strings, or UNC paths).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_usb_and_storage_topology` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for the final 11 parsers in `control_state.py`
   (`read_printer_status` through `read_windows_session_info` — completing 100% of all 47 parsers
   in `control_state.py`) vs pre-Round-80 baselines on `山海天` + warm raw
   `read_win32_usb_and_storage_topology()` timing.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_usb_and_storage_topology`, remote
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

from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.control_state import (  # noqa: E402
    parse_read_accessibility_settings_spec,
    parse_read_default_apps_spec,
    parse_read_display_hdr_and_nightlight_spec,
    parse_read_gpu_and_graphics_adapters_spec,
    parse_read_media_and_camera_privacy_spec,
    parse_read_os_and_hardware_profile_spec,
    parse_read_printer_status_spec,
    parse_read_security_and_defender_posture_spec,
    parse_read_sleep_and_display_timeouts_spec,
    parse_read_windows_services_spec,
    parse_read_windows_session_info_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_usb_and_storage_topology  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_11_final_cs_parsers() -> dict[str, Any]:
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
        ("read_printer_status", lambda: parse_read_printer_status_spec({"kind": "read_printer_status", "expect_no_errors": True}), 27.873, 21.0),
        ("read_accessibility_settings", lambda: parse_read_accessibility_settings_spec({"kind": "read_accessibility_settings", "expect_high_contrast_active": False}), 25.350, 19.5),
        ("read_display_hdr_and_nightlight", lambda: parse_read_display_hdr_and_nightlight_spec({"kind": "read_display_hdr_and_nightlight", "expect_night_light_active": False}), 19.445, 16.0),
        ("read_windows_services", lambda: parse_read_windows_services_spec({"kind": "read_windows_services", "expect_audio_ready": True}), 22.543, 17.5),
        ("read_os_and_hardware_profile", lambda: parse_read_os_and_hardware_profile_spec({"kind": "read_os_and_hardware_profile", "expect_os_family": "windows_11"}), 25.678, 19.5),
        ("read_default_apps", lambda: parse_read_default_apps_spec({"kind": "read_default_apps", "targets": ["http", ".txt"]}), 26.680, 21.5),
        ("read_media_and_camera_privacy", lambda: parse_read_media_and_camera_privacy_spec({"kind": "read_media_and_camera_privacy", "expect_webcam_in_use": False}), 18.544, 15.0),
        ("read_sleep_and_display_timeouts", lambda: parse_read_sleep_and_display_timeouts_spec({"kind": "read_sleep_and_display_timeouts", "expect_screensaver_inactive": True}), 18.191, 15.0),
        ("read_gpu_and_graphics_adapters", lambda: parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters", "expect_dxgi_capture_ready": True}), 19.050, 16.5),
        ("read_security_and_defender_posture", lambda: parse_read_security_and_defender_posture_spec({"kind": "read_security_and_defender_posture", "expect_uac_enabled": True}), 18.434, 15.5),
        ("read_windows_session_info", lambda: parse_read_windows_session_info_spec({"kind": "read_windows_session_info", "expect_console_session": True}), 15.198, 13.0),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_usb_and_storage_topology()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(50):
        res_raw = read_win32_usb_and_storage_topology()
        assert isinstance(res_raw, dict)
    out["raw_storage_topology_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 50.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v82_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v82 live verification local grant",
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
        "version": "0.82.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v82-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 77th Primitive `read_usb_and_storage_topology`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_usb_and_storage_topology",
                    "expect_system_drive_ssd": True,
                    "expect_filesystem": "ntfs",
                    "expect_min_fixed_drives": 1,
                }
            ],
            verify_after=False,
        )
        st1 = ((r1.get("results") or [{}])[0]).get("storage_topology_result") or {}

        runtime.auth.revoke_one_time(reason="v82_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_usb_and_storage_topology"}],
            verify_after=False,
        )
        ro_st = ((ro_r.get("results") or [{}])[0]).get("storage_topology_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v82-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(st1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("volume_label", "serial_number", "vendor_id", "product_id", "unc_path", "c:\\users")
        )
        t1_ok = bool(
            r1.get("ok")
            and st1.get("ok")
            and ro_r.get("ok")
            and ro_st.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and st1.get("system_drive") == "C:"
            and st1.get("system_drive_media") == "ssd"
            and int(st1.get("fixed_count") or 0) >= 1
        )
        report["tests"]["read_usb_and_storage_topology_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(st1.get("elapsed_ms") or 0.0), 2),
            "volume_count": st1.get("volume_count"),
            "fixed_count": st1.get("fixed_count"),
            "ssd_count": st1.get("ssd_count"),
            "hdd_count": st1.get("hdd_count"),
            "nvme_count": st1.get("nvme_count"),
            "usb_storage_count": st1.get("usb_storage_count"),
            "system_drive": st1.get("system_drive"),
            "system_drive_media": st1.get("system_drive_media"),
            "system_drive_bus": st1.get("system_drive_bus"),
            "system_drive_filesystem": st1.get("system_drive_filesystem"),
            "volumes": st1.get("volumes"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_st.get("ok")),
            "readonly_ms": round(float(ro_st.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Final 11 Control-State Parser Benchmarks
        # ------------------------------------------------------------------
        report["tests"]["fast_11_final_cs_parsers_benchmarks"] = _bench_fast_11_final_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_usb_and_storage_topology"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v82_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V82Run1」，在Edge搜「VeriPane v0.82 Round 80」，用计算器算 82*5 并读回结果", "410"),
            ("在记事本写「V82Run2」，在Edge搜「VeriPane read_usb_and_storage_topology」，用计算器算 820+180 并读回结果", "1000"),
            ("在记事本写「V82Run3」，在Edge搜「VeriPane IOCTL_STORAGE_QUERY_PROPERTY」，用计算器算 970-150 并读回结果", "820"),
            ("在记事本写「V82Run4」，在Edge搜「VeriPane 77 primitives」，用计算器算 1230/15 并读回结果", "82"),
            ("在记事本写「V82Run5」，在Edge搜「VeriPane 100pct slotted parsers」，用计算器算 77+23 并读回结果", "100"),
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
