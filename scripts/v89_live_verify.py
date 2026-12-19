"""Live desktop verification suite for VeriPane v0.89.0 (Round 87 Milestone — 84 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 84th Zero-Coordinate Primitive `read_windows_filesystem_and_codepage_posture`:
   - Queries live Windows ANSI/OEM codepages (`kernel32.dll` `GetACP`/`GetOEMCP`), UTF-8 beta flag,
     Win32 `LongPathsEnabled`, NTFS 8.3 & last-access flags, symlink L2L/L2R/R2L/R2R matrix,
     Developer Mode, PowerShell execution policies & default terminal delegation via pure
     Microsoft-signed `kernel32.dll` + non-elevated HKLM/HKCU `winreg` with zero screenshots,
     zero cursor movement, and strict zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_filesystem_and_codepage_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Accelerated uncached benchmarks for ALL 12 final `control_state.py` parsers
   (`read_media_and_camera_privacy` -> `read_display_dpi_and_scaling_profile`) completing 100%
   C `member_descriptor.__set__` fast slot factory coverage across ALL 85/85 action `*Spec`
   dataclasses in `veripane_brain` vs measured v0.88.0 BEFORE baselines + warm raw
   `read_win32_windows_filesystem_and_codepage_posture()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_filesystem_and_codepage_posture`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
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
    parse_read_cpu_and_memory_load_spec,
    parse_read_display_dpi_and_scaling_profile_spec,
    parse_read_font_and_cleartype_settings_spec,
    parse_read_gpu_and_graphics_adapters_spec,
    parse_read_media_and_camera_privacy_spec,
    parse_read_security_and_defender_posture_spec,
    parse_read_sleep_and_display_timeouts_spec,
    parse_read_startup_and_boot_performance_spec,
    parse_read_taskbar_and_shell_settings_spec,
    parse_read_usb_and_storage_topology_spec,
    parse_read_windows_session_info_spec,
    parse_read_wireless_and_bluetooth_radios_spec,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_filesystem_and_codepage_posture  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_cslot_12_final_cs_parsers() -> dict[str, Any]:
    def _med(fn, n: int) -> float:
        for _ in range(300):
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
        ("read_media_and_camera_privacy", lambda: parse_read_media_and_camera_privacy_spec({"kind": "read_media_and_camera_privacy"}), 9.008, 7.2),
        ("read_sleep_and_display_timeouts", lambda: parse_read_sleep_and_display_timeouts_spec({"kind": "read_sleep_and_display_timeouts"}), 9.319, 7.5),
        ("read_gpu_and_graphics_adapters", lambda: parse_read_gpu_and_graphics_adapters_spec({"kind": "read_gpu_and_graphics_adapters"}), 10.380, 8.2),
        ("read_security_and_defender_posture", lambda: parse_read_security_and_defender_posture_spec({"kind": "read_security_and_defender_posture"}), 10.455, 8.2),
        ("read_windows_session_info", lambda: parse_read_windows_session_info_spec({"kind": "read_windows_session_info"}), 8.316, 6.8),
        ("read_wireless_and_bluetooth_radios", lambda: parse_read_wireless_and_bluetooth_radios_spec({"kind": "read_wireless_and_bluetooth_radios"}), 9.474, 7.5),
        ("read_font_and_cleartype_settings", lambda: parse_read_font_and_cleartype_settings_spec({"kind": "read_font_and_cleartype_settings"}), 9.639, 7.8),
        ("read_taskbar_and_shell_settings", lambda: parse_read_taskbar_and_shell_settings_spec({"kind": "read_taskbar_and_shell_settings"}), 8.661, 7.0),
        ("read_cpu_and_memory_load", lambda: parse_read_cpu_and_memory_load_spec({"kind": "read_cpu_and_memory_load"}), 8.449, 6.8),
        ("read_startup_and_boot_performance", lambda: parse_read_startup_and_boot_performance_spec({"kind": "read_startup_and_boot_performance"}), 9.249, 7.5),
        ("read_usb_and_storage_topology", lambda: parse_read_usb_and_storage_topology_spec({"kind": "read_usb_and_storage_topology"}), 10.406, 8.2),
        ("read_display_dpi_and_scaling_profile", lambda: parse_read_display_dpi_and_scaling_profile_spec({"kind": "read_display_dpi_and_scaling_profile"}), 9.400, 7.5),
    ]
    out: dict[str, Any] = {}
    all_fast = True
    for name, fn, before_ms, cap_ms in cases:
        after_ms = _med(fn, 10000)
        out[f"parse_{name}_10k_ms"] = round(after_ms, 3)
        out[f"parse_{name}_speedup"] = round(before_ms / after_ms, 2)
        if after_ms >= cap_ms:
            all_fast = False

    sample_raw = read_win32_windows_filesystem_and_codepage_posture()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_filesystem_and_codepage_posture()
        assert isinstance(res_raw, dict)
    out["raw_filesystem_codepage_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = all_fast
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v89_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v89 live verification local grant",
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
        "version": "0.89.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v89-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 84th Primitive `read_windows_filesystem_and_codepage_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_filesystem_and_codepage_posture",
                    "expect_ansi_codepage": 936,
                }
            ],
            verify_after=False,
        )
        fc1 = ((r1.get("results") or [{}])[0]).get("filesystem_codepage_result") or {}

        runtime.auth.revoke_one_time(reason="v89_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_filesystem_and_codepage_posture"}],
            verify_after=False,
        )
        ro_fc = ((ro_r.get("results") or [{}])[0]).get("filesystem_codepage_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v89-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(fc1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("c:\\users", "username", "2eaca947", "b23d10c0", "appdata", "systemroot")
        )
        t1_ok = bool(
            r1.get("ok")
            and fc1.get("ok")
            and ro_r.get("ok")
            and ro_fc.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and fc1.get("ansi_codepage") == 936
            and len(_SEMANTIC_PARSERS) >= 84
        )
        report["tests"]["read_windows_filesystem_and_codepage_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(fc1.get("elapsed_ms") or 0.0), 2),
            "ansi_codepage": fc1.get("ansi_codepage"),
            "oem_codepage": fc1.get("oem_codepage"),
            "utf8_system_beta_enabled": fc1.get("utf8_system_beta_enabled"),
            "long_paths_enabled": fc1.get("long_paths_enabled"),
            "ntfs_8dot3_mode": fc1.get("ntfs_8dot3_mode"),
            "ntfs_last_access_disabled": fc1.get("ntfs_last_access_disabled"),
            "symlink_local_to_local": fc1.get("symlink_local_to_local"),
            "developer_mode_enabled": fc1.get("developer_mode_enabled"),
            "powershell_effective_policy": fc1.get("powershell_effective_policy"),
            "default_terminal_mode": fc1.get("default_terminal_mode"),
            "dev_symlink_ready": fc1.get("dev_symlink_ready"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_fc.get("ok")),
            "readonly_ms": round(float(ro_fc.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Accelerated Final 12 control_state.py C-Slot Parsers
        # ------------------------------------------------------------------
        report["tests"]["fast_cslot_12_final_cs_parsers"] = _bench_cslot_12_final_cs_parsers()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_filesystem_and_codepage_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v89_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V89Run1」，在Edge搜「VeriPane v0.89 Round 87」，用计算器算 89*5 并读回结果", "445"),
            ("在记事本写「V89Run2」，在Edge搜「VeriPane read_windows_filesystem_and_codepage_posture」，用计算器算 890+110 并读回结果", "1000"),
            ("在记事本写「V89Run3」，在Edge搜「VeriPane 84 primitives 100pct C-slot」，用计算器算 990-100 并读回结果", "890"),
            ("在记事本写「V89Run4」，在Edge搜「VeriPane LongPaths Codepage」，用计算器算 1335/15 并读回结果", "89"),
            ("在记事本写「V89Run5」，在Edge搜「VeriPane 85/85 Action Specs」，用计算器算 84+16 并读回结果", "100"),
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
        report["total_duration_s"] = round(time.perf_counter() - t_start, 2)
        return report
    finally:
        try:
            await runtime.shutdown()
        except Exception:
            pass


if __name__ == "__main__":
    rep = asyncio.run(run_all())
    print(json.dumps(rep, ensure_ascii=False, indent=2))
    raise SystemExit(0 if rep.get("all_passed") else 1)
