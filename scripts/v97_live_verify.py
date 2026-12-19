"""Live desktop verification suite for VeriPane v0.97.0 (Round 95 — 92 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 92nd Zero-Coordinate Primitive `read_windows_remote_access_and_smb_posture`:
   - Queries live Windows Remote Desktop (RDP/NLA/TermService), Remote Assistance, WinRM,
     OpenSSH Server (`sshd`), and SMBv1/signing/guest policy via pre-bound `advapi32.dll` SCM
     + non-elevated HKLM `winreg` — zero packets, zero elevation, zero screenshots, zero cursor
     movement, zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_remote_access_and_smb_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. Optimized `read_win32_default_apps` (ProgID-first + skip unhandled + intra-call ProgID dedup +
   non-indirect `HKCR\\<ProgId>\\Application\\ApplicationName` fast path) benchmark across all 4
   workloads (`all_13`, `web_3_chrome`, `images_2_photos`, `unhandled_2_office`) + 100.0% Repo-Wide
   (`>= 209`, `0` unslotted) Slotted Dataclasses check + warm `read_win32_windows_remote_access_and_smb_posture`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_remote_access_and_smb_posture`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import dataclasses
import importlib
import inspect
import json
import os
import pkgutil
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

import veripane_brain  # noqa: E402
import veripane_core_py  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import (  # noqa: E402
    _UNIFORM_CONTROL_DISPATCH,
    _UNIFORM_READ_DISPATCH,
    VeriPanePluginRuntime,
)
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import (  # noqa: E402
    read_win32_default_apps,
    read_win32_windows_remote_access_and_smb_posture,
)


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_fast_default_apps_and_slotted() -> dict[str, Any]:
    total_slotted = 0
    total_unslotted = 0
    for pkg in (veripane_core_py, veripane_brain):
        for m in pkgutil.iter_modules(pkg.__path__):
            mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
            for _cname, obj in inspect.getmembers(mod, inspect.isclass):
                if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                    continue
                if "__slots__" in obj.__dict__:
                    total_slotted += 1
                else:
                    total_unslotted += 1

    # Uncached median across 4 real default_apps workloads
    cases = [
        ("all_13", None, 7.868),
        ("web_3_chrome", ("http", "https", ".html"), 0.779),
        ("images_2_photos", (".png", ".jpg"), 2.074),
        ("unhandled_2_office", (".xlsx", ".docx"), 1.015),
    ]
    defapp_metrics: dict[str, Any] = {}
    all_faster = True
    for name, tgts, before_ms in cases:
        r = read_win32_default_apps(targets=tgts)
        assert isinstance(r, dict) and r["checked_count"] > 0
        ts = []
        for _ in range(7):
            t0 = time.perf_counter()
            for _ in range(5):
                read_win32_default_apps(targets=tgts)
            ts.append((time.perf_counter() - t0) * 1000.0 / 5.0)
        ts.sort()
        after_ms = round(ts[3], 3)
        defapp_metrics[f"default_apps_{name}_ms"] = after_ms
        defapp_metrics[f"default_apps_{name}_speedup_x"] = round(before_ms / max(0.001, after_ms), 2)
        if after_ms >= before_ms:
            all_faster = False

    # Warm raw 92nd primitive timing
    sample_raw = read_win32_windows_remote_access_and_smb_posture()
    assert isinstance(sample_raw, dict)
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_remote_access_and_smb_posture()
        assert isinstance(res_raw, dict)
    raw_ra_ms = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)

    return {
        "passed": bool(total_slotted >= 209 and total_unslotted == 0 and all_faster),
        "repo_slotted_dataclass_count": total_slotted,
        "repo_unslotted_dataclass_count": total_unslotted,
        "uniform_read_dispatch_count": len(_UNIFORM_READ_DISPATCH),
        "uniform_control_dispatch_count": len(_UNIFORM_CONTROL_DISPATCH),
        **defapp_metrics,
        "raw_remote_access_smb_posture_warm_ms": raw_ra_ms,
    }


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v97_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v97 live verification local grant",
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
        "version": "0.97.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v97-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 92nd Primitive `read_windows_remote_access_and_smb_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_remote_access_and_smb_posture",
                    "expect_rdp_hardened_or_disabled": True,
                    "expect_smb1_disabled": True,
                    "expect_no_insecure_smb_guest": True,
                }
            ],
            verify_after=False,
        )
        ra1 = ((r1.get("results") or [{}])[0]).get("remote_access_smb_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v97_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_remote_access_and_smb_posture"}],
            verify_after=False,
        )
        ro_ra = ((ro_r.get("results") or [{}])[0]).get("remote_access_smb_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v97-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(ra1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("3389", "5985", "5986", "445", "\\\\", "127.0.", "192.168.", "ssh-rsa", "c:\\")
        )
        t1_ok = bool(
            r1.get("ok")
            and ra1.get("ok")
            and ro_r.get("ok")
            and ro_ra.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and ra1.get("rdp_hardened_or_disabled") is True
            and ra1.get("smb1_protocol_enabled") is False
            and ra1.get("smb_insecure_guest_auth_allowed") is False
            and len(_SEMANTIC_PARSERS) >= 92
        )
        report["tests"]["read_windows_remote_access_and_smb_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(ra1.get("elapsed_ms") or 0.0), 2),
            "rdp_enabled": ra1.get("rdp_enabled"),
            "rdp_nla_required": ra1.get("rdp_nla_required"),
            "rdp_service_state": ra1.get("rdp_service_state"),
            "remote_assistance_enabled": ra1.get("remote_assistance_enabled"),
            "winrm_service_state": ra1.get("winrm_service_state"),
            "openssh_server_installed": ra1.get("openssh_server_installed"),
            "openssh_server_service_state": ra1.get("openssh_server_service_state"),
            "smb_server_service_state": ra1.get("smb_server_service_state"),
            "smb1_protocol_enabled": ra1.get("smb1_protocol_enabled"),
            "smb_insecure_guest_auth_allowed": ra1.get("smb_insecure_guest_auth_allowed"),
            "rdp_hardened_or_disabled": ra1.get("rdp_hardened_or_disabled"),
            "remote_access_posture_hardened": ra1.get("remote_access_posture_hardened"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_ra.get("ok")),
            "readonly_ms": round(float(ro_ra.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: Optimized `read_win32_default_apps` & 209 Slotted Benchmark
        # ------------------------------------------------------------------
        report["tests"]["fast_default_apps_and_209_slotted_bench"] = _bench_fast_default_apps_and_slotted()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_remote_access_and_smb_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v97_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V97Run1」，在Edge搜「VeriPane v0.97 92 Primitives」，用计算器算 97*5 并读回结果", "485"),
            ("在记事本写「V97Run2」，在Edge搜「VeriPane read_windows_remote_access_and_smb_posture」，用计算器算 520+5 并读回结果", "525"),
            ("在记事本写「V97Run3」，在Edge搜「VeriPane fast read_win32_default_apps」，用计算器算 950+20 并读回结果", "970"),
            ("在记事本写「V97Run4」，在Edge搜「VeriPane RDP NLA WinRM SSH SMB1」，用计算器算 1455/15 并读回结果", "97"),
            ("在记事本写「V97Run5」，在Edge搜「VeriPane 92 zero-coord primitives」，用计算器算 92+8 并读回结果", "100"),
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
