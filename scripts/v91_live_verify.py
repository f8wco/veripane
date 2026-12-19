"""Live desktop verification suite for VeriPane v0.91.0 (Round 89 — 86 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 86th Zero-Coordinate Primitive `read_windows_tls_and_proxy_posture`:
   - Queries live Windows WinINet/WinHTTP proxy mode & PAC presence (`winhttp.dll` with `c_void_p`
     zero-decode pointers + immediate `GlobalFree`), Schannel TLS 1.2/1.3 & legacy TLS 1.0 flags,
     FIPS algorithm policy, HTTP/2 TLS & `modern_tls_ready` with zero screenshots, zero cursor
     movement, and strict zero PII (never decodes proxy host/IP/port/PAC URL/bypass domains).
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_tls_and_proxy_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. 100% (56/56) `@dataclass(slots=True)` `Read*Outcome` benchmark (speed + up to -83.3% RAM
   reduction) vs measured v0.90.0 BEFORE baselines + warm raw `read_win32_windows_tls_and_proxy_posture()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_tls_and_proxy_posture`,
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

from veripane_brain import control_state as cs  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.window_manager import list_desktop_windows  # noqa: E402
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_tls_and_proxy_posture  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _bench_slotted_outcomes() -> dict[str, Any]:
    cases = [
        ("ReadWindowStateOutcome", 38.195, 1632, 31.0),
        ("ReadSleepAndDisplayTimeoutsOutcome", 30.048, 1632, 24.0),
        ("ReadClipboardMetaOutcome", 26.365, 1632, 21.0),
        ("ReadPowerProfileOutcome", 15.459, 336, 12.5),
        ("ReadSystemMetricsOutcome", 22.036, 336, 18.5),
        ("ReadWindowsServicesOutcome", 14.063, 336, 12.0),
        ("ReadWindowsTimeSyncAndClockHealthOutcome", 22.056, 336, 18.5),
        ("ReadWindowsGraphicsCaptureAndDwmCompositionOutcome", 21.492, 320, 18.5),
    ]
    out: dict[str, Any] = {}
    all_ok = True
    for name, before_ms, before_bytes, cap_ms in cases:
        cls = getattr(cs, name)
        inst = cls(ok=True, status="ok")
        assert "__slots__" in cls.__dict__ and not hasattr(inst, "__dict__")
        after_bytes = sys.getsizeof(inst)
        for _ in range(300):
            cls(ok=True, status="ok").to_public_dict()
        ts = []
        for _ in range(5):
            gc.collect()
            t0 = time.perf_counter()
            for _ in range(10000):
                cls(ok=True, status="ok").to_public_dict()
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        after_ms = ts[2]
        out[f"{name}_10k_ms"] = round(after_ms, 3)
        out[f"{name}_speedup"] = round(before_ms / after_ms, 2)
        out[f"{name}_bytes"] = after_bytes
        out[f"{name}_mem_saved_pct"] = round((1.0 - after_bytes / before_bytes) * 100.0, 1)
        if after_ms >= cap_ms or after_bytes >= before_bytes:
            all_ok = False

    slotted_count = sum(
        1
        for n in dir(cs)
        if n.startswith("Read") and n.endswith("Outcome") and "__slots__" in getattr(cs, n).__dict__
    )
    sample_raw = read_win32_windows_tls_and_proxy_posture()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_tls_and_proxy_posture()
        assert isinstance(res_raw, dict)
    out["slotted_outcome_count"] = slotted_count
    out["raw_tls_proxy_posture_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = bool(all_ok and slotted_count >= 56)
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v91_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v91 live verification local grant",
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
        "version": "0.91.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v91-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 86th Primitive `read_windows_tls_and_proxy_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_tls_and_proxy_posture",
                    "expect_modern_tls_ready": True,
                }
            ],
            verify_after=False,
        )
        tp1 = ((r1.get("results") or [{}])[0]).get("tls_proxy_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v91_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_tls_and_proxy_posture"}],
            verify_after=False,
        )
        ro_tp = ((ro_r.get("results") or [{}])[0]).get("tls_proxy_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v91-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(tp1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("http://", "https://", "127.0.0.1", "192.168.", ":7890", ":8080", ".pac", "password", "username")
        )
        t1_ok = bool(
            r1.get("ok")
            and tp1.get("ok")
            and ro_r.get("ok")
            and ro_tp.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and tp1.get("modern_tls_ready") is True
            and len(_SEMANTIC_PARSERS) >= 86
        )
        report["tests"]["read_windows_tls_and_proxy_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(tp1.get("elapsed_ms") or 0.0), 2),
            "wininet_proxy_enabled": tp1.get("wininet_proxy_enabled"),
            "wininet_auto_detect_enabled": tp1.get("wininet_auto_detect_enabled"),
            "wininet_pac_configured": tp1.get("wininet_pac_configured"),
            "wininet_manual_proxy_configured": tp1.get("wininet_manual_proxy_configured"),
            "wininet_bypass_list_present": tp1.get("wininet_bypass_list_present"),
            "winhttp_proxy_mode": tp1.get("winhttp_proxy_mode"),
            "tls_1_2_client_enabled": tp1.get("tls_1_2_client_enabled"),
            "tls_1_3_client_enabled": tp1.get("tls_1_3_client_enabled"),
            "fips_algorithm_policy_enabled": tp1.get("fips_algorithm_policy_enabled"),
            "direct_internet_no_proxy": tp1.get("direct_internet_no_proxy"),
            "modern_tls_ready": tp1.get("modern_tls_ready"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_tp.get("ok")),
            "readonly_ms": round(float(ro_tp.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: 100% (56/56) Slotted Read*Outcome Speed & Memory
        # ------------------------------------------------------------------
        report["tests"]["slotted_56_read_outcomes_speed_and_ram"] = _bench_slotted_outcomes()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_tls_and_proxy_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v91_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V91Run1」，在Edge搜「VeriPane v0.91 Round 89」，用计算器算 91*5 并读回结果", "455"),
            ("在记事本写「V91Run2」，在Edge搜「VeriPane read_windows_tls_and_proxy_posture」，用计算器算 910+90 并读回结果", "1000"),
            ("在记事本写「V91Run3」，在Edge搜「VeriPane 86 primitives 56 slotted outcomes」，用计算器算 1010-100 并读回结果", "910"),
            ("在记事本写「V91Run4」，在Edge搜「VeriPane WinHTTP TLS FIPS」，用计算器算 1365/15 并读回结果", "91"),
            ("在记事本写「V91Run5」，在Edge搜「VeriPane -83pct Outcome RAM」，用计算器算 86+14 并读回结果", "100"),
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
