"""Live desktop verification suite for VeriPane v0.92.0 (Round 90 Milestone — 87 Primitives) on 山海天.

Verifies on real Windows 11 desktop:
1. 87th Zero-Coordinate Primitive `read_windows_device_encryption_and_tpm_posture`:
   - Queries live Windows TPM 2.0/1.2 presence & hardware interface via Microsoft-signed `tbs.dll`
     (`Tbsi_GetDeviceInfo`) plus non-elevated HKLM UEFI Secure Boot, VBS/HVCI, Credential Guard,
     Kernel DMA Protection, BitLocker/FVE & Windows Hello policy with zero screenshots, zero
     elevation, zero cursor movement, and strictly zero PII.
   - Revokes One-Time Auth (`read_only_mode`), records mouse position, runs
     `read_windows_device_encryption_and_tpm_posture` -> proves `read_only_mode` succeeds with
     **`cursor_moved_px == 0`**!
2. 100% (86/86) `@dataclass(slots=True)` `*Outcome` package-wide milestone benchmark across newly
   upgraded modules (`control_invoke`, `slider_control`, `tab_control`, `table_reader`,
   `text_grounding`, `window_manager`, `clipboard_ops`, `form_filler`) vs measured v0.91.0 BEFORE
   baselines + warm raw `read_win32_windows_device_encryption_and_tpm_posture()`.
3. Safety invariants (`EMERGENCY_STOP` blocks `read_windows_device_encryption_and_tpm_posture`,
   remote `safety_reset` denied) + 5-run warm 3-app readback regression (`5/5 PASS`,
   `prompt_delta == 0`, `warm_edge_closed_after_shutdown: true`).
"""

from __future__ import annotations

import asyncio
import ctypes
import dataclasses
import gc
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
from veripane_brain.clipboard_ops import ClipboardOpsOutcome  # noqa: E402
from veripane_brain.config import BrainConfig  # noqa: E402
from veripane_brain.control_invoke import (  # noqa: E402
    FocusControlOutcome,
    ScrollControlOutcome,
    SelectListItemOutcome,
    SetValueOutcome,
)
from veripane_brain.local_consent import ConsentResult  # noqa: E402
from veripane_brain.mcp_server import VeriPanePluginRuntime  # noqa: E402
from veripane_brain.playbook_linter import _SEMANTIC_PARSERS  # noqa: E402
from veripane_brain.slider_control import SetSliderOutcome  # noqa: E402
from veripane_brain.table_reader import ReadTableOutcome  # noqa: E402
from veripane_brain.text_grounding import DragTextOutcome, SelectOptionOutcome  # noqa: E402
from veripane_brain.window_manager import (  # noqa: E402
    FocusWindowOutcome,
    WindowArrangeOutcome,
    list_desktop_windows,
)
from veripane_core_py.dpi import query_monitors  # noqa: E402
from veripane_core_py.uia import read_win32_windows_device_encryption_and_tpm_posture  # noqa: E402


def _get_cursor_pos() -> tuple[int, int]:
    pt = wintypes.POINT()
    ctypes.windll.user32.GetCursorPos(ctypes.byref(pt))
    return (int(pt.x), int(pt.y))


def _count_proc_windows(proc_name: str) -> int:
    mon = query_monitors()[0]
    wins = list_desktop_windows(mon, max_windows=80)
    return sum(1 for w in wins if w.process_name.lower() == proc_name.lower())


def _dummy_val(f: dataclasses.Field) -> Any:
    t = str(f.type)
    if "tuple" in t or "Tuple" in t:
        return ()
    if "list" in t or "List" in t:
        return []
    if "dict" in t or "Dict" in t:
        return {}
    if "bool" in t:
        return True
    if "float" in t:
        return 1.5
    if "int" in t:
        return 1
    return "demo"


def _bench_100pct_slotted_outcomes() -> dict[str, Any]:
    # Measured v0.91.0 BEFORE baselines on 山海天 (full-field construct + to_public_dict() 10k, ram=344B)
    cases = [
        (ScrollControlOutcome, 17.881, 344, 15.5),
        (SelectListItemOutcome, 16.076, 344, 13.8),
        (SetValueOutcome, 15.678, 344, 14.0),
        (FocusControlOutcome, 12.078, 344, 10.5),
        (SetSliderOutcome, 12.104, 344, 10.5),
        (ReadTableOutcome, 11.527, 344, 10.0),
        (SelectOptionOutcome, 11.818, 344, 10.2),
        (ClipboardOpsOutcome, 9.924, 344, 8.8),
        (WindowArrangeOutcome, 8.859, 344, 7.8),
        (DragTextOutcome, 5.734, 344, 5.0),
        (FocusWindowOutcome, 4.777, 344, 4.4),
    ]
    out: dict[str, Any] = {}
    all_ok = True
    for cls, before_ms, before_bytes, cap_ms in cases:
        kw = {f.name: _dummy_val(f) for f in dataclasses.fields(cls)}
        inst = cls(**kw)
        assert "__slots__" in cls.__dict__ and not hasattr(inst, "__dict__")
        after_bytes = sys.getsizeof(inst)
        has_pub = hasattr(inst, "to_public_dict")
        for _ in range(300):
            o = cls(**kw)
            if has_pub:
                o.to_public_dict()
        ts = []
        for _ in range(7):
            gc.collect()
            t0 = time.perf_counter()
            if has_pub:
                for _ in range(10000):
                    cls(**kw).to_public_dict()
            else:
                for _ in range(10000):
                    cls(**kw)
            ts.append((time.perf_counter() - t0) * 1000.0)
        ts.sort()
        after_ms = ts[3]
        name = cls.__name__
        out[f"{name}_10k_ms"] = round(after_ms, 3)
        out[f"{name}_speedup"] = round(before_ms / after_ms, 2)
        out[f"{name}_bytes"] = after_bytes
        out[f"{name}_mem_saved_pct"] = round((1.0 - after_bytes / before_bytes) * 100.0, 1)
        if after_ms >= cap_ms or after_bytes >= before_bytes:
            all_ok = False

    total_slotted = 0
    total_unslotted = 0
    for m in pkgutil.iter_modules(veripane_brain.__path__):
        mod = importlib.import_module(f"veripane_brain.{m.name}")
        for cname, obj in inspect.getmembers(mod, inspect.isclass):
            if obj.__module__ != mod.__name__ or not dataclasses.is_dataclass(obj):
                continue
            if cname.endswith("Outcome"):
                if "__slots__" in obj.__dict__:
                    total_slotted += 1
                else:
                    total_unslotted += 1

    sample_raw = read_win32_windows_device_encryption_and_tpm_posture()
    assert isinstance(sample_raw, dict), f"Expected dict, got {sample_raw!r}"
    t0 = time.perf_counter()
    for _ in range(100):
        res_raw = read_win32_windows_device_encryption_and_tpm_posture()
        assert isinstance(res_raw, dict)
    out["package_slotted_outcome_count"] = total_slotted
    out["package_unslotted_outcome_count"] = total_unslotted
    out["raw_tpm_encryption_posture_warm_ms"] = round((time.perf_counter() - t0) * 1000.0 / 100.0, 4)
    out["passed"] = bool(all_ok and total_slotted >= 86 and total_unslotted == 0)
    return out


async def run_all() -> dict[str, Any]:
    t_start = time.perf_counter()
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v92_live_"))

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.safety.strict_mode = False
    cfg.safety.auto_prompt_one_time_auth = True
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: Any) -> ConsentResult:
        return ConsentResult(
            approved=True,
            status="approved",
            reason="v92 live verification local grant",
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
        "version": "0.92.0",
        "semantic_primitive_count": len(_SEMANTIC_PARSERS),
        "tests": {},
        "all_passed": False,
    }
    edge_before = _count_proc_windows("msedge.exe")

    try:
        grant = await runtime.local_grant_one_time_auth(
            client_name="v92-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert grant["ok"]

        # ------------------------------------------------------------------
        # Test 1: 87th Primitive `read_windows_device_encryption_and_tpm_posture`
        # ------------------------------------------------------------------
        r1 = await runtime.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "read_windows_device_encryption_and_tpm_posture",
                    "expect_tpm_present": True,
                    "expect_tpm_version": "2.0",
                    "expect_hardware_root_of_trust_ready": True,
                }
            ],
            verify_after=False,
        )
        tp1 = ((r1.get("results") or [{}])[0]).get("tpm_encryption_posture_result") or {}

        runtime.auth.revoke_one_time(reason="v92_ro_verify")
        pos_before = _get_cursor_pos()
        ro_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_device_encryption_and_tpm_posture"}],
            verify_after=False,
        )
        ro_tp = ((ro_r.get("results") or [{}])[0]).get("tpm_encryption_posture_result") or {}
        pos_after = _get_cursor_pos()
        cursor_moved_px = abs(pos_after[0] - pos_before[0]) + abs(pos_after[1] - pos_before[1])

        regrant = await runtime.local_grant_one_time_auth(
            client_name="v92-live-verify",
            scope="all",
            duration_mode="session",
            require_confirm=False,
        )
        assert regrant["ok"]

        pub_str = json.dumps(tp1).lower()
        privacy_ok = all(
            tok not in pub_str
            for tok in ("recovery", "password", "endorsement", "volume_guid", "serial", "c:\\users\\", "username")
        )
        t1_ok = bool(
            r1.get("ok")
            and tp1.get("ok")
            and ro_r.get("ok")
            and ro_tp.get("ok")
            and cursor_moved_px == 0
            and privacy_ok
            and tp1.get("tpm_present") is True
            and tp1.get("tpm_version") == "2.0"
            and tp1.get("hardware_root_of_trust_ready") is True
            and len(_SEMANTIC_PARSERS) >= 87
        )
        report["tests"]["read_windows_device_encryption_and_tpm_posture_live_and_readonly"] = {
            "passed": t1_ok,
            "live_ms": round(float(tp1.get("elapsed_ms") or 0.0), 2),
            "tpm_present": tp1.get("tpm_present"),
            "tpm_version": tp1.get("tpm_version"),
            "tpm_interface_type": tp1.get("tpm_interface_type"),
            "tpm_service_start_type": tp1.get("tpm_service_start_type"),
            "bdesvc_start_type": tp1.get("bdesvc_start_type"),
            "secure_boot_enabled": tp1.get("secure_boot_enabled"),
            "vbs_enabled": tp1.get("vbs_enabled"),
            "hvci_enabled": tp1.get("hvci_enabled"),
            "credential_guard_mode": tp1.get("credential_guard_mode"),
            "kernel_dma_protection_policy": tp1.get("kernel_dma_protection_policy"),
            "auto_device_encryption_prevented": tp1.get("auto_device_encryption_prevented"),
            "bitlocker_fve_policy_configured": tp1.get("bitlocker_fve_policy_configured"),
            "biometrics_policy_allowed": tp1.get("biometrics_policy_allowed"),
            "hardware_root_of_trust_ready": tp1.get("hardware_root_of_trust_ready"),
            "privacy_zero_pii": privacy_ok,
            "readonly_ok": bool(ro_r.get("ok") and ro_tp.get("ok")),
            "readonly_ms": round(float(ro_tp.get("elapsed_ms") or 0.0), 2),
            "cursor_moved_px": cursor_moved_px,
        }

        # ------------------------------------------------------------------
        # Test 2: 100% (86/86) Slotted *Outcome Package-Wide Speed & RAM
        # ------------------------------------------------------------------
        report["tests"]["slotted_100pct_86_outcomes_speed_and_ram"] = _bench_100pct_slotted_outcomes()

        # ------------------------------------------------------------------
        # Test 3: Safety Invariants + 5-Run 3-App Readback Regression
        # ------------------------------------------------------------------
        await runtime.tool_safety_emergency_stop()
        es_r = await runtime.tool_desktop_perform_actions(
            actions=[{"kind": "read_windows_device_encryption_and_tpm_posture"}],
            verify_after=False,
        )
        es_status = str(es_r.get("status") or "")
        rem_reset = await runtime.tool_safety_reset()
        rem_status = str(rem_reset.get("status") or "")
        loc_reset = await runtime.local_safety_reset(require_confirm=False, reason="v92_verify_restore")
        assert loc_reset.get("ok")

        prompts_before = runtime._one_time_prompt_count + runtime._danger_prompt_count
        goals = [
            ("在记事本写「V92Run1」，在Edge搜「VeriPane v0.92 Round 90 Milestone」，用计算器算 92*5 并读回结果", "460"),
            ("在记事本写「V92Run2」，在Edge搜「VeriPane read_windows_device_encryption_and_tpm_posture」，用计算器算 495+5 并读回结果", "500"),
            ("在记事本写「V92Run3」，在Edge搜「VeriPane 87 primitives 500 pytest」，用计算器算 900+20 并读回结果", "920"),
            ("在记事本写「V92Run4」，在Edge搜「VeriPane TPM 2.0 VBS SecureBoot」，用计算器算 1380/15 并读回结果", "92"),
            ("在记事本写「V92Run5」，在Edge搜「VeriPane 100pct slotted outcomes」，用计算器算 87+13 并读回结果", "100"),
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
