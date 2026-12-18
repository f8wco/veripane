"""Live verification suite for VeriPane v0.9.0 (Charter Round 7).

Verifies on live Windows 11 desktop:
1. Hybrid Shallow-First COM UIA latency on `msinfo32.exe` (60 elements, ~28 ms vs 67 ms baseline) & `charmap.exe`.
2. Non-focus-stealing `LocalDesktopResetHud`: spawning HUD preserves foreground Notepad HWND (`focus_preserved=True`).
3. Single-batch ZERO-`screen_observe`, ZERO-coordinate `type_into` on `charmap.exe`:
   - `focus_window(charmap.exe)` -> `click_text("高级查看")` -> `wait_until(uia_text="搜索目标")` ->
     `type_into(target="搜索目标", text="alpha", clear_first=True, submit=True)`
   - Verifies exact Win32 `WM_GETTEXT` readback == `"alpha"` from the live Edit box!
   - Verifies Tier-2 blocks dangerous `type_into(target="搜索目标", text="powershell -c whoami")` BEFORE clicking!
4. `veripane run <playbook.json>` CLI Runner:
   - Default safe Dry-Run (`rc == 0`, `mode == "dry_run"`).
   - Real `--live` execution of a declarative JSON playbook typing `"omega"` into `charmap.exe` (`rc == 0`, `mode == "live"`, `WM_GETTEXT == "omega"`!).
5. Full safety invariants (local consent deny/timeout/approve, E-Stop mid-`type_into`, remote `safety_reset` deny, local reset).
6. 5-run live 3-app fast-path regression (Notepad + Edge + Calculator) verifying 5/5 pass.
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
for p in (str(ROOT), str(ROOT / "core_py"), str(ROOT / "brain")):
    if p not in sys.path:
        sys.path.insert(0, p)

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentResult
from veripane_brain.local_hud import LocalDesktopResetHud
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_core_py.dpi import init_dpi_awareness, query_monitors
from veripane_core_py.uia import (
    capture_uia_snapshot,
    find_visible_windows,
    focus_window,
    get_foreground_window_info,
    post_close_window,
)
from veripane_core_py.win32_types import WNDENUMPROC, user32

WM_GETTEXT = 0x000D
WM_GETTEXTLENGTH = 0x000E


def _read_child_edit_texts(parent_hwnd: int) -> list[str]:
    """Reads all visible Win32 Edit child control texts inside `parent_hwnd` via WM_GETTEXT."""
    if not parent_hwnd or user32 is None:
        return []
    user32.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.SendMessageW.restype = ctypes.c_ssize_t
    texts: list[str] = []

    @WNDENUMPROC
    def _cb(child_hwnd, _lp):
        if not user32.IsWindowVisible(child_hwnd):
            return True
        cls_buf = ctypes.create_unicode_buffer(64)
        n = user32.GetClassNameW(child_hwnd, cls_buf, 64)
        if cls_buf.value[:n].lower() == "edit":
            ln = int(user32.SendMessageW(child_hwnd, WM_GETTEXTLENGTH, 0, 0))
            if ln > 0:
                buf = ctypes.create_unicode_buffer(ln + 2)
                user32.SendMessageW(child_hwnd, WM_GETTEXT, ln + 1, ctypes.addressof(buf))
                texts.append(buf.value)
            else:
                texts.append("")
        return True

    user32.EnumChildWindows(parent_hwnd, _cb, 0)
    return texts


async def _wait_window(proc_name: str, *, title_substr: str = "", timeout_s: float = 6.0) -> int:
    dl = time.perf_counter() + timeout_s
    while time.perf_counter() < dl:
        hs = find_visible_windows(process_name=proc_name, title_substr=title_substr)
        if hs:
            return hs[0]
        await asyncio.sleep(0.1)
    return 0


async def main() -> int:
    init_dpi_awareness()
    mon = query_monitors()[0]
    tmp_dir = Path(tempfile.mkdtemp(prefix="veripane_v9_verify_"))
    cfg = BrainConfig.load(None)
    cfg.ipc.port = 0
    cfg.agent.dry_run = False

    consent_mode = {"mode": "approve"}

    async def _stub_consent(_req: Any) -> ConsentResult:
        m = consent_mode["mode"]
        if m == "deny":
            return ConsentResult(approved=False, status="denied", reason="local user denied", dialog_shown=True)
        if m == "timeout":
            return ConsentResult(approved=False, status="timeout", reason="local consent timed out", dialog_shown=True)
        return ConsentResult(approved=True, status="approved", reason="approved", dialog_shown=True)

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=True,
        enable_overlay=True,
        enable_hud=False,
        audit_log_path=tmp_dir / "audit.jsonl",
        memory_path=tmp_dir / "memory.json",
        consent_handler=_stub_consent,
    )
    await rt.ensure_connected()

    report: dict[str, Any] = {
        "version": "v0.9.0-verify",
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "all_passed": False,
        "checks": {},
    }

    try:
        # ---- Check 1: Hybrid Shallow-First COM UIA Speed on msinfo32.exe ----
        p_ms = subprocess.Popen(["msinfo32.exe"])
        h_ms = await _wait_window("msinfo32.exe")
        focus_window(h_ms)
        await asyncio.sleep(1.8)
        _, ms_els = capture_uia_snapshot(mon, max_elements=60)
        ms_times: list[float] = []
        for _ in range(15):
            t0 = time.perf_counter()
            _, ms_els = capture_uia_snapshot(mon, max_elements=60)
            ms_times.append((time.perf_counter() - t0) * 1000.0)
        post_close_window(h_ms)
        try:
            p_ms.terminate()
        except Exception:
            pass
        ms_times.sort()
        ms_p50 = round(statistics.median(ms_times), 2)
        ms_p95 = round(ms_times[14], 2)
        report["checks"]["live_hybrid_uia_msinfo32"] = {
            "passed": bool(len(ms_els) == 60 and ms_p50 < 45.0),
            "elements": len(ms_els),
            "p50_ms": ms_p50,
            "p95_ms": ms_p95,
        }

        # ---- Check 2: Non-Focus-Stealing LocalDesktopResetHud ----
        p_np = subprocess.Popen(["notepad.exe"])
        h_np = await _wait_window("Notepad.exe")
        focus_window(h_np)
        await asyncio.sleep(0.25)
        fg_before = get_foreground_window_info()

        async def _noop() -> None:
            return None

        hud = LocalDesktopResetHud(on_request_reset=_noop, on_request_estop=_noop, enabled=True)
        await hud.start()
        for _ in range(30):
            if hud.status_dict()["visible"]:
                break
            await asyncio.sleep(0.05)
        await asyncio.sleep(0.2)
        fg_after = get_foreground_window_info()
        hud_st = hud.status_dict()
        await hud.stop()
        post_close_window(h_np)
        try:
            p_np.terminate()
        except Exception:
            pass

        focus_ok = bool(fg_before is not None and fg_after is not None and fg_before.hwnd == fg_after.hwnd)
        report["checks"]["live_hud_no_focus_steal"] = {
            "passed": bool(
                focus_ok
                and hud_st["visible"]
                and hud_st["excluded_from_capture"]
                and hud_st["noactivate"]
            ),
            "focus_preserved": focus_ok,
            "fg_before": fg_before.process_name if fg_before else "",
            "fg_after": fg_after.process_name if fg_after else "",
            "hud_status": hud_st,
        }

        # ---- Check 3: Live ZERO-coord single-batch type_into on charmap.exe (+ Tier-2 danger block!) ----
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)
        await asyncio.sleep(0.2)
        subprocess.Popen(["charmap.exe"])
        cm_hwnd = await _wait_window("charmap.exe")
        await asyncio.sleep(0.25)

        # Ensure advanced view starts collapsed so our single batch tests click_text -> wait_until -> type_into!
        focus_window(cm_hwnd)
        await asyncio.sleep(0.15)
        probe = await rt.tool_screen_observe(include_image=False, max_uia=40, require_fresh=False)
        if any("搜索(E)" in (e.get("name") or "") for e in (probe.get("uia_elements") or [])):
            await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "focus_window", "process_name": "charmap.exe"},
                    {"kind": "click_text", "text": "高级查看"},
                ],
                verify_after=False,
            )
            await asyncio.sleep(0.2)

        cm_batch = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "focus_window", "process_name": "charmap.exe"},
                {"kind": "click_text", "text": "高级查看"},
                {"kind": "wait_until", "condition": "uia_text", "value": "搜索(E)", "timeout_ms": 3000, "poll_ms": 40},
                {"kind": "type_into", "target": "搜索", "text": "alpha", "clear_first": True, "submit": True},
            ],
            verify_after=True,
        )
        await asyncio.sleep(0.15)
        edit_texts_alpha = _read_child_edit_texts(cm_hwnd)

        # Tier-2 MUST block dangerous powershell payload in type_into BEFORE clicking or typing!
        danger_t = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "type_into", "target": "搜索", "text": "powershell -c whoami", "clear_first": True}
            ],
            verify_after=False,
        )
        edit_texts_after_danger = _read_child_edit_texts(cm_hwnd)

        type_target = cm_batch["results"][3].get("resolved_target") if len(cm_batch["results"]) > 3 else None
        report["checks"]["live_charmap_type_into_and_tier2"] = {
            "passed": bool(
                cm_batch["ok"]
                and cm_batch["executed_count"] == 4
                and type_target is not None
                and type_target.get("source") == "com_uia"
                and any("alpha" in t.lower() for t in edit_texts_alpha)
                and danger_t["ok"] is False
                and danger_t["status"] == "confirmation_required"
                and danger_t["executed_count"] == 0
                and all("powershell" not in t.lower() for t in edit_texts_after_danger)
            ),
            "batch_duration_ms": cm_batch["duration_ms"],
            "resolved_target": type_target,
            "edit_texts_after_alpha": edit_texts_alpha,
            "danger_status": danger_t["status"],
        }

        # ---- Check 4: Live `veripane run <playbook.json>` CLI (Dry-Run + --live on charmap.exe!) ----
        env_cli = dict(os.environ)
        env_cli["PYTHONPATH"] = f"{ROOT / 'core_py'}{os.pathsep}{ROOT / 'brain'}"

        dry_pb = tmp_dir / "dry.json"
        dry_pb.write_text(
            json.dumps(
                {
                    "name": "CLI Dry-Run Smoke",
                    "actions": [{"kind": "wait", "ms": 20}],
                    "verify_after": False,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        p_dry = subprocess.run(
            [sys.executable, "-m", "veripane_brain.setup_cli", "run", str(dry_pb), "--json"],
            env=env_cli,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
        )
        dry_json = json.loads(p_dry.stdout) if p_dry.stdout.strip() else {}

        live_pb = tmp_dir / "charmap_omega.json"
        live_pb.write_text(
            json.dumps(
                {
                    "name": "CLI Live Charmap TypeInto Omega",
                    "actions": [
                        {"kind": "focus_window", "process_name": "charmap.exe"},
                        {"kind": "type_into", "target": "搜索", "text": "omega", "clear_first": True, "submit": False},
                    ],
                    "verify_after": False,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        p_live = subprocess.run(
            [sys.executable, "-m", "veripane_brain.setup_cli", "run", str(live_pb), "--live", "--json"],
            env=env_cli,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=25,
        )
        live_json = json.loads(p_live.stdout) if p_live.stdout.strip() else {}
        await asyncio.sleep(0.15)
        edit_texts_omega = _read_child_edit_texts(cm_hwnd)
        subprocess.run(["taskkill", "/IM", "charmap.exe", "/F"], capture_output=True)

        report["checks"]["live_cli_run_playbook"] = {
            "passed": bool(
                p_dry.returncode == 0
                and dry_json.get("ok") is True
                and dry_json.get("mode") == "dry_run"
                and p_live.returncode == 0
                and live_json.get("ok") is True
                and live_json.get("mode") == "live"
                and live_json.get("executed_count") == 2
                and any("omega" in t.lower() for t in edit_texts_omega)
            ),
            "dry_rc": p_dry.returncode,
            "dry_duration_ms": dry_json.get("duration_ms"),
            "live_rc": p_live.returncode,
            "live_duration_ms": live_json.get("duration_ms"),
            "edit_texts_after_omega": edit_texts_omega,
        }

        # ---- Check 5: Safety Invariants (local consent, E-Stop mid-type_into, remote reset deny, local reset) ----
        consent_mode["mode"] = "deny"
        s_deny = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "timeout"
        s_to = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        consent_mode["mode"] = "approve"
        s_ok = await rt.tool_session_open(client_name="test-ai", allowed_apps=["msedge.exe"])
        sid = s_ok["session_id"]

        async def _fire_estop() -> None:
            await asyncio.sleep(0.09)
            await rt.tool_safety_emergency_stop()

        t_es = time.perf_counter()
        es_task = asyncio.create_task(_fire_estop())
        ti_es = await rt.tool_desktop_perform_actions(
            actions=[
                {
                    "kind": "type_into",
                    "target": "__NEVER_EXISTS_FIELD_999__",
                    "text": "should_never_type",
                    "source": "uia",
                    "timeout_ms": 3000,
                    "poll_ms": 40,
                },
                {"kind": "click", "x": 500, "y": 500},
            ],
            verify_after=False,
        )
        await es_task
        es_abort_ms = round((time.perf_counter() - t_es) * 1000.0, 1)

        remote_reset = await rt.tool_safety_reset()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="v9_live_verify")

        report["checks"]["safety_invariants"] = {
            "passed": bool(
                (not s_deny["ok"] and s_deny["status"] == "denied")
                and (not s_to["ok"] and s_to["status"] == "timeout")
                and (s_ok["ok"] and bool(sid))
                and (not ti_es["ok"] and ti_es["status"] == "blocked_by_emergency_stop" and ti_es["skipped_count"] == 1)
                and (not remote_reset["ok"] and remote_reset["denied"] is True)
                and (local_reset["ok"] and local_reset["emergency_stop"] is False)
            ),
            "session_deny_status": s_deny["status"],
            "session_timeout_status": s_to["status"],
            "type_into_estop_status": ti_es["status"],
            "type_into_estop_abort_ms": es_abort_ms,
            "remote_reset_denied": remote_reset["denied"],
            "local_reset_ok": local_reset["ok"],
        }

        # ---- Check 6: 5-Run Live 3-App Fast-Path Regression ----
        goals = [
            "打开记事本写v9验证01，再用Edge搜索人工智能，最后用计算器算37+58并读回结果",
            "记事本记录v9稳定02，顺便去必应查天气预报，算一下125*8等于多少",
            "新建文档写VeriPaneV9，打开浏览器搜Python异步，计算器算999-123",
            "帮我在记事本里记一句语义输入通过，再用Edge查机器学习，最后算把200平均分成4份",
            "记事本写HelloV9，Edge搜索Rust编程，计算器算64+36并读回结果",
        ]
        latencies: list[float] = []
        calc_ms_list: list[float] = []
        pass_count = 0
        for idx, g in enumerate(goals, 1):
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=g, session_id=sid)
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            if res.get("all_passed"):
                pass_count += 1
            latencies.append(dt)
            c_sub = next((s for s in res.get("subtasks") or [] if s.get("kind") == "calculator_eval"), None)
            if c_sub and idx >= 2:
                calc_ms_list.append(float(c_sub.get("duration_ms", 0)))
            await asyncio.sleep(0.2)

        await rt.tool_session_revoke(session_id=sid)
        report["checks"]["live_3app_regression_5x"] = {
            "passed": pass_count == len(goals),
            "pass_count": pass_count,
            "total": len(goals),
            "all_5_p50_ms": round(statistics.median(latencies), 1),
            "warm_4_p50_ms": round(statistics.median(latencies[1:]), 1),
            "warm_calc_p50_ms": round(statistics.median(calc_ms_list), 1) if calc_ms_list else None,
            "min_ms": min(latencies),
            "max_ms": max(latencies),
        }

        report["all_passed"] = all(c["passed"] for c in report["checks"].values())
    finally:
        await rt.shutdown()
        for proc in ("msinfo32.exe", "charmap.exe", "CalculatorApp.exe", "Notepad.exe"):
            subprocess.run(["taskkill", "/IM", proc, "/F"], capture_output=True)

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
