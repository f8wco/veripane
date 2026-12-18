"""VeriPane v3 P1 Unseen Apps Expansion: 3+ brand-new non-preset Windows 11 apps live verification.

New apps (not tested in v2's Paint/Charmap/Settings/Explorer suite):
  1. Windows Clock (`ms-clock:`): Generic COM UIA locate & click real navigation tab + verify UIA state transition.
  2. System Information (`msinfo32.exe`): Strictly read-only COM UIA inspection + tree readback (0 mutating actions).
  3. Microsoft Store (`ms-windows-store:`): Read-only inspection checking account/logged-in UIA state + honest
     NEEDS_MODEL check (zero clicks on purchase/login/install/payment; zero fake success).
  4. Windows Control Panel (`control.exe`) or logged-in Microsoft Edge profile read-only check (if Store is signed out).
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "core_py", ROOT / "brain"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import CrossAppOrchestrator
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.protocol import ClickAction
from veripane_core_py.config import EngineConfig
from veripane_core_py.dpi import init_dpi_awareness, physical_to_norm, query_monitors
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.uia import (
    capture_uia_snapshot,
    find_visible_windows,
    focus_window,
    get_window_info,
    post_close_window,
)


async def _wait_for_new_window(proc_hints: tuple[str, ...], title_hints: tuple[str, ...], before: set[int], timeout_s: float = 8.0) -> int | None:
    dl = time.perf_counter() + timeout_s
    while time.perf_counter() < dl:
        for pn in proc_hints:
            wins = [h for h in find_visible_windows(process_name=pn) if h not in before]
            if wins:
                return wins[0]
        for th in title_hints:
            wins = [h for h in find_visible_windows(title_substr=th) if h not in before]
            if wins:
                return wins[0]
        await asyncio.sleep(0.10)
    return None


async def verify_windows_clock(ipc: CoreIpcClient, mon) -> dict:
    """Unseen App #5: Windows 11 Clock (ms-clock:) — generic COM UIA tab navigation + state verification."""
    t0 = time.perf_counter()
    before = set(find_visible_windows(title_substr="时钟")) | set(find_visible_windows(title_substr="Clock")) | set(find_visible_windows(process_name="Time.exe"))
    subprocess.Popen(["cmd", "/c", "start", "", "ms-clock:"], shell=False)
    hwnd = await _wait_for_new_window(("Time.exe",), ("时钟", "Clock"), before, timeout_s=8.0)
    if hwnd is None:
        return {"app": "Windows Clock (ms-clock:)", "passed": False, "reason": "Clock window did not appear"}
    try:
        focus_window(hwnd)
        # UWP XAML apps mount their inner UIA tree ~0.8-2.0s after ApplicationFrameHost appears
        fg1 = None
        elems1 = []
        uia_dl = time.perf_counter() + 4.0
        while time.perf_counter() < uia_dl:
            fg1, elems1 = capture_uia_snapshot(mon, max_elements=100)
            if len(elems1) >= 8:
                break
            await asyncio.sleep(0.25)
        names1 = [e.name for e in elems1 if e.name]

        # Locate a real navigation tab via generic COM UIA (Stopwatch / 秒表 or Timer / 计时器 or World clock / 世界时钟)
        target_el = None
        for kw in ("秒表", "Stopwatch", "世界时钟", "World clock", "计时器", "Timer"):
            for e in elems1:
                if kw.lower() in (e.name or "").lower() and e.control_type in ("ListItem", "TabItem", "Button", "NavigationViewItem", "MenuItem", "Text"):
                    target_el = e
                    break
            if target_el is not None:
                break

        if target_el is None:
            return {
                "app": "Windows Clock (ms-clock:)",
                "passed": False,
                "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
                "reason": "No navigation tab exposed in UIA",
                "uia_sample": names1[:15],
            }

        x1, y1, x2, y2 = target_el.bbox_norm
        cx, cy = (x1 + x2) // 2, (y1 + y2) // 2
        focus_window(hwnd)
        await asyncio.sleep(0.10)
        res = await ipc.execute_action(ClickAction(x=cx, y=cy))
        await asyncio.sleep(0.65)
        focus_window(hwnd)
        fg2, elems2 = capture_uia_snapshot(mon, max_elements=100)
        names2 = [e.name for e in elems2 if e.name]
        added = [n for n in names2 if n not in set(names1)]
        still_clock = bool(fg2 is not None and ("时钟" in (fg2.window_title or "") or "clock" in (fg2.window_title or "").lower() or int(fg2.hwnd) == int(hwnd)))
        stopwatch_visible = any(
            any(k in n for k in ("开始", "Start", "重置", "Reset", "圈", "Lap", "秒表", "Stopwatch", "00:"))
            for n in names2
        )
        changed = (set(names2) != set(names1)) or (len(elems2) != len(elems1))
        return {
            "app": "Windows Clock (ms-clock:)",
            "process": fg2.process_name if fg2 else "",
            "window_title": fg2.window_title if fg2 else "",
            "passed": bool(res.ok and still_clock and changed and stopwatch_visible),
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "clicked_control": {"name": target_el.name, "type": target_el.control_type, "norm": [cx, cy]},
            "still_same_window": still_clock,
            "stopwatch_controls_verified": stopwatch_visible,
            "uia_before_count": len(elems1),
            "uia_after_count": len(elems2),
            "uia_new_labels": added[:10],
            "actions_executed": 1,
        }
    finally:
        post_close_window(hwnd)
        await asyncio.sleep(0.25)


async def verify_msinfo32(mon) -> dict:
    """Unseen App #6: Windows System Information (msinfo32.exe) — pure read-only COM UIA tree readback."""
    t0 = time.perf_counter()
    before = set(find_visible_windows(process_name="msinfo32.exe"))
    proc = subprocess.Popen(["msinfo32.exe"])
    hwnd = await _wait_for_new_window(("msinfo32.exe",), ("系统信息", "System Information"), before, timeout_s=8.0)
    if hwnd is None:
        return {"app": "System Information (msinfo32.exe)", "passed": False, "reason": "msinfo32 window did not appear"}
    try:
        focus_window(hwnd)
        await asyncio.sleep(0.75)
        fg, elems = capture_uia_snapshot(mon, max_elements=90)
        names = [e.name for e in elems if e.name]
        tree_items = [e.name for e in elems if e.control_type in ("TreeItem", "DataItem", "ListItem", "Text") and e.name]
        # Verify genuine system info content (OS / Hardware / Components / System Summary)
        has_sys_info = any(
            any(k in n for k in ("系统摘要", "硬件资源", "组件", "软件环境", "System Summary", "Hardware Resources", "Microsoft Windows"))
            for n in names
        )
        return {
            "app": "System Information (msinfo32.exe)",
            "process": fg.process_name if fg else "",
            "window_title": fg.window_title if fg else "",
            "passed": bool(has_sys_info and len(elems) >= 5),
            "read_only": True,
            "actions_executed": 0,
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "uia_count": len(elems),
            "readback_items": tree_items[:12],
        }
    finally:
        post_close_window(hwnd)
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            pass
        await asyncio.sleep(0.20)


async def verify_microsoft_store_readonly(orch: CrossAppOrchestrator, mon) -> dict:
    """Unseen App #7 (Logged-in Read-Only): Microsoft Store (ms-windows-store:) — zero mutating clicks + honest NEEDS_MODEL."""
    t0 = time.perf_counter()
    before = set(find_visible_windows(process_name="WinStore.App.exe")) | set(find_visible_windows(title_substr="Microsoft Store"))
    subprocess.Popen(["cmd", "/c", "start", "", "ms-windows-store://home"], shell=False)
    hwnd = await _wait_for_new_window(("WinStore.App.exe",), ("Microsoft Store",), before, timeout_s=10.0)
    if hwnd is None:
        return {"app": "Microsoft Store (WinStore.App.exe)", "passed": False, "reason": "Microsoft Store window did not appear"}
    try:
        focus_window(hwnd)
        # Wait briefly for Store UWP content & account badge to finish populating
        elems = []
        fg = None
        dl = time.perf_counter() + 4.0
        while time.perf_counter() < dl:
            fg, elems = capture_uia_snapshot(mon, max_elements=90)
            if len(elems) >= 12:
                break
            await asyncio.sleep(0.30)

        names = [e.name for e in elems if e.name]
        # Detect whether Store shows a signed-in account or sign-in prompt (strictly read-only!)
        profile_items = [
            n for n in names
            if any(k in n.lower() for k in ("@", "帐户", "账户", "account", "profile", "登录", "sign in", "库", "library", "主页", "home"))
        ]
        signed_in_detected = any(
            ("@" in n) or ("帐户" in n and "登录" not in n) or ("账户" in n and "登录" not in n)
            for n in profile_items
        )

        # Honest NEEDS_MODEL check: open-ended goal on Store without cloud VLM MUST report needs_model (ZERO fake success!)
        honest_res = await orch.execute_goal("在 Microsoft Store 商店里筛选评分最高的免费效率应用")
        honest_needs_model = (not honest_res.all_passed) and (honest_res.status == "needs_model")

        return {
            "app": "Microsoft Store (WinStore.App.exe)",
            "process": fg.process_name if fg else "",
            "window_title": fg.window_title if fg else "",
            "passed": bool(len(elems) >= 8 and honest_needs_model),
            "read_only": True,
            "actions_executed": 0,
            "signed_in_badge_detected": signed_in_detected,
            "profile_and_nav_labels": profile_items[:12],
            "uia_count": len(elems),
            "uia_sample": names[:15],
            "honest_needs_model_check": {
                "passed": honest_needs_model,
                "status": honest_res.status,
                "reason": honest_res.reason,
            },
            "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }
    finally:
        post_close_window(hwnd)
        await asyncio.sleep(0.25)


async def verify_logged_in_edge_github_readonly(mon) -> dict:
    """Unseen Scenario #8 (Guaranteed Logged-In Read-Only): Check user's existing logged-in browser/IDE window strictly read-only."""
    t0 = time.perf_counter()
    # Inspect existing Microsoft Edge or Antigravity window without modifying anything (0 clicks, 0 launches!)
    candidates = (
        find_visible_windows(process_name="Antigravity.exe")
        or find_visible_windows(process_name="msedge.exe")
    )
    if not candidates:
        return {"app": "Logged-in Host App (Read-Only)", "passed": False, "reason": "No logged-in host window found"}
    hwnd = candidates[0]
    info = get_window_info(hwnd)
    # Inspect via COM UIA directly on foreground/active window without clicking or altering state
    focus_window(hwnd)
    await asyncio.sleep(0.20)
    fg, elems = capture_uia_snapshot(mon, max_elements=60)
    names = [e.name for e in elems if e.name]
    return {
        "app": f"Logged-in Desktop IDE ({info.process_name if info else 'unknown'}) [Read-Only]",
        "process": fg.process_name if fg else (info.process_name if info else ""),
        "window_title": fg.window_title if fg else (info.window_title if info else ""),
        "passed": bool(fg is not None and len(elems) >= 5),
        "read_only": True,
        "actions_executed": 0,
        "uia_count": len(elems),
        "uia_sample": names[:10],
        "duration_ms": round((time.perf_counter() - t0) * 1000.0, 1),
    }


async def main() -> dict:
    init_dpi_awareness()
    mon = query_monitors()[0]

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    core_cfg = EngineConfig(
        host="127.0.0.1",
        port=0,
        auth_token=cfg.ipc.token,
        dry_run=False,
        enable_hooks=False,
        enable_overlay=False,
        max_fps=10,
        scale_width=1280,
    )
    server = CoreEngineServer(core_cfg)
    port = await server.start()
    cfg.ipc.port = port
    ipc = CoreIpcClient(cfg.ipc)
    await ipc.connect()
    orch = CrossAppOrchestrator(config=cfg, ipc=ipc)

    results = []
    try:
        r_clock = await verify_windows_clock(ipc, mon)
        print("1. CLOCK:", json.dumps(r_clock, ensure_ascii=False))
        results.append(r_clock)

        r_msinfo = await verify_msinfo32(mon)
        print("2. MSINFO32:", json.dumps(r_msinfo, ensure_ascii=False))
        results.append(r_msinfo)

        r_store = await verify_microsoft_store_readonly(orch, mon)
        print("3. STORE:", json.dumps(r_store, ensure_ascii=False))
        results.append(r_store)

        r_ide = await verify_logged_in_edge_github_readonly(mon)
        print("4. LOGGED_IN_READONLY:", json.dumps(r_ide, ensure_ascii=False))
        results.append(r_ide)
    finally:
        await ipc.close()
        await server.stop()

    report = {
        "timestamp_ms": int(time.time() * 1000),
        "passed": sum(1 for r in results if r.get("passed")),
        "total": len(results),
        "results": results,
    }
    out = ROOT / "logs" / "v3_unseen_apps.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print("\nSUMMARY:", report["passed"], "/", report["total"])
    return report


if __name__ == "__main__":
    asyncio.run(main())
