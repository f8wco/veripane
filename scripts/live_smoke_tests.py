"""First-round real-machine harmless smoke tests for `veripane-core-py` + `veripane-brain`.

Runs 4 verifiable checks over the real loopback WebSocket IPC with live Win32 SendInput,
click-through Overlay (WDA_EXCLUDEFROMCAPTURE), and active WH_MOUSE_LL / WH_KEYBOARD_LL hooks:
  1. Notepad typing (Unicode English + Chinese) + save + ground-truth file verification + close
  2. Isolated Edge browser search (temp profile, never touches user profile) + title/frame verification + close
  3. Harmless tkinter test window: live title-bar Drag + GetWindowRect verification + click [X] close verification
  4. Instant Emergency Stop verification: live LL-hook injected-event telemetry + mid-drag abort latency + action blocking

Zero API keys required or read. Full logs written to `logs/live_smoke_test.log` and `logs/live_smoke_test_report.json`.
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import logging
import shutil
import subprocess
import sys
import tempfile
import time
from ctypes import wintypes
from dataclasses import asdict, dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core_py"))
sys.path.insert(0, str(ROOT / "brain"))

from veripane_brain.config import IpcConfig
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.protocol import (
    ClickAction,
    DragAction,
    HotkeyAction,
    KeyPressAction,
    OverlayAnnotation,
    OverlayState,
    TypeTextAction,
    WaitAction,
)

from veripane_core_py.config import EngineConfig
from veripane_core_py.dpi import physical_to_norm
from veripane_core_py.ipc import CoreEngineServer
from veripane_core_py.uia import get_foreground_window_info, get_window_info, get_window_rect
from veripane_core_py.win32_types import WNDENUMPROC, user32

LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "live_smoke_test.log"
REPORT_FILE = LOG_DIR / "live_smoke_test_report.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s.%(msecs)03d [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.FileHandler(LOG_FILE, mode="w", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("live_smoke")


@dataclass
class CheckResult:
    name: str
    passed: bool
    duration_ms: float
    details: dict = field(default_factory=dict)
    error: str = ""


def _find_visible_windows(title_substr: str = "", process_name: str = "", pid: int | None = None) -> list[int]:
    """Finds visible top-level windows matching optional title substring, process name, or PID."""
    assert user32 is not None
    found: list[int] = []

    @WNDENUMPROC
    def _cb(hwnd, _lp):
        if not user32.IsWindowVisible(hwnd):
            return True
        info = get_window_info(int(hwnd))
        if info is None:
            return True
        if pid is not None and info.pid != pid:
            return True
        if process_name and info.process_name.lower() != process_name.lower():
            return True
        if title_substr and title_substr.lower() not in info.window_title.lower():
            return True
        rc = get_window_rect(int(hwnd))
        if rc is None or (rc[2] - rc[0]) < 80 or (rc[3] - rc[1]) < 60:
            return True
        found.append(int(hwnd))
        return True

    user32.EnumWindows.argtypes = [WNDENUMPROC, ctypes.c_ssize_t]
    user32.EnumWindows.restype = wintypes.BOOL
    user32.EnumWindows(_cb, 0)
    return found


def _is_window_alive(hwnd: int) -> bool:
    assert user32 is not None
    user32.IsWindow.argtypes = [wintypes.HWND]
    user32.IsWindow.restype = wintypes.BOOL
    return bool(user32.IsWindow(hwnd))


async def _wait_for_window(
    *, title_substr: str = "", process_name: str = "", pid: int | None = None, timeout: float = 8.0
) -> int | None:
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        matches = _find_visible_windows(title_substr=title_substr, process_name=process_name, pid=pid)
        if matches:
            return matches[0]
        await asyncio.sleep(0.15)
    return None


async def test_1_notepad_typing(server: CoreEngineServer, ipc: CoreIpcClient) -> CheckResult:
    t0 = time.perf_counter()
    test_filename = "_veripane_smoke_notepad.txt"
    temp_file = LOG_DIR / test_filename
    temp_file.write_text("", encoding="utf-8")
    expected_text = "VeriPane Live Test 2026 - 你好世界!"
    proc: subprocess.Popen | None = None

    try:
        logger.info("=== [Test 1/3] Notepad Unicode Typing ===")
        proc = subprocess.Popen(["notepad.exe", str(temp_file)])
        hwnd = await _wait_for_window(title_substr="_veripane_smoke_notepad", timeout=8.0)
        if hwnd is None:
            hwnd = await _wait_for_window(process_name="Notepad.exe", timeout=4.0)
        if hwnd is None:
            return CheckResult("notepad_typing", False, (time.perf_counter() - t0) * 1000, error="Notepad window did not appear")

        await asyncio.sleep(0.5)
        rc = get_window_rect(hwnd)
        assert rc is not None
        cx_px = (rc[0] + rc[2]) // 2
        cy_px = (rc[1] + rc[3]) // 2
        cx_n, cy_n = physical_to_norm(cx_px, cy_px, server.monitor)
        x1n, y1n = physical_to_norm(rc[0], rc[1], server.monitor)
        x2n, y2n = physical_to_norm(rc[2], rc[3], server.monitor)
        logger.info("Notepad hwnd=%#x rect=%s center_norm=(%d,%d)", hwnd, rc, cx_n, cy_n)

        await ipc.set_overlay(
            OverlayState(
                visible=True,
                mode="control",
                status_text="Test 1/3: Focusing Notepad & typing Unicode",
                annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Notepad", color="#00D4FF")],
            )
        )

        # Click inside Notepad editor, select all (if anything), type Unicode, save with Ctrl+S
        r_click = await ipc.execute_action(ClickAction(x=cx_n, y=cy_n, button="left", clicks=1))
        logger.info("Click result: %s", r_click.message)
        await asyncio.sleep(0.25)

        r_type = await ipc.execute_action(TypeTextAction(text=expected_text))
        logger.info("TypeText result: %s", r_type.message)
        await asyncio.sleep(0.30)

        r_save = await ipc.execute_action(HotkeyAction(keys=["ctrl", "s"]))
        logger.info("Save (Ctrl+S) result: %s", r_save.message)
        await asyncio.sleep(0.60)

        # Verify file contents on disk (handles UTF-8 or UTF-8-SIG BOM written by Windows Notepad)
        saved_content = temp_file.read_text(encoding="utf-8-sig").strip()
        logger.info("Verified saved Notepad disk content: %r", saved_content)

        # Close our Notepad tab cleanly via Ctrl+W (leaves any pre-existing user tabs untouched)
        r_close = await ipc.execute_action(HotkeyAction(keys=["ctrl", "w"]))
        logger.info("Close tab (Ctrl+W) result: %s", r_close.message)
        await asyncio.sleep(0.40)

        passed = (
            r_click.ok
            and r_type.ok
            and r_save.ok
            and expected_text in saved_content
        )
        return CheckResult(
            name="notepad_typing",
            passed=passed,
            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
            details={
                "hwnd": hwnd,
                "rect": list(rc),
                "expected_text": expected_text,
                "saved_content": saved_content,
                "exact_match": expected_text == saved_content,
            },
            error="" if passed else f"Saved content mismatch: got {saved_content!r}",
        )
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            temp_file.unlink(missing_ok=True)
        except Exception:
            pass


async def test_2_browser_search(server: CoreEngineServer, ipc: CoreIpcClient) -> CheckResult:
    t0 = time.perf_counter()
    edge_path = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
    if not edge_path.exists():
        edge_path = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
    if not edge_path.exists():
        return CheckResult("browser_search", False, 0.0, error="Neither Edge nor Chrome found")

    profile_dir = tempfile.mkdtemp(prefix="veripane_edge_smoke_")
    proc: subprocess.Popen | None = None
    query = "VeriPane MCP Windows"

    try:
        logger.info("=== [Test 2/3] Isolated Browser Search (%s) ===", edge_path.name)
        proc = subprocess.Popen(
            [
                str(edge_path),
                f"--user-data-dir={profile_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
                "--new-window",
                "--window-position=180,120",
                "--window-size=1100,760",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        hwnd = await _wait_for_window(title_substr="about:blank", process_name=edge_path.name, timeout=10.0)
        if hwnd is None:
            hwnd = await _wait_for_window(process_name=edge_path.name, pid=proc.pid, timeout=5.0)
        if hwnd is None:
            return CheckResult("browser_search", False, (time.perf_counter() - t0) * 1000, error="Isolated browser window did not appear")

        await asyncio.sleep(0.6)
        rc = get_window_rect(hwnd)
        assert rc is not None
        initial_info = get_window_info(hwnd)
        initial_title = initial_info.window_title if initial_info else ""
        cx_n, cy_n = physical_to_norm((rc[0] + rc[2]) // 2, (rc[1] + rc[3]) // 2, server.monitor)
        x1n, y1n = physical_to_norm(rc[0], rc[1], server.monitor)
        x2n, y2n = physical_to_norm(rc[2], rc[3], server.monitor)
        logger.info("Browser hwnd=%#x rect=%s initial_title=%r", hwnd, rc, initial_title)

        await ipc.set_overlay(
            OverlayState(
                visible=True,
                mode="control",
                status_text="Test 2/3: Focusing browser address bar & searching",
                annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Edge (Isolated)", color="#00D4FF")],
            )
        )

        # Click inside browser window, press Ctrl+L to focus omnibox, type query, press Enter
        r_click = await ipc.execute_action(ClickAction(x=cx_n, y=cy_n, button="left", clicks=1))
        await asyncio.sleep(0.20)
        r_focus = await ipc.execute_action(HotkeyAction(keys=["ctrl", "l"]))
        await asyncio.sleep(0.20)
        r_type = await ipc.execute_action(TypeTextAction(text=query))
        await asyncio.sleep(0.20)
        r_enter = await ipc.execute_action(KeyPressAction(key="enter"))
        logger.info(
            "Browser actions: click=%s ctrl+l=%s type=%s enter=%s",
            r_click.ok, r_focus.ok, r_type.ok, r_enter.ok,
        )

        # Wait for title to reflect search navigation (e.g. "VeriPane MCP Windows - Search" / Bing)
        final_title = initial_title
        navigated = False
        deadline = time.perf_counter() + 8.0
        while time.perf_counter() < deadline:
            cur = get_window_info(hwnd)
            if cur is not None:
                final_title = cur.window_title
                low = final_title.lower()
                if "veripane" in low or ("about:blank" not in low and final_title != initial_title and len(final_title) > 5):
                    navigated = True
                    break
            await asyncio.sleep(0.25)

        logger.info("Browser final_title=%r navigated=%s", final_title, navigated)

        # Close ONLY this isolated browser window cleanly via Alt+F4
        r_close = await ipc.execute_action(HotkeyAction(keys=["alt", "f4"]))
        await asyncio.sleep(0.50)
        closed_by_hotkey = not _is_window_alive(hwnd)
        logger.info("Browser Alt+F4 result=%s closed=%s", r_close.message, closed_by_hotkey)

        passed = r_click.ok and r_focus.ok and r_type.ok and r_enter.ok and navigated and closed_by_hotkey
        return CheckResult(
            name="browser_search",
            passed=passed,
            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
            details={
                "browser": edge_path.name,
                "hwnd": hwnd,
                "query": query,
                "initial_title": initial_title,
                "final_title": final_title,
                "navigated": navigated,
                "closed_by_hotkey": closed_by_hotkey,
            },
            error="" if passed else f"navigated={navigated}, closed={closed_by_hotkey}, title={final_title!r}",
        )
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        shutil.rmtree(profile_dir, ignore_errors=True)


async def test_3_move_and_close_window(server: CoreEngineServer, ipc: CoreIpcClient) -> CheckResult:
    t0 = time.perf_counter()
    win_title = "VeriPane Harmless Drag Test Window"
    tk_script = (
        "import tkinter as tk\n"
        "root = tk.Tk()\n"
        f"root.title({win_title!r})\n"
        "root.geometry('520x320+260+200')\n"
        "root.configure(bg='#141B24')\n"
        "lbl = tk.Label(root, text='VeriPane Live Test 3/3\\nDrag Title Bar & Click [X]', "
        "fg='#00D4FF', bg='#141B24', font=('Segoe UI', 14, 'bold'))\n"
        "lbl.pack(expand=True)\n"
        "root.attributes('-topmost', True)\n"
        "root.after(150, lambda: root.attributes('-topmost', False))\n"
        "root.mainloop()\n"
    )
    proc: subprocess.Popen | None = None

    try:
        logger.info("=== [Test 3/3] Drag & Click-Close Harmless Window ===")
        proc = subprocess.Popen([sys.executable, "-c", tk_script])
        hwnd = await _wait_for_window(title_substr=win_title, pid=proc.pid, timeout=8.0)
        if hwnd is None:
            return CheckResult("move_and_close_window", False, (time.perf_counter() - t0) * 1000, error="Harmless test window did not appear")

        await asyncio.sleep(0.45)
        before_rc = get_window_rect(hwnd)
        assert before_rc is not None
        logger.info("Test window hwnd=%#x initial_rect=%s", hwnd, before_rc)

        # Title-bar drag start & destination (+360px right, +180px down)
        grab_x = before_rc[0] + 180
        grab_y = before_rc[1] + 16
        drop_x = grab_x + 360
        drop_y = grab_y + 180

        from_xn, from_yn = physical_to_norm(grab_x, grab_y, server.monitor)
        to_xn, to_yn = physical_to_norm(drop_x, drop_y, server.monitor)

        await ipc.set_overlay(
            OverlayState(
                visible=True,
                mode="control",
                status_text="Test 3/3: Dragging harmless window title bar",
                annotations=[
                    OverlayAnnotation(
                        kind="target",
                        box_norm=(max(0, from_xn - 12), max(0, from_yn - 12), min(1000, from_xn + 12), min(1000, from_yn + 12)),
                        label="Grab",
                        color="#00D4FF",
                    ),
                    OverlayAnnotation(
                        kind="target",
                        box_norm=(max(0, to_xn - 12), max(0, to_yn - 12), min(1000, to_xn + 12), min(1000, to_yn + 12)),
                        label="Drop",
                        color="#34C759",
                    ),
                ],
            )
        )

        r_drag = await ipc.execute_action(
            DragAction(from_x=from_xn, from_y=from_yn, to_x=to_xn, to_y=to_yn, button="left", duration_ms=360)
        )
        await asyncio.sleep(0.35)
        after_rc = get_window_rect(hwnd)
        assert after_rc is not None
        dx = after_rc[0] - before_rc[0]
        dy = after_rc[1] - before_rc[1]
        moved_ok = dx >= 250 and dy >= 120
        logger.info("After drag rect=%s delta=(%d, %d) moved_ok=%s (%s)", after_rc, dx, dy, moved_ok, r_drag.message)

        # Click the top-right [X] close button on the MOVED window!
        close_x = after_rc[2] - 24
        close_y = after_rc[1] + 16
        close_xn, close_yn = physical_to_norm(close_x, close_y, server.monitor)
        await ipc.set_overlay(
            OverlayState(
                visible=True,
                mode="control",
                status_text="Test 3/3: Clicking Close [X] button",
                annotations=[
                    OverlayAnnotation(
                        kind="box",
                        box_norm=(max(0, close_xn - 15), max(0, close_yn - 12), min(1000, close_xn + 15), min(1000, close_yn + 12)),
                        label="Close [X]",
                        color="#FF9F0A",
                    )
                ],
            )
        )

        r_close = await ipc.execute_action(ClickAction(x=close_xn, y=close_yn, button="left", clicks=1))
        logger.info("Click Close [X] result: %s", r_close.message)

        closed_ok = False
        deadline = time.perf_counter() + 3.0
        while time.perf_counter() < deadline:
            if not _is_window_alive(hwnd) and proc.poll() is not None:
                closed_ok = True
                break
            await asyncio.sleep(0.1)

        logger.info("Harmless window closed cleanly=%s (exit_code=%s)", closed_ok, proc.poll())
        passed = r_drag.ok and r_close.ok and moved_ok and closed_ok
        return CheckResult(
            name="move_and_close_window",
            passed=passed,
            duration_ms=round((time.perf_counter() - t0) * 1000, 1),
            details={
                "hwnd": hwnd,
                "before_rect": list(before_rc),
                "after_rect": list(after_rc),
                "delta_px": [dx, dy],
                "moved_ok": moved_ok,
                "closed_ok": closed_ok,
            },
            error="" if passed else f"moved_ok={moved_ok} (delta={dx},{dy}), closed_ok={closed_ok}",
        )
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except Exception:
                pass


async def test_4_emergency_stop_live(server: CoreEngineServer, ipc: CoreIpcClient) -> CheckResult:
    t0 = time.perf_counter()
    logger.info("=== [Test 4] Emergency Stop Instant Cutoff & LL-Hook Telemetry ===")

    # 1. Verify active WH_MOUSE_LL / WH_KEYBOARD_LL saw our live injected SendInput events
    #    and accurately filtered them via LLMHF_INJECTED / LLKHF_INJECTED without false tripping!
    injected_mouse = server.safety.detector.injected_mouse_events
    injected_keys = server.safety.detector.injected_key_events
    hooks_active = server.safety.hooks_active
    logger.info(
        "LL-Hook Telemetry: hooks_active=%s injected_mouse_seen=%d injected_keys_seen=%d stopped=%s",
        hooks_active, injected_mouse, injected_keys, server.safety.is_stopped(),
    )

    # 2. Mid-action instantaneous abort test: start a 1500ms wait/drag and trip EMERGENCY_STOP at 100ms
    action_task = asyncio.create_task(ipc.execute_action(WaitAction(ms=1500)))
    await asyncio.sleep(0.10)

    t_stop = time.perf_counter()
    # Simulate the exact hook-thread trigger path (`human_mouse_override`)
    server.safety.trigger_stop("human_mouse_override")
    res_mid = await action_task
    abort_latency_ms = (time.perf_counter() - t_stop) * 1000.0

    # Wait briefly for WebSocket SafetyEvent delivery to Python Brain
    await asyncio.wait_for(ipc.emergency_stop_event.wait(), timeout=1.0)
    ipc_propagate_ms = (time.perf_counter() - t_stop) * 1000.0

    # 3. Verify subsequent SendInput action is immediately refused
    res_blocked = await ipc.execute_action(ClickAction(x=500, y=500, button="left", clicks=1))

    # 4. Update overlay to Paused briefly, then reset and clear cleanly
    await ipc.set_overlay(
        OverlayState(visible=True, mode="paused", status_text="EMERGENCY STOP VERIFIED - Resetting...")
    )
    await asyncio.sleep(0.25)
    await ipc.reset_emergency_stop()
    await ipc.clear_overlay()

    logger.info(
        "Emergency Stop Verification: mid_action_blocked=%s abort_latency=%.1fms ipc_propagate=%.1fms next_action_blocked=%s",
        res_mid.blocked_by_emergency_stop,
        abort_latency_ms,
        ipc_propagate_ms,
        res_blocked.blocked_by_emergency_stop,
    )

    passed = (
        hooks_active
        and injected_mouse > 0
        and injected_keys > 0
        and res_mid.blocked_by_emergency_stop
        and abort_latency_ms < 250.0
        and ipc_propagate_ms < 250.0
        and res_blocked.blocked_by_emergency_stop
        and not res_blocked.ok
    )
    return CheckResult(
        name="emergency_stop_live",
        passed=passed,
        duration_ms=round((time.perf_counter() - t0) * 1000, 1),
        details={
            "hooks_active": hooks_active,
            "injected_mouse_events_filtered": injected_mouse,
            "injected_key_events_filtered": injected_keys,
            "mid_action_aborted": res_mid.blocked_by_emergency_stop,
            "abort_latency_ms": round(abort_latency_ms, 2),
            "ipc_propagation_ms": round(ipc_propagate_ms, 2),
            "subsequent_action_blocked": res_blocked.blocked_by_emergency_stop,
        },
        error="" if passed else "Emergency stop verification criteria not met",
    )


async def main() -> int:
    token = "smoke-live-token"
    cfg = EngineConfig(
        host="127.0.0.1",
        port=0,
        auth_token=token,
        dry_run=False,  # LIVE SendInput explicitly enabled for these 3 harmless tests
        enable_hooks=True,
        enable_overlay=True,
        max_fps=10,
        scale_width=1280,
    )
    server = CoreEngineServer(cfg)
    port = await server.start()
    ipc = CoreIpcClient(IpcConfig(host="127.0.0.1", port=port, token=token))
    results: list[CheckResult] = []

    try:
        hello = await ipc.connect()
        logger.info(
            "Connected to veripane-core-py: port=%d dpi_aware=%s dry_run=%s monitor=%dx%d hooks=%s overlay_wda=%s",
            port,
            hello.dpi_aware,
            hello.dry_run,
            hello.monitor.width,
            hello.monitor.height,
            server.safety.hooks_active,
            server.overlay.exclude_from_capture_ok,
        )

        # Confirm initial frame capture works over IPC
        await ipc.request_frame()
        f0 = await ipc.frames.wait_next(timeout=3.0)
        logger.info(
            "Initial IPC Frame: id=%s %dx%d -> %dx%d latency=%.1fms",
            f0.frame_id if f0 else None,
            f0.physical_width if f0 else 0,
            f0.physical_height if f0 else 0,
            f0.encoded_width if f0 else 0,
            f0.encoded_height if f0 else 0,
            f0.capture_latency_ms if f0 else -1,
        )

        for test_fn in (
            test_1_notepad_typing,
            test_2_browser_search,
            test_3_move_and_close_window,
            test_4_emergency_stop_live,
        ):
            if server.safety.is_stopped():
                logger.warning("Skipping %s because physical EMERGENCY_STOP was triggered!", test_fn.__name__)
                results.append(
                    CheckResult(test_fn.__name__, False, 0.0, error="Aborted by prior EMERGENCY_STOP")
                )
                break
            res = await test_fn(server, ipc)
            results.append(res)
            logger.info("RESULT [%s]: passed=%s (%.1f ms) details=%s", res.name, res.passed, res.duration_ms, res.details)
            await asyncio.sleep(0.3)

    finally:
        try:
            await ipc.clear_overlay()
        except Exception:
            pass
        await ipc.close()
        await server.stop()

    report = {
        "monitor": server.monitor.model_dump(),
        "dpi_aware": server.dpi_aware,
        "overlay_exclude_from_capture": server.overlay.exclude_from_capture_ok,
        "all_passed": all(r.passed for r in results) and len(results) == 4,
        "results": [asdict(r) for r in results],
    }
    REPORT_FILE.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("Full report saved to %s", REPORT_FILE)
    return 0 if report["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
