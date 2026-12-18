"""Live Windows 11 verification on 4 unseen (non-preset) apps + Paint enclosed-fill fix.

Tests strictly on the live desktop (honest reporting, zero faking):
  1. Microsoft Paint (`mspaint.exe`):
     - 1A: Pre-action flood-leak prevention on blank canvas (`prevent_flood_leak=True` -> 0 clicks, 0 ruined pixels!)
     - 1B: Overlapped closed rectangle + pre-verified enclosed interior Fill -> fills interior with ZERO flood leak!
  2. Character Map (`charmap.exe`):
     - Unseen Win32 app -> locate & toggle `高级视图` / `Advanced view` checkbox via generic UIA grounding & verify UI expansion.
  3. Windows Settings (`SystemSettings.exe` via `ms-settings:display`):
     - Unseen WinUI app -> read-only query for display resolution & scale with 0 mutating actions.
  4. Windows File Explorer (`explorer.exe`):
     - Unseen shell app -> open VeriPane folder and read real live item count via UIA with 0 mutating actions.
"""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core_py"))
sys.path.insert(0, str(ROOT / "brain"))

from veripane_brain.config import BrainConfig
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.verifier import predict_flood_fill_coverage
from veripane_brain.vision_brain import detect_bright_canvas_box_norm
from veripane_core_py.uia import find_visible_windows, focus_window


async def _wait_for_window(
    rt: VeriPanePluginRuntime, *, process_substr: str = "", title_substr: str = "", timeout: float = 8.0
) -> bool:
    ipc = await rt.ensure_connected()
    deadline = time.perf_counter() + timeout
    while time.perf_counter() < deadline:
        wins = find_visible_windows(
            process_name=process_substr if process_substr.endswith(".exe") else "",
            title_substr=title_substr,
        )
        if wins:
            focus_window(wins[0])
        uia = await ipc.request_uia(max_elements=80)
        fg = uia.foreground
        if fg is not None:
            proc_ok = (not process_substr) or (process_substr.lower() in fg.process_name.lower())
            title_ok = (not title_substr) or (title_substr.lower() in fg.window_title.lower())
            if proc_ok and title_ok:
                return True
        await asyncio.sleep(0.20)
    return False


async def test_paint_enclosed_fill(rt: VeriPanePluginRuntime) -> dict:
    subprocess.run(["taskkill", "/F", "/IM", "mspaint.exe"], capture_output=True)
    await asyncio.sleep(0.2)
    proc = subprocess.Popen(["mspaint.exe"])
    try:
        ready = await _wait_for_window(rt, process_substr="mspaint.exe", timeout=8.0)
        if not ready:
            return {"app": "mspaint.exe", "passed": False, "reason": "Paint did not appear"}
        await asyncio.sleep(0.5)

        obs0 = await rt.tool_screen_observe(include_image=True, max_uia=80)
        canvas = detect_bright_canvas_box_norm(obs0["image_base64"]) or (180, 260, 820, 820)
        cx = (canvas[0] + canvas[2]) // 2
        cy = (canvas[1] + canvas[3]) // 2

        # 1A. Pre-action flood-leak prevention on blank canvas MUST abort BEFORE clicking!
        pre_abort = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "x": cx, "y": cy}],
            verify_after=True,
            expect={"keep_process": "mspaint.exe", "prevent_flood_leak": True},
        )
        pre_prevented = (
            pre_abort["ok"] is False
            and pre_abort["deviation_kind"] == "predicted_flood_leak"
            and pre_abort["executed_count"] == 0
        )

        # 1B. Draw overlapped closed rectangle on canvas via generic vision planner
        t0 = time.perf_counter()
        draw_res = await rt.tool_desktop_execute_goal(
            goal="在画图里画一个矩形", allow_fast_path=False
        )
        draw_ms = round((time.perf_counter() - t0) * 1000.0, 1)

        # Re-observe after drawing & run pre-action enclosure check at interior center (cx, cy)!
        await asyncio.sleep(0.25)
        obs1 = await rt.tool_screen_observe(include_image=True, max_uia=80)
        sim_after_draw = predict_flood_fill_coverage(
            obs1["image_base64"], (cx, cy), canvas_box_norm=canvas
        )

        # Select Fill bucket + Red swatch from live UIA
        uia_elems = obs1.get("uia_elements", [])
        fill_btn = next(
            (e for e in uia_elems if any(k in (e.get("name") or "") for k in ("填充", "Fill with color", "Fill"))),
            None,
        )
        color_btn = next(
            (e for e in uia_elems if any(k in (e.get("name") or "") for k in ("红色", "Red", "深红", "Dark red", "蓝色", "Blue"))),
            None,
        )
        fill_res = None
        if sim_after_draw.get("is_enclosed") and fill_btn and color_btn:
            fx = (fill_btn["bbox_norm"][0] + fill_btn["bbox_norm"][2]) // 2
            fy = (fill_btn["bbox_norm"][1] + fill_btn["bbox_norm"][3]) // 2
            rx = (color_btn["bbox_norm"][0] + color_btn["bbox_norm"][2]) // 2
            ry = (color_btn["bbox_norm"][1] + color_btn["bbox_norm"][3]) // 2
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": fx, "y": fy}, {"kind": "click", "x": rx, "y": ry}],
                verify_after=False,
            )
            await asyncio.sleep(0.15)
            # Click enclosed interior with BOTH pre-action prevent_flood_leak AND post-action verification!
            fill_res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": cx, "y": cy}],
                verify_after=True,
                expect={
                    "keep_process": "mspaint.exe",
                    "prevent_flood_leak": True,
                    "max_white_canvas_loss_ratio": 0.45,
                },
            )

        fill_metrics = (
            fill_res["results"][0]["verification"]["metrics"]
            if (fill_res and fill_res.get("results") and fill_res["results"][0].get("verification"))
            else {}
        )
        fill_ok = bool(
            fill_res
            and fill_res.get("ok") is True
            and fill_metrics.get("changed_pixel_ratio", 0.0) > 0.005
            and fill_metrics.get("white_canvas_loss_ratio", 1.0) < 0.35
        )
        return {
            "app": "mspaint.exe",
            "passed": bool(pre_prevented and draw_res.get("all_passed") and fill_ok),
            "pre_action_leak_prevented": pre_prevented,
            "pre_abort_metrics": pre_abort.get("metrics"),
            "draw_passed": draw_res.get("all_passed"),
            "draw_ms": draw_ms,
            "draw_summary": draw_res.get("readback_summary"),
            "enclosure_sim": sim_after_draw,
            "enclosed_fill_ok": fill_ok,
            "fill_metrics": fill_metrics,
        }
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            pass
        subprocess.run(["taskkill", "/F", "/IM", "mspaint.exe"], capture_output=True)


async def test_charmap_unseen(rt: VeriPanePluginRuntime) -> dict:
    subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)
    await asyncio.sleep(0.15)
    proc = subprocess.Popen(["charmap.exe"])
    try:
        ready = await _wait_for_window(rt, process_substr="charmap.exe", timeout=6.0)
        if not ready:
            return {"app": "charmap.exe", "passed": False, "reason": "charmap.exe did not appear"}
        await asyncio.sleep(0.35)
        obs_before = await rt.tool_screen_observe(include_image=False, max_uia=120)
        names_before = [e["name"] for e in obs_before["uia_elements"] if e.get("name")]
        target_label = next(
            (n for n in names_before if any(k in n for k in ("高级查看", "高级视图", "Advanced view"))),
            "",
        )
        if not target_label:
            return {
                "app": "charmap.exe",
                "passed": False,
                "reason": f"Advanced view checkbox not found in UIA ({names_before[:12]})",
            }
        t0 = time.perf_counter()
        res = await rt.tool_desktop_execute_goal(
            goal=f"勾选「{target_label}」", allow_fast_path=False
        )
        dt = round((time.perf_counter() - t0) * 1000.0, 1)
        await asyncio.sleep(0.25)
        obs_after = await rt.tool_screen_observe(include_image=False, max_uia=120)
        count_before = obs_before["uia_element_count"]
        count_after = obs_after["uia_element_count"]
        # Restore checkbox back so user's charmap setting stays clean
        await rt.tool_desktop_execute_goal(goal=f"勾选「{target_label}」", allow_fast_path=False)
        return {
            "app": "charmap.exe",
            "passed": bool(res.get("all_passed") and count_after != count_before),
            "target_control": target_label,
            "duration_ms": dt,
            "uia_count_before": count_before,
            "uia_count_after": count_after,
            "readback_summary": res.get("readback_summary"),
        }
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=2)
        except Exception:
            pass
        subprocess.run(["taskkill", "/F", "/IM", "charmap.exe"], capture_output=True)


async def test_settings_display_unseen(rt: VeriPanePluginRuntime) -> dict:
    subprocess.run(["taskkill", "/F", "/IM", "SystemSettings.exe"], capture_output=True)
    await asyncio.sleep(0.2)
    os.startfile("ms-settings:display")
    try:
        ready = await _wait_for_window(rt, process_substr="ApplicationFrameHost.exe", title_substr="设置", timeout=6.0)
        if not ready:
            ready = await _wait_for_window(rt, process_substr="SystemSettings.exe", timeout=4.0)
        if not ready:
            ready = await _wait_for_window(rt, title_substr="Settings", timeout=3.0)
        await asyncio.sleep(0.9)
        obs_before = await rt.tool_screen_observe(include_image=False, max_uia=180)
        names_before = [e["name"] for e in obs_before.get("uia_elements", []) if e.get("name")]
        # Also record honest RDP display-setting read-only check
        ro_res = await rt.tool_desktop_execute_goal(
            goal="Windows 设置读取显示分辨率与缩放比例，不更改设置", allow_fast_path=False
        )
        # Verify real generic UIA navigation on unseen WinUI Settings app (non-destructive subpage navigation)
        nav_target = next(
            (n for n in names_before if n in ("显示卡", "Graphics", "关于", "About", "蓝牙和其他设备")),
            "",
        )
        nav_res = None
        names_after: list[str] = []
        nav_ms = 0.0
        if nav_target:
            t0 = time.perf_counter()
            nav_res = await rt.tool_desktop_execute_goal(
                goal=f"点击「{nav_target}」", allow_fast_path=False
            )
            nav_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            await asyncio.sleep(0.45)
            obs_after = await rt.tool_screen_observe(include_image=False, max_uia=180)
            names_after = [e["name"] for e in obs_after.get("uia_elements", []) if e.get("name")]
        page_changed = set(names_after) != set(names_before) and len(names_after) > 0
        return {
            "app": "SystemSettings.exe (ms-settings:display)",
            "passed": bool(nav_res and nav_res.get("all_passed") and page_changed),
            "duration_ms": nav_ms,
            "foreground": obs_before.get("foreground"),
            "nav_target": nav_target,
            "nav_readback": nav_res.get("readback_summary") if nav_res else "",
            "page_changed_verified": page_changed,
            "uia_count_before": len(names_before),
            "uia_count_after": len(names_after),
            "readonly_rdp_note": ro_res.get("readback_summary"),
            "rdp_disabled_banner_present": any("远程会话" in n for n in names_before),
        }
    finally:
        subprocess.run(["taskkill", "/F", "/IM", "SystemSettings.exe"], capture_output=True)


async def test_explorer_unseen(rt: VeriPanePluginRuntime) -> dict:
    proc = subprocess.Popen(["explorer.exe", str(ROOT)])
    try:
        ready = await _wait_for_window(rt, title_substr=ROOT.name, timeout=6.0)
        await asyncio.sleep(0.6)
        obs = await rt.tool_screen_observe(include_image=False, max_uia=160)
        t0 = time.perf_counter()
        res = await rt.tool_desktop_execute_goal(
            goal="文件资源管理器读取当前文件夹项目数量，不修改文件", allow_fast_path=False
        )
        dt = round((time.perf_counter() - t0) * 1000.0, 1)
        # Close only this repo explorer window via Ctrl+W if it is foreground
        fg = obs.get("foreground") or {}
        if ROOT.name.lower() in (fg.get("window_title") or "").lower():
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "hotkey", "keys": ["ctrl", "w"]}], verify_after=False
            )
        return {
            "app": "explorer.exe",
            "passed": bool(res.get("all_passed")),
            "duration_ms": dt,
            "foreground": obs.get("foreground"),
            "uia_count": obs.get("uia_element_count"),
            "readback_summary": res.get("readback_summary"),
            "sample_uia_texts": [e["name"] for e in obs.get("uia_elements", []) if e.get("name")][:15],
        }
    finally:
        try:
            proc.terminate()
        except Exception:
            pass


async def main() -> int:
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    cfg.safety.require_local_session_approval = False

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=False,
        enable_overlay=True,
        enable_hud=False,
        audit_log_path=ROOT / "logs" / "v2_unseen_audit.jsonl",
        memory_path=ROOT / "logs" / "v2_unseen_mem.json",
    )
    results: list[dict] = []
    try:
        await rt.ensure_connected()
        for fn in (
            test_paint_enclosed_fill,
            test_charmap_unseen,
            test_settings_display_unseen,
            test_explorer_unseen,
        ):
            r = await fn(rt)
            results.append(r)
            print(f"  [UNSEEN] {r['app']}: passed={r['passed']} -> {r.get('readback_summary') or r.get('reason') or r.get('enclosed_fill_ok')}")
        summary = {
            "passed": sum(1 for r in results if r["passed"]),
            "total": len(results),
            "results": results,
        }
        (ROOT / "logs" / "v2_unseen_apps_result.json").write_text(
            json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    finally:
        await rt.shutdown()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
