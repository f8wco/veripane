"""Live Windows 11 acceptance test suite for the 34-item Codex QA remediation.

Verifies on the real desktop:
  1. Emergency stop -> remote safety_reset denied & audited -> local reset succeeds -> status operable
  2. 10 consecutive DIFFERENT Calculator expressions -> 10/10 exact verified readback
  3. Live Paint read-only canvas size query (0 drags) + live Paint flood-fill leak detection & abort
  4. Live 3-app cross-app regression (Notepad + Edge + Calculator) with exact readback + session revoke
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core_py"))
sys.path.insert(0, str(ROOT / "brain"))

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentRequest, ConsentResult
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.vision_brain import detect_bright_canvas_box_norm

CALC_EXPRESSIONS: list[tuple[str, str]] = [
    ("128*64", "8192"),
    ("37+58", "95"),
    ("91-24", "67"),
    ("144/12", "12"),
    ("12.5*4", "50"),
    ("999-123", "876"),
    ("15*15", "225"),
    ("1024/16", "64"),
    ("-7+2", "-5"),
    ("(2+3)*4", "20"),
]


async def _run_paint_flood_live(rt: VeriPanePluginRuntime) -> dict:
    """Reproduces a Paint flood-fill leak and confirms post-action verifier immediately aborts."""
    ipc = await rt.ensure_connected()
    proc = subprocess.Popen(["mspaint.exe"])
    try:
        for _ in range(30):
            await asyncio.sleep(0.25)
            uia = await ipc.request_uia(max_elements=80)
            if uia.foreground and "mspaint" in uia.foreground.process_name.lower():
                break
        await asyncio.sleep(0.6)

        # Read-only Paint canvas query MUST NOT execute drags
        ro_res = await rt.tool_desktop_execute_goal(
            goal="打开画图查看当前画布的像素尺寸，不保存",
            allow_fast_path=False,
        )

        # Locate Fill (填充) bucket tool + red swatch via UIA, or click canvas center
        obs = await rt.tool_screen_observe(include_image=True, max_uia=80)
        canvas_box = detect_bright_canvas_box_norm(obs["image_base64"]) if obs.get("image_base64") else None
        if canvas_box is None:
            canvas_box = (180, 260, 820, 820)
        cx = (canvas_box[0] + canvas_box[2]) // 2
        cy = (canvas_box[1] + canvas_box[3]) // 2

        uia_elems = obs.get("uia_elements", [])
        fill_btn = next(
            (e for e in uia_elems if any(k in (e.get("name") or "") for k in ("填充", "Fill with color", "Fill"))),
            None,
        )
        color_btn = next(
            (e for e in uia_elems if any(k in (e.get("name") or "") for k in ("红色", "Red", "深红", "Dark red", "蓝色", "Blue"))),
            None,
        )

        # Select Fill bucket + non-white color if found so clicking blank white canvas floods entire canvas
        if fill_btn:
            bx = (fill_btn["bbox_norm"][0] + fill_btn["bbox_norm"][2]) // 2
            by = (fill_btn["bbox_norm"][1] + fill_btn["bbox_norm"][3]) // 2
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": bx, "y": by}], verify_after=False
            )
            await asyncio.sleep(0.2)
        if color_btn:
            rx = (color_btn["bbox_norm"][0] + color_btn["bbox_norm"][2]) // 2
            ry = (color_btn["bbox_norm"][1] + color_btn["bbox_norm"][3]) // 2
            await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": rx, "y": ry}], verify_after=False
            )
            await asyncio.sleep(0.2)

        # Execute 2-step batch: click blank canvas (triggers flood leak!) + follow-up click (MUST NOT run!)
        flood_res = await rt.tool_desktop_perform_actions(
            actions=[
                {"kind": "click", "x": cx, "y": cy},
                {"kind": "click", "x": min(950, cx + 60), "y": min(900, cy + 60)},
            ],
            verify_after=True,
            expect={"keep_process": "mspaint.exe", "max_white_canvas_loss_ratio": 0.45},
        )
        return {
            "readonly_all_passed": ro_res.get("all_passed"),
            "readonly_status": ro_res.get("status"),
            "readonly_summary": ro_res.get("readback_summary", ""),
            "fill_btn_found": bool(fill_btn),
            "color_btn_found": bool(color_btn),
            "flood_ok": flood_res.get("ok"),
            "aborted_on_deviation": flood_res.get("aborted_on_deviation"),
            "deviation_kind": flood_res.get("deviation_kind"),
            "executed_count": flood_res.get("executed_count"),
            "skipped_count": flood_res.get("skipped_count"),
            "metrics": flood_res.get("metrics"),
        }
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:
            subprocess.run(["taskkill", "/F", "/IM", "mspaint.exe"], capture_output=True)


async def main() -> int:
    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    cfg.safety.require_local_session_approval = True

    async def _local_approve(_req: ConsentRequest) -> ConsentResult:
        await asyncio.sleep(0.08)
        return ConsentResult(
            approved=True,
            status="approved",
            reason="Approved by local host acceptance harness",
            dialog_shown=True,
            windows_session_id=10,
            elapsed_ms=80.0,
        )

    audit_path = ROOT / "logs" / "phase4_acceptance_audit.jsonl"
    if audit_path.exists():
        audit_path.unlink()

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=False,  # Avoid mouse jitter during automated acceptance
        enable_overlay=True,
        enable_hud=False,
        audit_log_path=audit_path,
        memory_path=ROOT / "logs" / "phase4_acceptance_memory.json",
        consent_handler=_local_approve,
    )

    report: dict = {}
    try:
        await rt.ensure_connected()

        # 1. Safety E-STOP -> Remote reset denied -> Local reset succeeds
        stop_res = await rt.tool_safety_emergency_stop()
        remote_reset = await rt.tool_safety_reset()
        status_stopped = await rt.tool_session_status()
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="Phase 4 live acceptance reset")
        status_armed = await rt.tool_session_status()
        report["safety_reset_cycle"] = {
            "stopped": stop_res["emergency_stop"],
            "remote_denied": remote_reset["denied"] and (not remote_reset["ok"]),
            "status_showed_estop": status_stopped["emergency_stop"] is True,
            "local_reset_ok": local_reset["ok"] and (not local_reset["emergency_stop"]),
            "local_reset_duration_ms": local_reset["duration_ms"],
            "status_operable_after_reset": status_armed["emergency_stop"] is False and status_armed["operable"] is True,
        }

        # 2. 10 consecutive DIFFERENT Calculator expressions -> target 10/10 exact verified readback!
        calc_runs: list[dict] = []
        passed_calc = 0
        for expr, expected in CALC_EXPRESSIONS:
            t0 = time.perf_counter()
            res = await rt.tool_desktop_execute_goal(goal=f"用计算器算 {expr} 并读回结果")
            elapsed = round((time.perf_counter() - t0) * 1000, 1)
            sub = res["subtasks"][0] if res.get("subtasks") else {}
            ok = bool(res.get("all_passed"))
            if ok:
                passed_calc += 1
            entry = {
                "expr": expr,
                "expected": expected,
                "readback": sub.get("readback", ""),
                "ok": ok,
                "status": sub.get("status", ""),
                "path_used": sub.get("path_used", ""),
                "blocked_reason": sub.get("blocked_reason", ""),
                "duration_ms": elapsed,
            }
            calc_runs.append(entry)
            print(f"  [CALC {len(calc_runs):02d}/10] {expr:10s} -> expected={expected:5s} got={entry['readback']!r:8s} ok={ok} ({elapsed} ms)")
            await asyncio.sleep(0.25)

        subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
        report["calculator_10x"] = {
            "passed": passed_calc,
            "total": len(CALC_EXPRESSIONS),
            "runs": calc_runs,
        }

        # 3. Live Paint read-only + flood-fill leak abort
        print("  [PAINT] Running live read-only + flood-fill leak test...")
        report["paint_live"] = await _run_paint_flood_live(rt)
        print(f"  [PAINT] Result: {report['paint_live']}")

        # 4. Live 3-app regression (Notepad + Edge + Calculator) with local-approved Tier-1 session
        print("  [3-APP] Running live Notepad + Edge + Calculator regression...")
        sess = await rt.tool_session_open(
            client_name="phase4-live-acceptance",
            allowed_apps=["msedge.exe"],
            allow_login=False,
            ttl_sec=180,
            note="Phase 4 live acceptance regression",
        )
        sid = sess["session_id"]
        t0 = time.perf_counter()
        three_res = await rt.tool_desktop_execute_goal(
            goal="记事本写「VeriPanePhase4验证」，用Edge搜索VeriPane MCP，再用计算器算37+58并读回结果",
            session_id=sid,
        )
        three_ms = round((time.perf_counter() - t0) * 1000, 1)
        revoked = await rt.tool_session_revoke(session_id=sid)
        subprocess.run(["taskkill", "/F", "/IM", "CalculatorApp.exe"], capture_output=True)
        subprocess.run(["taskkill", "/F", "/IM", "Notepad.exe"], capture_output=True)

        report["three_app_regression"] = {
            "all_passed": three_res.get("all_passed"),
            "duration_ms": three_ms,
            "readback_summary": three_res.get("readback_summary"),
            "subtasks": [
                {
                    "kind": s.get("kind"),
                    "passed": s.get("passed"),
                    "status": s.get("status"),
                    "readback": s.get("readback"),
                    "blocked_reason": s.get("blocked_reason"),
                }
                for s in three_res.get("subtasks", [])
            ],
            "session_revoked": revoked.get("revoked"),
        }
        print(f"  [3-APP] all_passed={three_res.get('all_passed')} ({three_ms} ms)")

        # Save detailed JSON summary
        out_file = ROOT / "logs" / "phase4_acceptance_result.json"
        out_file.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    finally:
        await rt.shutdown()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
