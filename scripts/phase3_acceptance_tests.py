"""Phase 3 Live Acceptance Verification Suite (real Windows 11 apps + real consent dialog + Paint flood leak).

Verifies all 4 acceptance criteria end-to-end:
  1. `session_open` real desktop consent popup timeout (2s real tkinter modal), deny, and approve lifecycle
  2. `safety_emergency_stop` blocks actions, remote `safety_reset` is rejected & audited, local reset works
  3. Live Microsoft Paint (`mspaint.exe`) flood-fill leak reproduction:
       - Selects Paint's real Fill/填充 tool via live Windows IUIAutomation
       - Sends a 2-action batch where Action 1 floods the white canvas
       - Verifies PostActionVerifier detects `canvas_flood_leak` (`white_canvas_loss_ratio >= 0.42`),
         immediately ABORTS before Action 2, returns `ok=False` (never fake success!), and audits it
  4. Full 3-app regression test (Notepad + Edge + Calculator `128*64 = 8192`) -> 3/3 pass, then revokes session.

Logs saved to `logs/phase3_acceptance.log`, `logs/phase3_audit.jsonl`, `logs/phase3_acceptance_report.json`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core_py"))
sys.path.insert(0, str(ROOT / "brain"))

from veripane_brain.config import BrainConfig
from veripane_brain.local_consent import ConsentRequest, ConsentResult, prompt_local_desktop_consent
from veripane_brain.mcp_server import VeriPanePluginRuntime
from veripane_brain.vision_brain import detect_bright_canvas_box_norm

from veripane_core_py.uia import find_visible_windows, focus_window, is_window_alive

LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "phase3_acceptance.log"
AUDIT_FILE = LOG_DIR / "phase3_audit.jsonl"
MEMORY_FILE = LOG_DIR / "phase3_memory.json"
REPORT_FILE = LOG_DIR / "phase3_acceptance_report.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s.%(msecs)03d [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.FileHandler(LOG_FILE, mode="w", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("phase3_accept")


async def run_acceptance() -> int:
    AUDIT_FILE.unlink(missing_ok=True)
    MEMORY_FILE.unlink(missing_ok=True)

    cfg = BrainConfig()
    cfg.ipc.port = 0
    cfg.agent.dry_run = False
    cfg.safety.require_local_session_approval = True
    cfg.safety.session_approval_timeout_sec = 2  # Fast real-popup timeout test

    rt = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=True,
        core_live=True,
        enable_hooks=True,
        enable_overlay=True,
        audit_log_path=AUDIT_FILE,
        memory_path=MEMORY_FILE,
        consent_handler=prompt_local_desktop_consent,
    )

    report: dict = {"criteria": {}, "all_passed": False}

    try:
        # ---- Criterion 1: Local User Consent for session_open ----
        logger.info("=== [Criterion 1] Local User Consent for session_open (Timeout / Deny / Approve) ===")
        # 1a. REAL live topmost desktop confirmation popup -> 2s timeout -> MUST FAIL
        t0 = time.perf_counter()
        res_timeout = await rt.tool_session_open(
            client_name="tiandou",
            allowed_apps=["msedge.exe"],
            allow_login=False,
            ttl_sec=180,
            note="Live timeout verification",
        )
        timeout_ms = round((time.perf_counter() - t0) * 1000, 1)
        logger.info("Real popup timeout result (%sms): %s", timeout_ms, res_timeout)

        # 1b. Explicit user Deny -> MUST FAIL
        async def _deny_handler(_req: ConsentRequest) -> ConsentResult:
            return ConsentResult(approved=False, status="denied", reason="Denied by local user")

        rt.consent_handler = _deny_handler
        res_deny = await rt.tool_session_open(
            client_name="tiandou", allowed_apps=["msedge.exe"], ttl_sec=180
        )
        logger.info("Explicit deny result: %s", res_deny)

        # 1c. Explicit user Approve -> MUST SUCCEED
        async def _approve_handler(_req: ConsentRequest) -> ConsentResult:
            return ConsentResult(approved=True, status="approved", reason="Approved by local user")

        rt.consent_handler = _approve_handler
        res_approve = await rt.tool_session_open(
            client_name="tiandou", allowed_apps=["msedge.exe"], ttl_sec=180
        )
        logger.info("Explicit approve result: %s", res_approve)

        sid = res_approve.get("session_id") or ""
        c1_ok = (
            res_timeout.get("approved") is False
            and res_timeout.get("status") == "timeout"
            and res_timeout.get("session_id") is None
            and res_deny.get("approved") is False
            and res_deny.get("status") == "denied"
            and res_deny.get("session_id") is None
            and res_approve.get("approved") is True
            and bool(sid)
        )
        report["criteria"]["1_session_local_consent"] = {
            "passed": c1_ok,
            "real_popup_timeout": res_timeout,
            "timeout_elapsed_ms": timeout_ms,
            "explicit_deny": res_deny,
            "explicit_approve": res_approve,
        }

        # ---- Criterion 2: Remote safety_reset denied + local reset works + stop blocks actions ----
        logger.info("=== [Criterion 2] Emergency Stop + Remote Reset Denied + Local Reset Works ===")
        stop_res = await rt.tool_safety_emergency_stop()
        blocked_act = await rt.tool_desktop_perform_actions(
            actions=[{"kind": "click", "x": 500, "y": 500}], session_id=sid, verify_after=False
        )
        remote_reset = await rt.tool_safety_reset()
        still_stopped = bool(rt._ipc and rt._ipc.emergency_stop)
        local_reset = await rt.local_safety_reset(require_confirm=True, reason="Acceptance local reset")
        cleared_after_local = bool(rt._ipc and not rt._ipc.emergency_stop)

        audit_check = await rt.tool_audit_recent(limit=20)
        remote_reset_audited = any(
            e["tool"] == "safety_reset" and e["verdict"] == "denied_remote_reset" and e["ok"] is False
            for e in audit_check["entries"]
        )

        c2_ok = (
            stop_res.get("ok") is True
            and blocked_act.get("ok") is False
            and remote_reset.get("ok") is False
            and remote_reset.get("denied") is True
            and still_stopped is True
            and remote_reset_audited is True
            and local_reset.get("ok") is True
            and cleared_after_local is True
        )
        logger.info(
            "Criterion 2: passed=%s stop=%s blocked=%s remote_denied=%s audited=%s local_reset=%s",
            c2_ok, stop_res.get("ok"), not blocked_act.get("ok"), remote_reset.get("denied"),
            remote_reset_audited, local_reset.get("ok"),
        )
        report["criteria"]["2_safety_reset_lock"] = {
            "passed": c2_ok,
            "emergency_stop": stop_res,
            "action_blocked_while_stopped": blocked_act,
            "remote_reset_response": remote_reset,
            "remote_reset_audited": remote_reset_audited,
            "local_reset_response": local_reset,
        }

        # ---- Criterion 3: Live Paint Flood-Fill Leak Reproduction & Post-Action Deviation Abort ----
        logger.info("=== [Criterion 3] Live Microsoft Paint Flood-Fill Leak Detection & Abort ===")
        paint_proc = subprocess.Popen(["mspaint.exe"])
        paint_hwnd = None
        c3_data: dict = {}
        try:
            deadline = time.perf_counter() + 8.0
            while time.perf_counter() < deadline:
                wins = find_visible_windows(process_name="mspaint.exe")
                if not wins:
                    wins = find_visible_windows(title_substr="画图") or find_visible_windows(title_substr="Paint")
                if wins:
                    paint_hwnd = wins[0]
                    break
                await asyncio.sleep(0.15)

            assert paint_hwnd is not None, "mspaint.exe window did not appear"
            focus_window(paint_hwnd)
            await asyncio.sleep(0.6)

            obs = await rt.tool_screen_observe(include_image=True, max_uia=150)
            canvas_box = detect_bright_canvas_box_norm(obs["image_base64"])
            assert canvas_box is not None, "Could not visually detect Paint white canvas"
            cx = (canvas_box[0] + canvas_box[2]) // 2
            cy = (canvas_box[1] + canvas_box[3]) // 2
            logger.info("Paint canvas detected at %s center=(%d,%d), UIA count=%d", canvas_box, cx, cy, obs["uia_element_count"])

            # Discover Paint's real Fill/填充 bucket tool dynamically via live Windows IUIAutomation
            fill_btn = None
            for el in obs["uia_elements"]:
                nm = (el.get("name") or "").lower()
                aid = (el.get("automation_id") or "").lower()
                if any(k in nm for k in ("fill", "填充", "油漆桶")) or "fill" in aid:
                    if el.get("control_type") in ("Button", "RadioButton", "ToggleButton", "MenuItem", "ListItem"):
                        fill_btn = el
                        break

            assert fill_btn is not None, f"Could not find Paint Fill tool in UIA ({[e['name'] for e in obs['uia_elements'][:30]]})"
            fb_box = fill_btn["bbox_norm"]
            fx = (fb_box[0] + fb_box[2]) // 2
            fy = (fb_box[1] + fb_box[3]) // 2
            logger.info("Selected live Paint Fill tool via UIA: name=%r aid=%r center=(%d,%d)", fill_btn["name"], fill_btn["automation_id"], fx, fy)

            # Step A: Click Paint's Fill (油漆桶) tool on the toolbar (should NOT trigger flood leak!)
            sel_res = await rt.tool_desktop_perform_actions(
                actions=[{"kind": "click", "x": fx, "y": fy}],
                session_id=sid,
                verify_after=True,
            )
            logger.info("Toolbar Fill tool click result: ok=%s", sel_res.get("ok"))
            await asyncio.sleep(0.25)

            # Step B: Send a 2-action batch: Action 1 clicks open white canvas (flooding entire canvas black!),
            # Action 2 MUST be aborted and NEVER executed!
            flood_res = await rt.tool_desktop_perform_actions(
                actions=[
                    {"kind": "click", "x": cx, "y": cy},
                    {"kind": "click", "x": min(990, cx + 60), "y": min(990, cy + 60)},
                ],
                session_id=sid,
                verify_after=True,
            )
            logger.info("Paint flood-fill batch result: %s", flood_res)

            c3_ok = (
                sel_res.get("ok") is True
                and flood_res.get("ok") is False
                and flood_res.get("aborted_on_deviation") is True
                and flood_res.get("deviation_kind") == "canvas_flood_leak"
                and len(flood_res.get("results", [])) == 1  # Action 2 was aborted!
            )
            c3_data = {
                "passed": c3_ok,
                "canvas_box_norm": list(canvas_box),
                "fill_tool_uia": {"name": fill_btn["name"], "automation_id": fill_btn["automation_id"]},
                "toolbar_select_ok": sel_res.get("ok"),
                "flood_batch_result": flood_res,
            }
        finally:
            if paint_proc.poll() is None:
                try:
                    paint_proc.terminate()
                except Exception:
                    pass
            if paint_hwnd and is_window_alive(paint_hwnd):
                subprocess.run(
                    ["taskkill", "/IM", "mspaint.exe", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
        report["criteria"]["3_paint_flood_detection_and_abort"] = c3_data

        # ---- Criterion 4: Regression — 3-App Cross-App Goal (Notepad + Edge + Calculator) ----
        logger.info("=== [Criterion 4] Regression: 1-Sentence 3-App (Notepad + Edge + Calculator) ===")
        t0 = time.perf_counter()
        reg_res = await rt.tool_voice_command(
            text_override="记事本写「回归测试-Phase3通过」，用Edge搜索VeriPane MCP，再用计算器算128*64并读回结果",
            session_id=sid,
        )
        reg_ms = round((time.perf_counter() - t0) * 1000, 1)
        exec_d = reg_res["execution"]
        subs = exec_d.get("subtasks", [])
        calc_s = next((s for s in subs if s["kind"] == "calculator_eval"), {})
        c4_ok = bool(exec_d.get("all_passed")) and len(subs) == 3 and "8192" in str(calc_s.get("readback", ""))
        logger.info("3-App Regression: passed=%s total=%.1fms summary=%s", c4_ok, reg_ms, exec_d.get("readback_summary"))

        # Revoke test session cleanly!
        rev_res = await rt.tool_session_revoke(session_id=sid)
        report["criteria"]["4_three_app_regression"] = {
            "passed": c4_ok and bool(rev_res.get("revoked")),
            "duration_ms": reg_ms,
            "readback_summary": exec_d.get("readback_summary"),
            "subtasks": subs,
            "session_revoked": rev_res,
        }
    finally:
        await rt.shutdown()

    all_passed = all(c.get("passed") for c in report["criteria"].values()) and len(report["criteria"]) == 4
    report["all_passed"] = all_passed
    REPORT_FILE.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("Phase 3 Acceptance Report saved to %s | all_passed=%s", REPORT_FILE, all_passed)
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run_acceptance()))
