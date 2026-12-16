"""Phase 2 Live End-to-End Verification Suite (Real External MCP Client -> Live Windows Apps).

Spawns `skydive_brain.mcp_server` over REAL MCP `stdio` JSON-RPC 2.0 (`--live`), connects an
independent official `mcp.client.session.ClientSession` (simulating Codex / Gemini / Claude / 甜豆),
and executes:
  1. Tier-1 Authorization enforcement check (Edge blocked without session grant)
  2. External AI opens Tier-1 session -> sends ONE cross-app voice/text command completing:
       - Notepad write + readback
       - Isolated Edge search + title readback
       - Windows 11 Calculator `128*64` + real IUIAutomation result readback (`8192`)
  3. Speed & Action Memory Replay benchmark (simple tasks targeting < 3.0s end-to-end)
  4. Unseen App Live Visual Grounding test on Microsoft Paint (`mspaint.exe`, ZERO presets):
       - Dynamically segments bright white canvas purely from live screenshot pixels
       - Draws 4-stroke diamond via multi-step macro batch
       - Visually verifies positive ink delta on live updated frame
       - Closes Paint cleanly without saving (clicking Don't save / 不保存 discovered via live UIA)
  5. Audit log verification via MCP `audit_recent`

Full logs saved to `logs/phase2_live_test.log`, `logs/phase2_mcp_audit.jsonl`,
and `logs/phase2_live_test_report.json` (all gitignored). Zero API keys used or read.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core_py"))
sys.path.insert(0, str(ROOT / "brain"))

from skydive_core_py.uia import find_visible_windows, focus_window, is_window_alive

LOG_DIR = ROOT / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = LOG_DIR / "phase2_live_test.log"
AUDIT_FILE = LOG_DIR / "phase2_mcp_audit.jsonl"
MEMORY_FILE = LOG_DIR / "phase2_action_memory.json"
REPORT_FILE = LOG_DIR / "phase2_live_test_report.json"

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s.%(msecs)03d [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.FileHandler(LOG_FILE, mode="w", encoding="utf-8"),
        logging.StreamHandler(sys.stdout),
    ],
)
logger = logging.getLogger("phase2_live")


async def _call_json(session: ClientSession, name: str, args: dict) -> dict:
    res = await session.call_tool(name, args)
    text = res.content[0].text if res.content else "{}"
    return json.loads(text)


async def run_suite() -> int:
    # Start fresh audit & memory files for clean measurement
    AUDIT_FILE.unlink(missing_ok=True)
    MEMORY_FILE.unlink(missing_ok=True)

    env = dict(os.environ)
    env["PYTHONPATH"] = f"{ROOT / 'core_py'}{os.pathsep}{ROOT / 'brain'}"

    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "skydive_brain.mcp_server",
            "--transport",
            "stdio",
            "--live",
            "--audit-log",
            str(AUDIT_FILE),
            "--memory-file",
            str(MEMORY_FILE),
        ],
        env=env,
    )

    report: dict = {"checks": {}, "all_passed": False}

    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            tools = await session.list_tools()
            tool_names = sorted(t.name for t in tools.tools)
            logger.info("External MCP Client connected! Tools exposed (%d): %s", len(tool_names), tool_names)

            # ---- Check 1: Tier-1 Authorization Gatekeeper via MCP ----
            logger.info("=== [Check 1] Tier-1 Session Authorization Gate via MCP ===")
            t0 = time.perf_counter()
            unauth = await _call_json(
                session,
                "desktop_execute_goal",
                {"goal": "用Edge搜索OpenAI Skydive"},
            )
            unauth_ok = (
                unauth.get("all_passed") is False
                and bool(unauth.get("subtasks"))
                and unauth["subtasks"][0].get("auth_tier") == "tier1_session_grant"
            )
            logger.info("Unauthorized Edge attempt blocked=%s details=%s", unauth_ok, unauth)
            report["checks"]["tier1_gate_block"] = {
                "passed": unauth_ok,
                "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
                "response": unauth,
            }

            # ---- Check 2: External AI Opens Session + One-Sentence 3-App Execution & Readback ----
            logger.info("=== [Check 2] External AI MCP Session + 1-Sentence 3-App Goal (Notepad + Edge + Calc) ===")
            sess = await _call_json(
                session,
                "session_open",
                {
                    "client_name": "external-ai-codex",
                    "allowed_apps": ["msedge.exe"],
                    "allow_login": False,
                    "ttl_sec": 300,
                    "note": "Phase 2 live 3-app MCP verification",
                },
            )
            sid = sess["session_id"]
            logger.info("Opened Tier-1 session: %s", sess)

            t0 = time.perf_counter()
            voice_res = await _call_json(
                session,
                "voice_command",
                {
                    "text_override": "记事本写「MCP跨软件实测-你好世界」，用Edge搜索OpenAI Skydive，再用计算器算128*64并读回结果",
                    "session_id": sid,
                },
            )
            cross_ms = round((time.perf_counter() - t0) * 1000, 1)
            exec_data = voice_res["execution"]
            subtasks = exec_data.get("subtasks", [])
            calc_sub = next((s for s in subtasks if s["kind"] == "calculator_eval"), {})
            calc_readback_ok = "8192" in str(calc_sub.get("readback", ""))
            three_app_ok = bool(exec_data.get("all_passed")) and len(subtasks) == 3 and calc_readback_ok
            logger.info(
                "3-App Cross-App Result: passed=%s total=%.1fms summary=%s",
                three_app_ok,
                cross_ms,
                exec_data.get("readback_summary"),
            )
            report["checks"]["mcp_three_app_cross_app"] = {
                "passed": three_app_ok,
                "duration_ms": cross_ms,
                "session_id": sid,
                "readback_summary": exec_data.get("readback_summary"),
                "subtasks": subtasks,
            }

            # ---- Check 3: Speed & Action Memory Replay Benchmark (< 3.0s simple tasks) ----
            logger.info("=== [Check 3] Fast-Path + Action Memory Replay Speed Benchmark (< 3000ms) ===")
            t0 = time.perf_counter()
            fast_calc = await _call_json(
                session,
                "desktop_execute_goal",
                {"goal": "用计算器算 256*32 并读回结果", "session_id": sid},
            )
            fast_calc_ms = round((time.perf_counter() - t0) * 1000, 1)
            fc_sub = fast_calc["subtasks"][0] if fast_calc.get("subtasks") else {}
            fast_calc_ok = (
                bool(fast_calc.get("all_passed"))
                and "8192" in str(fc_sub.get("readback", ""))
                and fc_sub.get("path_used") == "memory_replay"
                and fast_calc_ms < 3000.0
            )
            logger.info(
                "Fast Calculator Replay: passed=%s latency=%.1fms path=%s readback=%s",
                fast_calc_ok, fast_calc_ms, fc_sub.get("path_used"), fc_sub.get("readback"),
            )

            t0 = time.perf_counter()
            fast_note = await _call_json(
                session,
                "desktop_execute_goal",
                {"goal": "记事本写「极速记忆回放测试OK」", "session_id": sid},
            )
            fast_note_ms = round((time.perf_counter() - t0) * 1000, 1)
            fn_sub = fast_note["subtasks"][0] if fast_note.get("subtasks") else {}
            fast_note_ok = (
                bool(fast_note.get("all_passed"))
                and "极速记忆回放测试OK" in str(fn_sub.get("readback", ""))
                and fn_sub.get("path_used") == "memory_replay"
                and fast_note_ms < 3000.0
            )
            logger.info(
                "Fast Notepad Replay: passed=%s latency=%.1fms path=%s readback=%s",
                fast_note_ok, fast_note_ms, fn_sub.get("path_used"), fn_sub.get("readback"),
            )
            report["checks"]["speed_memory_replay"] = {
                "passed": fast_calc_ok and fast_note_ok,
                "calculator_replay": {
                    "passed": fast_calc_ok,
                    "duration_ms": fast_calc_ms,
                    "path_used": fc_sub.get("path_used"),
                    "readback": fc_sub.get("readback"),
                },
                "notepad_replay": {
                    "passed": fast_note_ok,
                    "duration_ms": fast_note_ms,
                    "path_used": fn_sub.get("path_used"),
                    "readback": fn_sub.get("readback"),
                },
            }

            # ---- Check 4: Unseen App Live Visual Grounding — Microsoft Paint (mspaint.exe, ZERO Presets!) ----
            logger.info("=== [Check 4] Unseen App Live Vision Grounding: Microsoft Paint (ZERO presets) ===")
            paint_proc = subprocess.Popen(["mspaint.exe"])
            paint_hwnd = None
            t0 = time.perf_counter()
            try:
                deadline = time.perf_counter() + 8.0
                while time.perf_counter() < deadline:
                    wins = find_visible_windows(process_name="mspaint.exe")
                    if not wins:
                        wins = find_visible_windows(title_substr="画图")
                    if not wins:
                        wins = find_visible_windows(title_substr="Paint")
                    if wins:
                        paint_hwnd = wins[0]
                        break
                    await asyncio.sleep(0.15)

                if paint_hwnd is not None:
                    focus_window(paint_hwnd)
                    await asyncio.sleep(0.45)
                    # Force full Vision + UIA pipeline (no fast-path, no memory!)
                    paint_res = await _call_json(
                        session,
                        "desktop_execute_goal",
                        {
                            "goal": "在画图软件画布上画一个菱形图形",
                            "session_id": sid,
                            "allow_fast_path": False,
                            "allow_memory_replay": False,
                        },
                    )
                    paint_ms = round((time.perf_counter() - t0) * 1000, 1)
                    psub = paint_res["subtasks"][0] if paint_res.get("subtasks") else {}
                    vis_ev = psub.get("details", {}).get("visual_evidence", {})
                    ink_delta = float(vis_ev.get("ink_delta", 0.0))
                    paint_ok = (
                        bool(paint_res.get("all_passed"))
                        and psub.get("path_used") == "vision_pipeline"
                        and ink_delta > 0.0005
                    )
                    logger.info(
                        "Unseen Paint Vision Result: passed=%s latency=%.1fms evidence=%s",
                        paint_ok, paint_ms, vis_ev,
                    )

                    # Cleanly close Paint without saving (click Don't save / 不保存 via live UIA if prompted)
                    await _call_json(
                        session,
                        "desktop_perform_actions",
                        {"actions": [{"kind": "hotkey", "keys": ["alt", "f4"]}], "session_id": sid},
                    )
                    await asyncio.sleep(0.35)
                    if is_window_alive(paint_hwnd):
                        await _call_json(
                            session,
                            "desktop_execute_goal",
                            {
                                "goal": "点击不保存",
                                "session_id": sid,
                                "allow_fast_path": False,
                                "allow_memory_replay": False,
                            },
                        )
                        await asyncio.sleep(0.35)
                else:
                    paint_ms = round((time.perf_counter() - t0) * 1000, 1)
                    paint_ok = False
                    paint_res = {"error": "mspaint.exe window did not appear"}
                    vis_ev = {}

                report["checks"]["unseen_app_paint_vision"] = {
                    "passed": paint_ok,
                    "duration_ms": paint_ms,
                    "visual_evidence": vis_ev,
                    "response": paint_res,
                }
            finally:
                if paint_proc.poll() is None:
                    try:
                        paint_proc.terminate()
                    except Exception:
                        pass
                # Ensure any Win11 Store-launched mspaint.exe instance from our test closes cleanly
                if paint_hwnd and is_window_alive(paint_hwnd):
                    subprocess.run(
                        ["taskkill", "/IM", "mspaint.exe", "/F"],
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )

            # ---- Check 5: Audit Log & Session Revocation ----
            logger.info("=== [Check 5] Audit Trail & Session Revocation ===")
            rev = await _call_json(session, "session_revoke", {"session_id": sid})
            audit = await _call_json(session, "audit_recent", {"limit": 30})
            audit_ok = bool(rev.get("revoked")) and audit.get("count", 0) >= 6 and AUDIT_FILE.exists()
            logger.info("Audit check: passed=%s entries=%d path=%s", audit_ok, audit.get("count"), AUDIT_FILE)
            report["checks"]["audit_and_revoke"] = {
                "passed": audit_ok,
                "audit_count": audit.get("count"),
                "audit_file": str(AUDIT_FILE),
            }

    all_passed = all(c["passed"] for c in report["checks"].values())
    passed_count = sum(1 for c in report["checks"].values() if c["passed"])
    report["all_passed"] = all_passed
    report["success_rate"] = f"{passed_count}/{len(report['checks'])} ({passed_count * 100 // len(report['checks'])}%)"
    REPORT_FILE.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    logger.info("Phase 2 Report saved to %s | all_passed=%s (%s)", REPORT_FILE, all_passed, report["success_rate"])
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(run_suite()))
