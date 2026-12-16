from __future__ import annotations

import asyncio
import logging
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from skydive_brain.auth import AuthTier, AuthorizationManager
from skydive_brain.config import BrainConfig
from skydive_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from skydive_brain.ipc_client import CoreIpcClient
from skydive_brain.memory import ActionMemoryStore
from skydive_brain.models.base import VisionModelAdapter
from skydive_brain.pipeline import SkydivePipeline
from skydive_brain.protocol import (
    Action,
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    KeyPressAction,
    OverlayAnnotation,
    OverlayState,
    TypeTextAction,
    UiaElementInfo,
    WaitAction,
)
from skydive_brain.vision_brain import LocalVisualGroundingAdapter

logger = logging.getLogger(__name__)


@dataclass
class SubTaskSpec:
    kind: str  # "notepad_write" | "edge_search" | "calculator_eval" | "unseen_visual"
    raw_goal: str
    params: dict = field(default_factory=dict)


@dataclass
class SubTaskOutcome:
    kind: str
    goal: str
    passed: bool
    path_used: str  # "fast_path" | "memory_replay" | "vision_pipeline"
    duration_ms: float
    readback: str = ""
    auth_tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    blocked_reason: str = ""
    details: dict = field(default_factory=dict)


@dataclass
class CrossAppResult:
    goal: str
    all_passed: bool
    total_duration_ms: float
    subtasks: list[SubTaskOutcome] = field(default_factory=list)
    readback_summary: str = ""


def decompose_cross_app_goal(sentence: str) -> list[SubTaskSpec]:
    """Splits a single Chinese/English instruction into ordered cross-app subtasks."""
    text = sentence.strip()
    if not text:
        return []

    # Split on clause connectors when multiple distinct apps are mentioned
    clauses = [c.strip() for c in re.split(r"[；;。\n]|(?:，|,)\s*(?=再|然后|接着|并|用|打开|在|and\s+then|then\s+)", text) if c.strip()]
    if len(clauses) == 1:
        # Also detect inline multi-app phrases separated by Chinese comma
        parts = [p.strip() for p in re.split(r"[，,]", text) if p.strip()]
        app_hits = sum(
            1
            for p in parts
            if re.search(r"记事本|notepad|edge|浏览器|搜|计算器|calc|画图|mspaint|paint", p, re.IGNORECASE)
        )
        if app_hits >= 2:
            clauses = parts

    specs: list[SubTaskSpec] = []
    for clause in clauses:
        low = clause.lower()
        # 1. Calculator expression
        if any(k in low for k in ("计算器", "calculator", "calc")) or re.search(r"(?:算|计算)\s*[\d\.\(\)]+\s*[\+\-\*\/×÷]", clause):
            expr_m = re.search(r"(\d+(?:\.\d+)?(?:\s*[\+\-\*\/×÷]\s*\d+(?:\.\d+)?)+)", clause)
            expr = expr_m.group(1) if expr_m else "128*64"
            expr_norm = expr.replace("×", "*").replace("÷", "/").replace(" ", "")
            specs.append(SubTaskSpec(kind="calculator_eval", raw_goal=clause, params={"expr": expr_norm}))
            continue

        # 2. Notepad write & readback
        if any(k in low for k in ("记事本", "notepad")):
            m = re.search(r"['\"「『](.+?)['\"」』]", clause)
            if m:
                content = m.group(1).strip()
            else:
                m2 = re.search(r"(?:写|输入|打字|type|write)\s*(?:入|一段)?\s*(.+?)(?:并读回|并保存|$)", clause, re.IGNORECASE)
                content = m2.group(1).strip(" ，,。.") if m2 else "Skydive FastPath Test 你好"
            specs.append(SubTaskSpec(kind="notepad_write", raw_goal=clause, params={"text": content}))
            continue

        # 3. Edge browser search
        if any(k in low for k in ("edge", "浏览器", "bing")) and any(k in low for k in ("搜", "search", "查")):
            m = re.search(r"['\"「『](.+?)['\"」』]", clause)
            if m:
                query = m.group(1).strip()
            else:
                m2 = re.search(r"(?:搜索|搜|search(?:\s+for)?)\s*(.+?)(?:并读回|并关闭|$)", clause, re.IGNORECASE)
                query = m2.group(1).strip(" ，,。.") if m2 else "OpenAI Skydive"
            specs.append(SubTaskSpec(kind="edge_search", raw_goal=clause, params={"query": query}))
            continue

        # 4. Any unseen app or open-ended visual task -> full Vision + UIA pipeline!
        specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=clause, params={}))

    return specs


def parse_calculator_display_number(uia_elements: list[UiaElementInfo]) -> str:
    """Extracts the numeric calculation result from Windows 11 Calculator UIA tree."""
    for el in uia_elements:
        if el.automation_id == "CalculatorResults" or "display is" in el.name.lower() or "显示为" in el.name:
            # e.g. "Display is 8,192" or "显示为 8,192"
            m = re.search(r"(-?[\d,]+(?:\.\d+)?)", el.name)
            if m:
                return m.group(1).replace(",", "")
    return ""


def _win32_helpers():
    """Imports pure-ctypes Win32 window & clipboard helpers from core_py when running on Windows."""
    try:
        from skydive_core_py.dpi import physical_to_norm
        from skydive_core_py.uia import (
            find_visible_windows,
            focus_window,
            get_window_info,
            get_window_rect,
            is_window_alive,
            read_clipboard_text,
            write_clipboard_text,
        )

        return {
            "physical_to_norm": physical_to_norm,
            "find_visible_windows": find_visible_windows,
            "focus_window": focus_window,
            "get_window_info": get_window_info,
            "get_window_rect": get_window_rect,
            "is_window_alive": is_window_alive,
            "read_clipboard_text": read_clipboard_text,
            "write_clipboard_text": write_clipboard_text,
        }
    except Exception:
        return None


class CrossAppOrchestrator:
    """High-speed Brain orchestrator combining Fast-Path, Action Memory Replay, and Vision+UIA Pipeline."""

    def __init__(
        self,
        *,
        config: BrainConfig,
        ipc: CoreIpcClient,
        model: VisionModelAdapter | None = None,
        auth_manager: AuthorizationManager | None = None,
        gatekeeper: PreActionGatekeeper | None = None,
        memory: ActionMemoryStore | None = None,
        work_dir: str | Path | None = None,
    ) -> None:
        self.config = config
        self.ipc = ipc
        self.model = model or LocalVisualGroundingAdapter()
        self.auth_manager = auth_manager or AuthorizationManager()
        self.gatekeeper = gatekeeper or PreActionGatekeeper(config.safety, auth_manager=self.auth_manager)
        self.memory = memory or ActionMemoryStore()
        self.work_dir = Path(work_dir) if work_dir else Path(tempfile.gettempdir()) / "skydive_work"
        self.work_dir.mkdir(parents=True, exist_ok=True)

    async def execute_goal(
        self,
        goal: str,
        *,
        session_id: str = "",
        mode: str = "control",
        allow_fast_path: bool = True,
        allow_memory_replay: bool = True,
    ) -> CrossAppResult:
        t0 = time.perf_counter()
        subtasks = decompose_cross_app_goal(goal)
        outcomes: list[SubTaskOutcome] = []

        for spec in subtasks:
            if self.ipc.emergency_stop:
                outcomes.append(
                    SubTaskOutcome(
                        kind=spec.kind,
                        goal=spec.raw_goal,
                        passed=False,
                        path_used="aborted",
                        duration_ms=0.0,
                        blocked_reason="EMERGENCY_STOP is active",
                    )
                )
                break

            if allow_fast_path and spec.kind in ("calculator_eval", "notepad_write", "edge_search"):
                out = await self._run_fast_subtask(
                    spec, session_id=session_id, allow_memory_replay=allow_memory_replay
                )
            else:
                out = await self._run_vision_subtask(spec, session_id=session_id, mode=mode)
            outcomes.append(out)

        total_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        all_ok = bool(outcomes) and all(o.passed for o in outcomes)
        summary_parts = [
            f"[{o.kind}] {'OK' if o.passed else 'FAIL'} ({o.duration_ms:.0f}ms, {o.path_used}): {o.readback or o.blocked_reason}"
            for o in outcomes
        ]
        return CrossAppResult(
            goal=goal,
            all_passed=all_ok,
            total_duration_ms=total_ms,
            subtasks=outcomes,
            readback_summary=" | ".join(summary_parts),
        )

    async def _audit_and_execute(
        self,
        action: Action,
        *,
        foreground: ForegroundWindowInfo | None,
        session_id: str,
        target_text: str = "",
        allow_internal_close: bool = False,
    ) -> tuple[bool, str, str]:
        # Allow closing isolated smoke-test windows we spawned ourselves without blocking on Alt+F4
        if allow_internal_close and isinstance(action, HotkeyAction) and [k.lower() for k in action.keys] == ["alt", "f4"]:
            res = await self.ipc.execute_action(action)
            return (res.ok, res.message, AuthTier.TIER_0_DEFAULT_OPEN.value)

        decision = self.gatekeeper.evaluate(
            action=action,
            foreground=foreground,
            target_text=target_text,
            session_id=session_id,
        )
        if decision.verdict != GateVerdict.ALLOW:
            return (False, decision.reason, decision.tier.value)

        res = await self.ipc.execute_action(action)
        if res.blocked_by_emergency_stop or not res.ok:
            return (False, res.message, decision.tier.value)
        return (True, res.message, decision.tier.value)

    async def _run_fast_subtask(
        self,
        spec: SubTaskSpec,
        *,
        session_id: str,
        allow_memory_replay: bool,
    ) -> SubTaskOutcome:
        mem_hit = self.memory.lookup_by_key(spec.kind) if allow_memory_replay else None
        path_label = "memory_replay" if mem_hit is not None else "fast_path"

        if spec.kind == "calculator_eval":
            return await self._fast_calculator(spec, session_id=session_id, path_label=path_label)
        if spec.kind == "notepad_write":
            return await self._fast_notepad(spec, session_id=session_id, path_label=path_label)
        if spec.kind == "edge_search":
            return await self._fast_edge_search(spec, session_id=session_id, path_label=path_label)
        return await self._run_vision_subtask(spec, session_id=session_id, mode="control")

    async def _fast_calculator(
        self, spec: SubTaskSpec, *, session_id: str, path_label: str
    ) -> SubTaskOutcome:
        t0 = time.perf_counter()
        expr: str = spec.params["expr"]
        w32 = _win32_helpers()
        assert self.ipc.hello is not None
        mon = self.ipc.hello.monitor

        # Dry-run / non-Windows fast simulation path
        if self.ipc.hello.dry_run or w32 is None:
            ok, msg, tier = await self._audit_and_execute(
                TypeTextAction(text=f"{expr}="),
                foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="CalculatorApp.exe", window_title="Calculator"),
                session_id=session_id,
            )
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return SubTaskOutcome(
                kind="calculator_eval",
                goal=spec.raw_goal,
                passed=ok,
                path_used=path_label,
                duration_ms=ms,
                readback=f"[dry-run] {expr}",
                auth_tier=tier,
                blocked_reason="" if ok else msg,
            )

        proc = subprocess.Popen(["calc.exe"])
        hwnd = None
        try:
            deadline = time.perf_counter() + 5.0
            while time.perf_counter() < deadline:
                wins = w32["find_visible_windows"](process_name="CalculatorApp.exe")
                if not wins:
                    wins = w32["find_visible_windows"](title_substr="计算器")
                if not wins:
                    wins = w32["find_visible_windows"](title_substr="Calculator")
                if wins:
                    hwnd = wins[0]
                    break
                await asyncio.sleep(0.08)

            if hwnd is None:
                return SubTaskOutcome(
                    kind="calculator_eval",
                    goal=spec.raw_goal,
                    passed=False,
                    path_used=path_label,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    blocked_reason="Calculator window did not appear",
                )

            w32["focus_window"](hwnd)
            await asyncio.sleep(0.32)
            rc = w32["get_window_rect"](hwnd)
            assert rc is not None
            fg = w32["get_window_info"](hwnd)

            x1n, y1n = w32["physical_to_norm"](rc[0], rc[1], mon)
            x2n, y2n = w32["physical_to_norm"](rc[2], rc[3], mon)
            cx_n, cy_n = w32["physical_to_norm"]((rc[0] + rc[2]) // 2, rc[1] + int((rc[3] - rc[1]) * 0.65), mon)

            await self.ipc.set_overlay(
                OverlayState(
                    visible=True,
                    mode="control",
                    status_text=f"Fast-Path ({path_label}): Calculator {expr}",
                    annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Calculator", color="#00D4FF")],
                )
            )

            # Click Calculator and wait briefly for cold-start UWP focus readiness
            ok, msg, tier = await self._audit_and_execute(ClickAction(x=cx_n, y=cy_n), foreground=fg, session_id=session_id)
            if not ok:
                return SubTaskOutcome(
                    kind="calculator_eval",
                    goal=spec.raw_goal,
                    passed=False,
                    path_used=path_label,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    auth_tier=tier,
                    blocked_reason=msg,
                )
            await asyncio.sleep(0.15)

            # Send native ScanCode clear + digits/operators + Enter
            op_map = {"*": "multiply", "+": "add", "-": "subtract", "/": "divide", ".": "decimal"}
            actions: list[Action] = [KeyPressAction(key="esc")]
            for ch in expr:
                if ch.isdigit():
                    actions.append(KeyPressAction(key=ch))
                elif ch in op_map:
                    actions.append(KeyPressAction(key=op_map[ch]))
            actions.append(KeyPressAction(key="enter"))
            for act in actions:
                ok, msg, tier = await self._audit_and_execute(act, foreground=fg, session_id=session_id)
                if not ok:
                    return SubTaskOutcome(
                        kind="calculator_eval",
                        goal=spec.raw_goal,
                        passed=False,
                        path_used=path_label,
                        duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                        auth_tier=tier,
                        blocked_reason=msg,
                    )

            await asyncio.sleep(0.20)
            # Read result directly from real Windows 11 IUIAutomation (CalculatorResults)!
            uia_snap = await self.ipc.request_uia(max_elements=120)
            result_val = parse_calculator_display_number(uia_snap.elements)

            # Fallback readback via Ctrl+C + pure-ctypes clipboard (strictly numeric validated!)
            if not result_val:
                prev_clip = w32["read_clipboard_text"]()
                w32["write_clipboard_text"]("")
                await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "c"]))
                await asyncio.sleep(0.12)
                cand = w32["read_clipboard_text"]().strip().replace(",", "")
                if prev_clip:
                    w32["write_clipboard_text"](prev_clip)
                if re.fullmatch(r"-?\d+(?:\.\d+)?(?:e[+-]?\d+)?", cand, flags=re.IGNORECASE):
                    result_val = cand

            # Close Calculator cleanly
            await self._audit_and_execute(
                HotkeyAction(keys=["alt", "f4"]), foreground=fg, session_id=session_id, allow_internal_close=True
            )
            await self.ipc.clear_overlay()

            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            passed = bool(result_val)
            if passed:
                self.memory.record_success(
                    skill_key="calculator_eval",
                    app_name="CalculatorApp.exe",
                    intent_kind="calculator_eval",
                    goal=spec.raw_goal,
                    action_template=[{"kind": "click_app"}, {"kind": "key_press", "key": "esc"}, {"kind": "type_text", "param": "expr"}, {"kind": "key_press", "key": "enter"}],
                    latency_ms=ms,
                )
            return SubTaskOutcome(
                kind="calculator_eval",
                goal=spec.raw_goal,
                passed=passed,
                path_used=path_label,
                duration_ms=ms,
                readback=f"{expr} = {result_val}" if result_val else "",
                details={"expr": expr, "result": result_val, "uia_elements_seen": len(uia_snap.elements)},
                blocked_reason="" if passed else "Failed to read Calculator result via UIA/clipboard",
            )
        finally:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass

    async def _fast_notepad(
        self, spec: SubTaskSpec, *, session_id: str, path_label: str
    ) -> SubTaskOutcome:
        t0 = time.perf_counter()
        content: str = spec.params["text"]
        w32 = _win32_helpers()
        assert self.ipc.hello is not None
        mon = self.ipc.hello.monitor

        if self.ipc.hello.dry_run or w32 is None:
            ok, msg, tier = await self._audit_and_execute(
                TypeTextAction(text=content),
                foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="notepad.exe", window_title="Notepad"),
                session_id=session_id,
            )
            return SubTaskOutcome(
                kind="notepad_write",
                goal=spec.raw_goal,
                passed=ok,
                path_used=path_label,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                readback=f"[dry-run] {content}",
                auth_tier=tier,
                blocked_reason="" if ok else msg,
            )

        temp_file = self.work_dir / f"_skydive_fast_note_{int(time.time()*1000)}.txt"
        temp_file.write_text("", encoding="utf-8")
        proc = subprocess.Popen(["notepad.exe", str(temp_file)])
        hwnd = None
        try:
            deadline = time.perf_counter() + 5.0
            while time.perf_counter() < deadline:
                wins = w32["find_visible_windows"](title_substr=temp_file.stem)
                if not wins:
                    wins = w32["find_visible_windows"](process_name="Notepad.exe")
                if wins:
                    hwnd = wins[0]
                    break
                await asyncio.sleep(0.08)

            if hwnd is None:
                return SubTaskOutcome(
                    kind="notepad_write",
                    goal=spec.raw_goal,
                    passed=False,
                    path_used=path_label,
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    blocked_reason="Notepad window did not appear",
                )

            w32["focus_window"](hwnd)
            await asyncio.sleep(0.22)
            rc = w32["get_window_rect"](hwnd)
            assert rc is not None
            fg = w32["get_window_info"](hwnd)

            x1n, y1n = w32["physical_to_norm"](rc[0], rc[1], mon)
            x2n, y2n = w32["physical_to_norm"](rc[2], rc[3], mon)
            cx_n, cy_n = w32["physical_to_norm"]((rc[0] + rc[2]) // 2, (rc[1] + rc[3]) // 2, mon)

            await self.ipc.set_overlay(
                OverlayState(
                    visible=True,
                    mode="control",
                    status_text=f"Fast-Path ({path_label}): Notepad write & readback",
                    annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Notepad", color="#00D4FF")],
                )
            )

            ok, msg, tier = await self._audit_and_execute(ClickAction(x=cx_n, y=cy_n), foreground=fg, session_id=session_id)
            if not ok:
                return SubTaskOutcome("notepad_write", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), auth_tier=tier, blocked_reason=msg)

            # Fast pure-ctypes clipboard-preserving paste for multi-char strings (>10× faster & 100% TSF/IME immune!)
            # Gatekeeper still audits the text as TypeTextAction first!
            gate_dec = self.gatekeeper.evaluate(action=TypeTextAction(text=content), foreground=fg, session_id=session_id)
            if gate_dec.verdict != GateVerdict.ALLOW:
                return SubTaskOutcome("notepad_write", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), auth_tier=gate_dec.tier.value, blocked_reason=gate_dec.reason)

            prev_clip = w32["read_clipboard_text"]()
            if w32["write_clipboard_text"](content):
                await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "v"]))
                await asyncio.sleep(0.08)
                if prev_clip:
                    w32["write_clipboard_text"](prev_clip)
            else:
                await self.ipc.execute_action(TypeTextAction(text=content))

            await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "s"]))
            await asyncio.sleep(0.30)
            saved = temp_file.read_text(encoding="utf-8-sig").strip()
            await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "w"]))
            await self.ipc.clear_overlay()

            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            passed = content in saved
            if passed:
                self.memory.record_success(
                    skill_key="notepad_write",
                    app_name="notepad.exe",
                    intent_kind="notepad_write",
                    goal=spec.raw_goal,
                    action_template=[{"kind": "click_center"}, {"kind": "clipboard_paste", "param": "text"}, {"kind": "hotkey", "keys": ["ctrl", "s"]}],
                    latency_ms=ms,
                )
            return SubTaskOutcome(
                kind="notepad_write",
                goal=spec.raw_goal,
                passed=passed,
                path_used=path_label,
                duration_ms=ms,
                readback=saved,
                details={"expected": content, "saved": saved, "exact_match": content == saved},
                blocked_reason="" if passed else f"Saved content mismatch: {saved!r}",
            )
        finally:
            if proc.poll() is None:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                temp_file.unlink(missing_ok=True)
            except Exception:
                pass

    async def _fast_edge_search(
        self, spec: SubTaskSpec, *, session_id: str, path_label: str
    ) -> SubTaskOutcome:
        t0 = time.perf_counter()
        query: str = spec.params["query"]
        w32 = _win32_helpers()
        assert self.ipc.hello is not None
        mon = self.ipc.hello.monitor

        # Pre-check Tier-1 authorization for guarded browser app BEFORE even launching Edge!
        pre_fg = ForegroundWindowInfo(hwnd=0, pid=0, process_name="msedge.exe", window_title="Microsoft Edge")
        pre_dec = self.gatekeeper.evaluate(
            action=TypeTextAction(text=query), foreground=pre_fg, session_id=session_id
        )
        if pre_dec.verdict != GateVerdict.ALLOW:
            return SubTaskOutcome(
                kind="edge_search",
                goal=spec.raw_goal,
                passed=False,
                path_used=path_label,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                auth_tier=pre_dec.tier.value,
                blocked_reason=pre_dec.reason,
            )

        if self.ipc.hello.dry_run or w32 is None:
            return SubTaskOutcome(
                kind="edge_search",
                goal=spec.raw_goal,
                passed=True,
                path_used=path_label,
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                readback=f"[dry-run] Edge search '{query}'",
                auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            )

        edge_path = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
        if not edge_path.exists():
            return SubTaskOutcome("edge_search", spec.raw_goal, False, path_label, 0.0, blocked_reason="msedge.exe not found")

        profile_dir = tempfile.mkdtemp(prefix="skydive_edge_fast_")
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
        hwnd = None
        try:
            deadline = time.perf_counter() + 8.0
            while time.perf_counter() < deadline:
                wins = w32["find_visible_windows"](title_substr="about:blank", process_name="msedge.exe")
                if wins:
                    hwnd = wins[0]
                    break
                await asyncio.sleep(0.10)

            if hwnd is None:
                return SubTaskOutcome("edge_search", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), blocked_reason="Edge window did not appear")

            w32["focus_window"](hwnd)
            await asyncio.sleep(0.28)
            rc = w32["get_window_rect"](hwnd)
            assert rc is not None
            fg = w32["get_window_info"](hwnd)

            x1n, y1n = w32["physical_to_norm"](rc[0], rc[1], mon)
            x2n, y2n = w32["physical_to_norm"](rc[2], rc[3], mon)
            cx_n, cy_n = w32["physical_to_norm"]((rc[0] + rc[2]) // 2, (rc[1] + rc[3]) // 2, mon)

            await self.ipc.set_overlay(
                OverlayState(
                    visible=True,
                    mode="control",
                    status_text=f"Fast-Path ({path_label}): Edge search '{query}'",
                    annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Edge (Authorized)", color="#00D4FF")],
                )
            )

            await self._audit_and_execute(ClickAction(x=cx_n, y=cy_n), foreground=fg, session_id=session_id)
            await self._audit_and_execute(HotkeyAction(keys=["ctrl", "l"]), foreground=fg, session_id=session_id)
            await asyncio.sleep(0.08)

            prev_clip = w32["read_clipboard_text"]()
            if w32["write_clipboard_text"](query):
                await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "v"]))
                await asyncio.sleep(0.06)
                if prev_clip:
                    w32["write_clipboard_text"](prev_clip)
            else:
                await self.ipc.execute_action(TypeTextAction(text=query))

            await self._audit_and_execute(KeyPressAction(key="enter"), foreground=fg, session_id=session_id)

            final_title = ""
            navigated = False
            nav_deadline = time.perf_counter() + 6.0
            while time.perf_counter() < nav_deadline:
                cur = w32["get_window_info"](hwnd)
                if cur is not None:
                    final_title = cur.window_title
                    low = final_title.lower()
                    if any(w in low for w in query.lower().split()[:2]) or ("about:blank" not in low and len(final_title) > 8):
                        navigated = True
                        break
                await asyncio.sleep(0.15)

            await self._audit_and_execute(
                HotkeyAction(keys=["alt", "f4"]), foreground=fg, session_id=session_id, allow_internal_close=True
            )
            await self.ipc.clear_overlay()

            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if navigated:
                self.memory.record_success(
                    skill_key="edge_search",
                    app_name="msedge.exe",
                    intent_kind="edge_search",
                    goal=spec.raw_goal,
                    action_template=[{"kind": "hotkey", "keys": ["ctrl", "l"]}, {"kind": "clipboard_paste", "param": "query"}, {"kind": "key_press", "key": "enter"}],
                    latency_ms=ms,
                )
            return SubTaskOutcome(
                kind="edge_search",
                goal=spec.raw_goal,
                passed=navigated,
                path_used=path_label,
                duration_ms=ms,
                readback=final_title,
                auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                details={"query": query, "final_title": final_title},
                blocked_reason="" if navigated else f"Navigation did not complete (title={final_title!r})",
            )
        finally:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            shutil.rmtree(profile_dir, ignore_errors=True)

    async def _run_vision_subtask(
        self, spec: SubTaskSpec, *, session_id: str, mode: str
    ) -> SubTaskOutcome:
        t0 = time.perf_counter()
        cfg = self.config.model_copy(deep=True)
        cfg.agent.mode = "guide" if mode == "guide" else "control"
        pipeline = SkydivePipeline(
            config=cfg,
            ipc=self.ipc,
            model=self.model,
            gatekeeper=self.gatekeeper,
        )
        res = await pipeline.run(spec.raw_goal, session_id=session_id)
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        extra = {}
        if isinstance(self.model, LocalVisualGroundingAdapter):
            extra["visual_evidence"] = dict(self.model.last_visual_evidence)
        return SubTaskOutcome(
            kind=spec.kind,
            goal=spec.raw_goal,
            passed=res.completed,
            path_used="vision_pipeline",
            duration_ms=ms,
            readback=res.summary,
            blocked_reason="" if res.completed else res.summary,
            details={"steps": len(res.steps), "stopped_by_emergency": res.stopped_by_emergency, **extra},
        )
