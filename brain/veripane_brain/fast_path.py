from __future__ import annotations

import ast
import asyncio
import logging
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from pathlib import Path

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import GateVerdict, PreActionGatekeeper
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.memory import ActionMemoryStore
from veripane_brain.models.base import VisionModelAdapter
from veripane_brain.nl_planner import (
    SubTaskSpec,
    eval_math_expression,
    extract_math_expression,
    parse_natural_goal,
)
from veripane_brain.pipeline import VeriPanePipeline
from veripane_brain.protocol import (
    Action,
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    KeyPressAction,
    OverlayAnnotation,
    OverlayState,
    TypeTextAction,
    UiaElementInfo,
)
from veripane_brain.vision_brain import LocalVisualGroundingAdapter

logger = logging.getLogger(__name__)


@dataclass(slots=True)
class SubTaskOutcome:
    kind: str
    goal: str
    passed: bool
    path_used: str  # "fast_path" | "memory_replay" | "vision_pipeline" | "guide_readonly" | "aborted" | "skipped"
    duration_ms: float
    status: str = "completed"  # "completed" | "failed" | "skipped" | "aborted" | "unsupported" | "needs_model" | "blocked"
    readback: str = ""
    auth_tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    blocked_reason: str = ""
    details: dict = field(default_factory=dict)


@dataclass(slots=True)
class CrossAppResult:
    goal: str
    all_passed: bool
    total_duration_ms: float
    status: str = "completed"  # "completed" | "failed" | "invalid_input" | "aborted" | "unsupported" | "needs_model"
    error_code: str = ""
    reason: str = ""
    planned_count: int = 0
    completed_count: int = 0
    failed_count: int = 0
    skipped_count: int = 0
    subtasks: list[SubTaskOutcome] = field(default_factory=list)
    readback_summary: str = ""


def numbers_match_expected(actual_str: str, expected: Decimal) -> bool:
    """Compares actual calculator readback against exact expected Decimal with tolerance."""
    if not actual_str:
        return False
    try:
        actual = Decimal(actual_str)
    except InvalidOperation:
        return False
    diff = abs(actual - expected)
    tol = max(Decimal("1e-9"), abs(expected) * Decimal("1e-9"))
    return diff <= tol


# ---- Hardened Calculator Result Parser (Fix #08) ----

_CALC_ERROR_PATTERNS = (
    "cannot divide by zero",
    "不能除以零",
    "无法除以零",
    "除以零",
    "invalid input",
    "无效输入",
    "overflow",
    "溢出",
    "undefined",
    "未定义",
    "nan",
    "infinity",
    "无穷",
)
_CALC_ERROR_RX = re.compile("|".join(re.escape(p) for p in _CALC_ERROR_PATTERNS))
_CALC_PREFIX_RX = re.compile(r"^(?:display\s+is|显示为|结果是)\s*", re.IGNORECASE)
_CALC_THOUS_WS_RX = re.compile(r"(?<=\d)[\u202f\u00a0\s](?=\d{3}(?:\b|[^\d]))")
_CALC_COMMA_GROUP_RX = re.compile(r"-?\d{1,3}(?:,\d{3})+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_CALC_EURO_COMMA_RX = re.compile(r"-?\d+,\d+")
_CALC_NUM_FULL_RX = re.compile(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?")
_CALC_NUM_TOKEN_RX = re.compile(r"(?<![A-Za-z0-9_])(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![A-Za-z0-9_])")


def parse_calculator_raw_text(raw_text: str) -> tuple[str | None, str]:
    """Parses a Calculator display string strictly, preserving minus & scientific notation and rejecting error states."""
    if not raw_text:
        return (None, "")
    raw = raw_text.strip()
    if not raw:
        return (None, "")

    # Fast prefix strip without regex for standard Win10/11 Chinese & English Calculator strings
    if raw.startswith("显示为"):
        cleaned = raw[3:].lstrip()
    elif raw.startswith("Display is"):
        cleaned = raw[10:].lstrip()
    elif raw.startswith("结果是"):
        cleaned = raw[3:].lstrip()
    elif raw[0] in "dD":
        cleaned = _CALC_PREFIX_RX.sub("", raw).strip()
    else:
        cleaned = raw

    # Ultra-fast pure ASCII integer path (e.g. "显示为 600" -> "600"): cannot match any error pattern!
    if cleaned.isascii() and cleaned.isdigit():
        return (cleaned, raw)

    low = raw.lower()
    if _CALC_ERROR_RX.search(low) is not None:
        return (None, raw)

    # Normalize Unicode minus signs to ASCII '-' only when non-ASCII chars exist
    if not cleaned.isascii():
        if "\u2212" in cleaned:
            cleaned = cleaned.replace("\u2212", "-")
        if "–" in cleaned:
            cleaned = cleaned.replace("–", "-")
        if "\u202f" in cleaned or "\u00a0" in cleaned or " " in cleaned:
            cleaned = _CALC_THOUS_WS_RX.sub("", cleaned)
    elif " " in cleaned or "\t" in cleaned:
        cleaned = _CALC_THOUS_WS_RX.sub("", cleaned)

    # Detect locale decimal comma vs thousands grouping comma:
    if "," in cleaned:
        if _CALC_COMMA_GROUP_RX.fullmatch(cleaned):
            cleaned = cleaned.replace(",", "")
        elif _CALC_EURO_COMMA_RX.fullmatch(cleaned):
            # Ambiguous European decimal comma (e.g. "1,5") -> refuse silent corruption into "15"!
            return (None, raw)
        else:
            return (None, raw)

    if _CALC_NUM_FULL_RX.fullmatch(cleaned):
        return (cleaned, raw)

    # Fallback: extract only if there is a clean single numeric token with no error text
    m = _CALC_NUM_TOKEN_RX.search(cleaned)
    if m and cleaned.strip() == m.group(1):
        return (m.group(1), raw)
    return (None, raw)


def parse_calculator_display_number(uia_elements: list[UiaElementInfo]) -> str:
    """Extracts validated numeric result from Windows 11 Calculator UIA tree."""
    for el in uia_elements:
        if el.automation_id == "CalculatorResults":
            num, _ = parse_calculator_raw_text(el.name or "")
            return num if num is not None else ""
        nm = el.name
        if nm and ("显示为" in nm or (("d" in nm or "D" in nm) and "display is" in nm.lower())):
            num, _ = parse_calculator_raw_text(nm)
            return num if num is not None else ""
    return ""


# ---- Hardened Edge Navigation Validator (Fix #10) ----

_EDGE_ERROR_OR_BLANK_TITLES = (
    "about:blank",
    "new tab",
    "新建标签页",
    "页面无法访问",
    "无法访问此页面",
    "无法打开此页面",
    "can't reach this page",
    "this site can't be reached",
    "no internet",
    "没有互联网",
    "server not found",
    "404 not found",
    "err_",
)
_EDGE_BRAND_RX = re.compile(r"(?:个人\s*-\s*)?microsoft\u200b?\s*edge")
_EDGE_ERR_RX = re.compile("|".join(re.escape(p) for p in _EDGE_ERROR_OR_BLANK_TITLES))
_EDGE_QUERY_SPLIT_RX = re.compile(r"[\s\+\-_,，]+")
_EDGE_SEARCH_MARKER_RX = re.compile(r"bing\.com/search|google\.com/search|- 搜索|- search|百度")


def is_edge_search_verified(initial_title: str, final_title: str, query: str) -> bool:
    """Requires genuine search navigation (excludes blank, generic Edge title, and error pages)."""
    if not final_title:
        return False
    fin = final_title.strip()
    if not fin or fin == (initial_title.strip() if initial_title else ""):
        return False
    low = fin.lower()
    # Reject generic empty browser title like "Microsoft Edge" or "个人 - Microsoft Edge"
    stripped_brand = (_EDGE_BRAND_RX.sub("", low) if "edge" in low else low).strip(" -|")
    if not stripped_brand:
        return False
    if _EDGE_ERR_RX.search(low) is not None:
        return False

    q_strip = query.strip()
    if "+" in q_strip or "-" in q_strip or "_" in q_strip or "," in q_strip or "，" in q_strip:
        raw_toks = _EDGE_QUERY_SPLIT_RX.split(q_strip)
    else:
        raw_toks = q_strip.split()
    has_long_tok = False
    has_query_match = False
    for tok in raw_toks:
        if len(tok) >= 2:
            has_long_tok = True
            if tok.lower() in low:
                has_query_match = True
                break
    if not has_long_tok:
        has_query_match = q_strip.lower() in low
    if not has_query_match:
        return False
    return (_EDGE_SEARCH_MARKER_RX.search(low) is not None) or (len(stripped_brand) >= len(q_strip))


def decompose_cross_app_goal(sentence: str) -> list[SubTaskSpec]:
    """General quote-safe natural-language cross-app decomposer."""
    return parse_natural_goal(sentence)


_WIN32_HELPERS_CACHE: dict[str, Any] | None = None
_WIN32_HELPERS_INIT = False


def _win32_helpers():
    """Imports pure-ctypes Win32 window & clipboard helpers from core_py when running on Windows."""
    global _WIN32_HELPERS_CACHE, _WIN32_HELPERS_INIT
    if _WIN32_HELPERS_INIT:
        return _WIN32_HELPERS_CACHE
    _WIN32_HELPERS_INIT = True
    try:
        from veripane_core_py.dpi import physical_to_norm
        from veripane_core_py.uia import (
            find_visible_windows,
            focus_window,
            get_foreground_window_info,
            get_window_info,
            get_window_rect,
            is_window_alive,
            post_close_window,
            read_clipboard_text,
            write_clipboard_text,
        )

        _WIN32_HELPERS_CACHE = {
            "physical_to_norm": physical_to_norm,
            "find_visible_windows": find_visible_windows,
            "focus_window": focus_window,
            "get_foreground_window_info": get_foreground_window_info,
            "get_window_info": get_window_info,
            "get_window_rect": get_window_rect,
            "is_window_alive": is_window_alive,
            "post_close_window": post_close_window,
            "read_clipboard_text": read_clipboard_text,
            "write_clipboard_text": write_clipboard_text,
        }
        return _WIN32_HELPERS_CACHE
    except Exception:
        _WIN32_HELPERS_CACHE = None
        return None


class CrossAppOrchestrator:
    """High-speed Brain orchestrator with strict readback verification, mode enforcement, and action memory."""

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
        self.work_dir = Path(work_dir) if work_dir else Path(tempfile.gettempdir()) / "veripane_work"
        self.work_dir.mkdir(parents=True, exist_ok=True)
        # Dedicated isolated warm Edge window (only our own edge_fast_profile HWND — never user's browser!)
        self._warm_edge_hwnd: int | None = None

    def close(self) -> None:
        """Closes any dedicated warm automation windows owned by this orchestrator."""
        if self._warm_edge_hwnd is not None:
            w32 = _win32_helpers()
            if w32 is not None:
                try:
                    if w32["is_window_alive"](self._warm_edge_hwnd):
                        w32["post_close_window"](self._warm_edge_hwnd)
                except Exception:
                    pass
            self._warm_edge_hwnd = None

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

        # Item #29: Validate mode strictly before doing anything
        if mode not in ("control", "guide"):
            return CrossAppResult(
                goal=goal,
                all_passed=False,
                total_duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                status="invalid_input",
                error_code="invalid_mode",
                reason=f"Invalid mode {mode!r}; allowed values are 'control' or 'guide'",
                readback_summary=f"Invalid mode {mode!r}",
            )

        # Item #24: Reject empty/whitespace goals with explicit reason
        if not (goal or "").strip():
            return CrossAppResult(
                goal=goal,
                all_passed=False,
                total_duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                status="invalid_input",
                error_code="empty_goal",
                reason="goal must be a non-empty string",
                readback_summary="Empty goal rejected",
            )

        subtasks = decompose_cross_app_goal(goal)
        outcomes: list[SubTaskOutcome] = []

        for idx, spec in enumerate(subtasks):
            if self.ipc.emergency_stop:
                # Item #23: Explicitly record the aborted step AND all remaining skipped steps!
                outcomes.append(
                    SubTaskOutcome(
                        kind=spec.kind,
                        goal=spec.raw_goal,
                        passed=False,
                        path_used="aborted",
                        status="aborted",
                        duration_ms=0.0,
                        blocked_reason="EMERGENCY_STOP is active",
                    )
                )
                for rem in subtasks[idx + 1 :]:
                    outcomes.append(
                        SubTaskOutcome(
                            kind=rem.kind,
                            goal=rem.raw_goal,
                            passed=False,
                            path_used="skipped",
                            status="skipped",
                            duration_ms=0.0,
                            blocked_reason="Skipped because prior step aborted due to EMERGENCY_STOP",
                        )
                    )
                break

            if spec.kind == "unsupported":
                outcomes.append(
                    SubTaskOutcome(
                        kind="unsupported",
                        goal=spec.raw_goal,
                        passed=False,
                        path_used="rejected",
                        status="unsupported",
                        duration_ms=0.0,
                        blocked_reason=spec.params.get("reason", "Unsupported task syntax"),
                    )
                )
                continue

            # Item #05: Unified guide-mode read-only enforcement (NEVER launch apps or inject input!)
            if mode == "guide":
                out = await self._run_guide_readonly_subtask(spec, session_id=session_id)
                outcomes.append(out)
                continue

            if allow_fast_path and spec.kind in ("calculator_eval", "notepad_write", "edge_search"):
                out = await self._run_fast_subtask(
                    spec, session_id=session_id, allow_memory_replay=allow_memory_replay
                )
            else:
                out = await self._run_vision_subtask(spec, session_id=session_id, mode=mode)
            outcomes.append(out)

        total_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        planned = len(subtasks)
        completed = sum(1 for o in outcomes if o.passed)
        skipped = sum(1 for o in outcomes if o.status == "skipped")
        failed = planned - completed - skipped
        all_ok = planned > 0 and completed == planned

        top_status = "completed" if all_ok else (outcomes[0].status if outcomes else "failed")
        top_reason = "" if all_ok else next((o.blocked_reason for o in outcomes if o.blocked_reason), "One or more subtasks failed")
        top_err_code = "" if all_ok else ("emergency_stop" if self.ipc.emergency_stop else top_status)

        summary_parts = [
            f"[{o.kind}] {'OK' if o.passed else o.status.upper()} ({o.duration_ms:.0f}ms, {o.path_used}): {o.readback or o.blocked_reason}"
            for o in outcomes
        ]
        return CrossAppResult(
            goal=goal,
            all_passed=all_ok,
            total_duration_ms=total_ms,
            status=top_status,
            error_code=top_err_code,
            reason=top_reason,
            planned_count=planned,
            completed_count=completed,
            failed_count=failed,
            skipped_count=skipped,
            subtasks=outcomes,
            readback_summary=" | ".join(summary_parts),
        )

    async def _run_guide_readonly_subtask(
        self, spec: SubTaskSpec, *, session_id: str
    ) -> SubTaskOutcome:
        """Strictly read-only guide annotation mode — ZERO app launches, ZERO inputs, ZERO file writes."""
        t0 = time.perf_counter()
        hint = f"[Guide Mode] Please perform manually: {spec.raw_goal}"
        try:
            await self.ipc.set_overlay(
                OverlayState(visible=True, mode="guide", status_text=hint[:120])
            )
        except Exception:
            pass
        return SubTaskOutcome(
            kind=spec.kind,
            goal=spec.raw_goal,
            passed=True,
            path_used="guide_readonly",
            status="completed",
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            readback=hint,
            details={"guide_only": True, "actions_executed": 0, "apps_launched": 0},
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

    async def _ensure_foreground(
        self,
        w32: dict,
        hwnd: int,
        *,
        expected_proc: str = "",
        retries: int = 4,
        settle_ms: int = 160,
    ) -> tuple[bool, int]:
        """Reliably brings `hwnd` to foreground with verification & retry (eliminates Edge/Notepad focus timeouts)."""
        exp_low = expected_proc.lower()
        for attempt in range(1, retries + 1):
            if self.ipc.emergency_stop:
                return (False, attempt)
            w32["focus_window"](hwnd)
            deadline = time.perf_counter() + (settle_ms / 1000.0)
            while time.perf_counter() < deadline:
                if self.ipc.emergency_stop:
                    return (False, attempt)
                fg = w32["get_foreground_window_info"]()
                if fg is not None and (
                    int(fg.hwnd) == int(hwnd)
                    or (exp_low and exp_low in (fg.process_name or "").lower())
                ):
                    return (True, attempt)
                await asyncio.sleep(0.015)
            await asyncio.sleep(0.03)
        return (False, retries)

    async def _fast_calculator(
        self, spec: SubTaskSpec, *, session_id: str, path_label: str
    ) -> SubTaskOutcome:
        t0 = time.perf_counter()
        expr: str = spec.params["expr"]
        expected_dec = eval_math_expression(expr)
        if expected_dec is None:
            return SubTaskOutcome(
                kind="calculator_eval",
                goal=spec.raw_goal,
                passed=False,
                path_used=path_label,
                status="unsupported",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                blocked_reason=f"Cannot independently evaluate expression {expr!r}",
            )
        expected_str = format(expected_dec.normalize(), "f")
        if "." in expected_str:
            expected_str = expected_str.rstrip("0").rstrip(".")

        w32 = _win32_helpers()
        assert self.ipc.hello is not None
        mon = self.ipc.hello.monitor

        if self.ipc.hello.dry_run or w32 is None:
            ok, msg, tier = await self._audit_and_execute(
                TypeTextAction(text=f"{expr}="),
                foreground=ForegroundWindowInfo(hwnd=1, pid=1, process_name="CalculatorApp.exe", window_title="Calculator"),
                session_id=session_id,
            )
            return SubTaskOutcome(
                kind="calculator_eval",
                goal=spec.raw_goal,
                passed=ok,
                path_used=path_label,
                status="completed" if ok else "failed",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                readback=f"[dry-run] {expr} = {expected_str}",
                auth_tier=tier,
                blocked_reason="" if ok else msg,
                details={"expr": expr, "expected": expected_str},
            )

        def _find_calc_hwnd() -> int | None:
            wins = (
                w32["find_visible_windows"](process_name="CalculatorApp.exe")
                or w32["find_visible_windows"](title_substr="计算器")
                or w32["find_visible_windows"](title_substr="Calculator")
            )
            return wins[0] if wins else None

        hwnd = _find_calc_hwnd()
        launched_here = False
        proc = None
        if hwnd is None:
            proc = subprocess.Popen(["calc.exe"])
            launched_here = True
        try:
            if hwnd is None:
                deadline = time.perf_counter() + 6.0
                while time.perf_counter() < deadline:
                    if self.ipc.emergency_stop:
                        return SubTaskOutcome("calculator_eval", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason="EMERGENCY_STOP triggered during Calculator launch")
                    hwnd = _find_calc_hwnd()
                    if hwnd is not None:
                        break
                    await asyncio.sleep(0.025)

            if hwnd is None:
                return SubTaskOutcome(
                    kind="calculator_eval",
                    goal=spec.raw_goal,
                    passed=False,
                    path_used=path_label,
                    status="failed",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    blocked_reason="Calculator window did not appear",
                )

            await self._ensure_foreground(w32, hwnd, expected_proc="calculator", retries=4, settle_ms=140)
            if self.ipc.emergency_stop:
                return SubTaskOutcome("calculator_eval", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason="EMERGENCY_STOP triggered during Calculator focus")
            if launched_here:
                await asyncio.sleep(0.10)

            rc = w32["get_window_rect"](hwnd)
            assert rc is not None
            fg = w32["get_window_info"](hwnd)

            x1n, y1n = w32["physical_to_norm"](rc[0], rc[1], mon)
            x2n, y2n = w32["physical_to_norm"](rc[2], rc[3], mon)
            cx_n, cy_n = w32["physical_to_norm"](
                (rc[0] + rc[2]) // 2, rc[1] + int((rc[3] - rc[1]) * 0.65), mon
            )

            await self.ipc.set_overlay(
                OverlayState(
                    visible=True,
                    mode="control",
                    status_text=f"Fast-Path ({path_label}): Calculator {expr}",
                    annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Calculator", color="#00D4FF")],
                )
            )

            use_scientific = "(" in expr or ")" in expr
            op_map = {"*": "multiply", "+": "add", "-": "subtract", "/": "divide", ".": "decimal"}

            def _build_calc_key_actions(*, force_mode_switch: bool = False) -> list[Action]:
                acts: list[Action] = []
                # Avoid redundant Alt+1 animation on Standard mode (was swallowing first digit!)
                if use_scientific:
                    acts.append(HotkeyAction(keys=["alt", "2"]))
                elif force_mode_switch:
                    acts.append(HotkeyAction(keys=["alt", "1"]))
                acts.append(KeyPressAction(key="esc"))
                idx = 0
                n = len(expr)
                while idx < n:
                    ch = expr[idx]
                    if ch == "-" and (idx == 0 or expr[idx - 1] in "(+-*/"):
                        j = idx + 1
                        while j < n and (expr[j].isdigit() or expr[j] == "."):
                            c2 = expr[j]
                            acts.append(KeyPressAction(key=op_map[c2] if c2 in op_map else c2))
                            j += 1
                        acts.append(KeyPressAction(key="f9"))
                        idx = j
                        continue
                    if ch == "(":
                        acts.append(HotkeyAction(keys=["shift", "9"]))
                    elif ch == ")":
                        acts.append(HotkeyAction(keys=["shift", "0"]))
                    elif ch.isdigit():
                        acts.append(KeyPressAction(key=ch))
                    elif ch in op_map:
                        acts.append(KeyPressAction(key=op_map[ch]))
                    idx += 1
                acts.append(KeyPressAction(key="enter"))
                return acts

            result_val = ""
            uia_count = 0
            attempts = 0
            verified = False

            for attempt in range(1, 3):
                attempts = attempt
                w32["focus_window"](hwnd)
                ok, msg, tier = await self._audit_and_execute(
                    ClickAction(x=cx_n, y=cy_n), foreground=fg, session_id=session_id
                )
                if not ok:
                    return SubTaskOutcome(
                        kind="calculator_eval",
                        goal=spec.raw_goal,
                        passed=False,
                        path_used=path_label,
                        status="blocked",
                        duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                        auth_tier=tier,
                        blocked_reason=msg,
                    )
                if attempt > 1 or use_scientific:
                    await asyncio.sleep(0.08 if attempt == 1 else 0.16)

                for act in _build_calc_key_actions(force_mode_switch=(attempt > 1)):
                    ok, msg, tier = await self._audit_and_execute(act, foreground=fg, session_id=session_id)
                    if not ok:
                        return SubTaskOutcome(
                            kind="calculator_eval",
                            goal=spec.raw_goal,
                            passed=False,
                            path_used=path_label,
                            status="blocked",
                            duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                            auth_tier=tier,
                            blocked_reason=msg,
                        )
                    if isinstance(act, HotkeyAction) and act.keys in (["alt", "1"], ["alt", "2"]):
                        await asyncio.sleep(0.18)

                # Tight event-driven UIA poll (20ms intervals, max_elements=50; supports Win11 ApplicationFrameHost)
                prev_read = ""
                stable_hits = 0
                poll_end = time.perf_counter() + 0.65
                while time.perf_counter() < poll_end:
                    await asyncio.sleep(0.018)
                    uia_snap = await self.ipc.request_uia(max_elements=50)
                    uia_count = len(uia_snap.elements)
                    if uia_snap.foreground:
                        fg_proc_l = (uia_snap.foreground.process_name or "").lower()
                        fg_title_l = (uia_snap.foreground.window_title or "").lower()
                        is_calc_fg = (
                            "calculator" in fg_proc_l
                            or (
                                "applicationframehost" in fg_proc_l
                                and ("calculator" in fg_title_l or "计算器" in fg_title_l)
                            )
                        )
                        if not is_calc_fg:
                            w32["focus_window"](hwnd)
                            continue
                    cur_read = parse_calculator_display_number(uia_snap.elements)
                    if cur_read:
                        result_val = cur_read
                        if numbers_match_expected(cur_read, expected_dec):
                            verified = True
                            break
                        if cur_read == prev_read:
                            stable_hits += 1
                            if stable_hits >= 2:
                                break
                        else:
                            prev_read = cur_read
                            stable_hits = 0

                if not verified:
                    prev_clip = w32["read_clipboard_text"]()
                    w32["write_clipboard_text"]("")
                    await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "c"]))
                    await asyncio.sleep(0.06)
                    raw_clip = w32["read_clipboard_text"]()
                    if prev_clip:
                        w32["write_clipboard_text"](prev_clip)
                    parsed_clip, _ = parse_calculator_raw_text(raw_clip)
                    if parsed_clip is not None:
                        result_val = parsed_clip
                        if numbers_match_expected(parsed_clip, expected_dec):
                            verified = True

                if verified:
                    break
                logger.info("Calculator attempt %d mismatch (got=%r expected=%r); retrying once", attempt, result_val, expected_str)

            # Switch back to Standard mode cleanly if Scientific was used; keep warm window reusable
            if use_scientific:
                await self.ipc.execute_action(HotkeyAction(keys=["alt", "1"]))
                await asyncio.sleep(0.05)
            await self.ipc.clear_overlay()

            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            if verified:
                self.memory.record_success(
                    skill_key="calculator_eval",
                    app_name="CalculatorApp.exe",
                    intent_kind="calculator_eval",
                    goal=spec.raw_goal,
                    action_template=[{"kind": "calc_keys", "param": "expr"}],
                    latency_ms=ms,
                )
            return SubTaskOutcome(
                kind="calculator_eval",
                goal=spec.raw_goal,
                passed=verified,
                path_used=path_label,
                status="completed" if verified else "failed",
                duration_ms=ms,
                readback=f"{expr} = {result_val}" if result_val else "",
                details={
                    "expr": expr,
                    "expected": expected_str,
                    "result": result_val,
                    "exact_match": verified,
                    "attempts": attempts,
                    "warm_window": not launched_here,
                    "uia_elements_seen": uia_count,
                },
                blocked_reason=(
                    ""
                    if verified
                    else f"Calculator verification failed: expected {expected_str!r}, read back {result_val!r} after {attempts} attempt(s)"
                ),
            )
        finally:
            if proc is not None and proc.poll() is None:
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
                status="completed" if ok else "failed",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                readback=f"[dry-run] {content}",
                auth_tier=tier,
                blocked_reason="" if ok else msg,
            )

        temp_file = self.work_dir / f"_veripane_fast_note_{int(time.time()*1000)}.txt"
        temp_file.write_text("", encoding="utf-8")
        existing_np = set(w32["find_visible_windows"](process_name="Notepad.exe"))
        proc = subprocess.Popen(["notepad.exe", str(temp_file)])
        hwnd = None
        try:
            launch_t0 = time.perf_counter()
            deadline = launch_t0 + 5.0
            while time.perf_counter() < deadline:
                if self.ipc.emergency_stop:
                    return SubTaskOutcome("notepad_write", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason="EMERGENCY_STOP triggered during Notepad launch")
                by_title = w32["find_visible_windows"](title_substr=temp_file.stem)
                all_np = w32["find_visible_windows"](process_name="Notepad.exe")
                new_np = [h for h in all_np if h not in existing_np]
                # On Windows 11 Tabbed Notepad, when a prior window is still open (`existing_np`),
                # never hijack the old/closing tab before the new tab mounts `temp_file.stem`!
                if by_title:
                    hwnd = by_title[0]
                    break
                if new_np:
                    hwnd = new_np[0]
                    break
                if all_np and (not existing_np or (time.perf_counter() - launch_t0) >= 1.5):
                    hwnd = all_np[0]
                    break
                await asyncio.sleep(0.020)

            if hwnd is None:
                return SubTaskOutcome(
                    kind="notepad_write",
                    goal=spec.raw_goal,
                    passed=False,
                    path_used=path_label,
                    status="failed",
                    duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                    blocked_reason="Notepad window did not appear",
                )

            fg_ok, fg_attempts = await self._ensure_foreground(
                w32, hwnd, expected_proc="notepad.exe", retries=4, settle_ms=140
            )
            if self.ipc.emergency_stop:
                return SubTaskOutcome("notepad_write", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason="EMERGENCY_STOP triggered during Notepad focus")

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
                    status_text=f"Fast-Path ({path_label}): Notepad write & exact readback",
                    annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Notepad", color="#00D4FF")],
                )
            )

            gate_dec = self.gatekeeper.evaluate(action=TypeTextAction(text=content), foreground=fg, session_id=session_id)
            if gate_dec.verdict != GateVerdict.ALLOW:
                return SubTaskOutcome("notepad_write", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="blocked", auth_tier=gate_dec.tier.value, blocked_reason=gate_dec.reason)

            expected_norm = content.replace("\r\n", "\n")
            saved = ""
            attempts = 0
            prev_clip = w32["read_clipboard_text"]()
            try:
                for attempt in range(1, 3):
                    attempts = attempt
                    if self.ipc.emergency_stop:
                        return SubTaskOutcome("notepad_write", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason="EMERGENCY_STOP triggered during Notepad write")
                    if attempt > 1:
                        await self._ensure_foreground(w32, hwnd, expected_proc="notepad.exe", retries=3, settle_ms=140)
                    ok, msg, tier = await self._audit_and_execute(ClickAction(x=cx_n, y=cy_n), foreground=fg, session_id=session_id)
                    if not ok:
                        return SubTaskOutcome("notepad_write", spec.raw_goal, False, "aborted" if self.ipc.emergency_stop else path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="aborted" if self.ipc.emergency_stop else "blocked", auth_tier=tier, blocked_reason=msg)
                    if attempt > 1:
                        await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "a"]))
                        await asyncio.sleep(0.035)
                        await self.ipc.execute_action(KeyPressAction(key="backspace"))
                        await asyncio.sleep(0.025)

                    if attempt == 1 and w32["write_clipboard_text"](content):
                        res_paste = await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "v"]))
                        await asyncio.sleep(0.050)
                        if res_paste.blocked_by_emergency_stop:
                            return SubTaskOutcome("notepad_write", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason=res_paste.message)
                    else:
                        res_type = await self.ipc.execute_action(TypeTextAction(text=content))
                        await asyncio.sleep(0.045)
                        if res_type.blocked_by_emergency_stop:
                            return SubTaskOutcome("notepad_write", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", blocked_reason=res_type.message)

                    await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "s"]))
                    save_deadline = time.perf_counter() + 0.55
                    while time.perf_counter() < save_deadline:
                        if self.ipc.emergency_stop:
                            break
                        await asyncio.sleep(0.015)
                        try:
                            cur = temp_file.read_text(encoding="utf-8-sig").replace("\r\n", "\n")
                            if cur:
                                saved = cur
                                if saved == expected_norm:
                                    break
                        except Exception:
                            pass
                    if saved == expected_norm:
                        break
                    logger.info("Notepad attempt %d mismatch (got=%r); retrying once", attempt, saved)
            finally:
                # Restore user clipboard ONLY after Notepad paste+save has completely finished!
                if prev_clip:
                    w32["write_clipboard_text"](prev_clip)

            if not self.ipc.emergency_stop:
                await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "w"]))
            await self.ipc.clear_overlay()

            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            passed = (not self.ipc.emergency_stop) and (saved == expected_norm)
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
                path_used="aborted" if self.ipc.emergency_stop else path_label,
                status="aborted" if self.ipc.emergency_stop else ("completed" if passed else "failed"),
                duration_ms=ms,
                readback=saved,
                details={
                    "expected": expected_norm,
                    "saved": saved,
                    "exact_match": passed,
                    "attempts": attempts,
                    "focus_ok": fg_ok,
                    "focus_attempts": fg_attempts,
                },
                blocked_reason=(
                    "EMERGENCY_STOP active"
                    if self.ipc.emergency_stop
                    else ("" if passed else f"Saved content mismatch: expected {expected_norm!r}, got {saved!r}")
                ),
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
                status="blocked",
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
                status="completed",
                duration_ms=round((time.perf_counter() - t0) * 1000.0, 1),
                readback=f"[dry-run] Edge search '{query}'",
                auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            )

        edge_path = Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")
        if not edge_path.exists():
            return SubTaskOutcome("edge_search", spec.raw_goal, False, path_label, 0.0, status="failed", blocked_reason="msedge.exe not found")

        warm_profile = self.work_dir / "edge_fast_profile"
        warm_profile.mkdir(parents=True, exist_ok=True)

        def _launch_edge_window() -> tuple[subprocess.Popen, set[int]]:
            before = set(w32["find_visible_windows"](process_name="msedge.exe"))
            p = subprocess.Popen(
                [
                    str(edge_path),
                    f"--user-data-dir={warm_profile}",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-sync",
                    "--disable-features=msEdgeFRE,msImplicitSignIn",
                    "--new-window",
                    "--window-position=180,120",
                    "--window-size=1100,760",
                    "about:blank",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return (p, before)

        async def _wait_for_new_edge(before: set[int], timeout_s: float = 6.0) -> int | None:
            dl = time.perf_counter() + timeout_s
            while time.perf_counter() < dl:
                if self.ipc.emergency_stop:
                    return None
                all_e = w32["find_visible_windows"](process_name="msedge.exe")
                new_e = [h for h in all_e if h not in before]
                if new_e:
                    return new_e[0]
                blank_e = w32["find_visible_windows"](title_substr="about:blank", process_name="msedge.exe")
                if blank_e:
                    return blank_e[0]
                await asyncio.sleep(0.020)
            return None

        proc: subprocess.Popen | None = None
        hwnd: int | None = None
        reused_warm = False
        launch_attempts = 0
        nav_attempts = 0
        focus_recoveries = 0
        initial_title = "about:blank"
        final_title = ""
        navigated = False

        try:
            # Reuse our own dedicated isolated warm Edge window if still alive & visible (skips ~600ms launch+settle!)
            if self._warm_edge_hwnd is not None and w32["is_window_alive"](self._warm_edge_hwnd):
                warm_info = w32["get_window_info"](self._warm_edge_hwnd)
                warm_rc = w32["get_window_rect"](self._warm_edge_hwnd)
                if (
                    warm_info is not None
                    and "msedge" in (warm_info.process_name or "").lower()
                    and warm_rc is not None
                    and (warm_rc[2] - warm_rc[0]) >= 200
                    and (warm_rc[3] - warm_rc[1]) >= 150
                ):
                    hwnd = self._warm_edge_hwnd
                    reused_warm = True
                else:
                    self._warm_edge_hwnd = None

            if hwnd is None:
                for launch_try in range(1, 3):
                    launch_attempts = launch_try
                    if self.ipc.emergency_stop:
                        return SubTaskOutcome("edge_search", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", auth_tier=AuthTier.TIER_1_SESSION_GRANT.value, blocked_reason="EMERGENCY_STOP triggered before Edge launch")
                    proc, before_hwnds = _launch_edge_window()
                    hwnd = await _wait_for_new_edge(before_hwnds, timeout_s=6.0)
                    if hwnd is not None:
                        self._warm_edge_hwnd = hwnd
                        break
                    logger.warning("Edge launch attempt %d did not surface a window; retrying", launch_try)

            if hwnd is None:
                return SubTaskOutcome(
                    "edge_search",
                    spec.raw_goal,
                    False,
                    "aborted" if self.ipc.emergency_stop else path_label,
                    round((time.perf_counter() - t0) * 1000.0, 1),
                    status="aborted" if self.ipc.emergency_stop else "failed",
                    auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                    blocked_reason="EMERGENCY_STOP active" if self.ipc.emergency_stop else "Edge window did not appear after 2 launch attempts",
                )

            fg_ok, fg_tries = await self._ensure_foreground(
                w32, hwnd, expected_proc="msedge.exe", retries=5, settle_ms=180
            )
            if fg_tries > 1:
                focus_recoveries += 1
            if self.ipc.emergency_stop:
                return SubTaskOutcome("edge_search", spec.raw_goal, False, "aborted", round((time.perf_counter() - t0) * 1000.0, 1), status="aborted", auth_tier=AuthTier.TIER_1_SESSION_GRANT.value, blocked_reason="EMERGENCY_STOP triggered during Edge focus")
            # Cold Chromium renderer needs ~160ms omnibox settle; warm window is already live!
            if not reused_warm:
                await asyncio.sleep(0.16)

            rc = w32["get_window_rect"](hwnd)
            assert rc is not None
            fg = w32["get_window_info"](hwnd)
            initial_title = fg.window_title if fg else "about:blank"
            # If repeating the exact same query on the warm window, open a fresh tab and wait until the title flips
            # (fixes 11s timeout when Ctrl+T took >60ms so initial_title stayed equal to the previous search title).
            if reused_warm and is_edge_search_verified("", initial_title, query):
                prev_same = initial_title
                await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "t"]))
                tab_dl = time.perf_counter() + 0.45
                while time.perf_counter() < tab_dl:
                    await asyncio.sleep(0.035)
                    fg_t = w32["get_window_info"](hwnd)
                    cur_t = fg_t.window_title if fg_t else ""
                    if cur_t and cur_t != prev_same:
                        initial_title = cur_t
                        break
                else:
                    initial_title = ""

            x1n, y1n = w32["physical_to_norm"](rc[0], rc[1], mon)
            x2n, y2n = w32["physical_to_norm"](rc[2], rc[3], mon)
            cx_n, cy_n = w32["physical_to_norm"]((rc[0] + rc[2]) // 2, (rc[1] + rc[3]) // 2, mon)
            addr_x_n, addr_y_n = w32["physical_to_norm"](
                rc[0] + int((rc[2] - rc[0]) * 0.42), rc[1] + 54, mon
            )

            await self.ipc.set_overlay(
                OverlayState(
                    visible=True,
                    mode="control",
                    status_text=f"Fast-Path ({path_label}): Edge search '{query}'",
                    annotations=[OverlayAnnotation(kind="box", box_norm=(x1n, y1n, x2n, y2n), label="Edge (Authorized)", color="#00D4FF")],
                )
            )

            for attempt in range(1, 3):
                nav_attempts = attempt
                if self.ipc.emergency_stop:
                    break
                if attempt > 1 or not fg_ok:
                    fg_ok, tries2 = await self._ensure_foreground(
                        w32, hwnd, expected_proc="msedge.exe", retries=5, settle_ms=180
                    )
                    if tries2 > 1 or attempt > 1:
                        focus_recoveries += 1

                # Cold window or retry: click to anchor focus; warm focused window jumps straight to Ctrl+L!
                if not reused_warm or attempt > 1 or not fg_ok:
                    click_pt = (cx_n, cy_n) if attempt == 1 else (addr_x_n, addr_y_n)
                    ok_c, msg_c, tier_c = await self._audit_and_execute(
                        ClickAction(x=click_pt[0], y=click_pt[1]), foreground=fg, session_id=session_id
                    )
                    if not ok_c:
                        return SubTaskOutcome("edge_search", spec.raw_goal, False, "aborted" if self.ipc.emergency_stop else path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="aborted" if self.ipc.emergency_stop else "blocked", auth_tier=tier_c, blocked_reason=msg_c)

                if attempt > 1:
                    await self.ipc.execute_action(KeyPressAction(key="esc"))
                    await asyncio.sleep(0.03)

                ok_l, msg_l, tier_l = await self._audit_and_execute(
                    HotkeyAction(keys=["ctrl", "l"]), foreground=fg, session_id=session_id
                )
                if not ok_l:
                    return SubTaskOutcome("edge_search", spec.raw_goal, False, "aborted" if self.ipc.emergency_stop else path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="aborted" if self.ipc.emergency_stop else "blocked", auth_tier=tier_l, blocked_reason=msg_l)
                await asyncio.sleep(0.035 if (reused_warm and attempt == 1) else (0.05 if attempt == 1 else 0.07))

                prev_clip = w32["read_clipboard_text"]()
                if w32["write_clipboard_text"](query):
                    res_v = await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "v"]))
                    await asyncio.sleep(0.04 if (reused_warm and attempt == 1) else (0.055 if attempt == 1 else 0.07))
                    if res_v.blocked_by_emergency_stop:
                        if prev_clip:
                            w32["write_clipboard_text"](prev_clip)
                        break
                else:
                    res_t = await self.ipc.execute_action(TypeTextAction(text=query))
                    if res_t.blocked_by_emergency_stop:
                        break

                ok_e, msg_e, tier_e = await self._audit_and_execute(
                    KeyPressAction(key="enter"), foreground=fg, session_id=session_id
                )
                if prev_clip:
                    w32["write_clipboard_text"](prev_clip)
                if not ok_e:
                    return SubTaskOutcome("edge_search", spec.raw_goal, False, "aborted" if self.ipc.emergency_stop else path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="aborted" if self.ipc.emergency_stop else "blocked", auth_tier=tier_e, blocked_reason=msg_e)

                nav_timeout = 4.5 if attempt == 1 else 6.0
                nav_deadline = time.perf_counter() + nav_timeout
                while time.perf_counter() < nav_deadline:
                    if self.ipc.emergency_stop:
                        break
                    cur = w32["get_window_info"](hwnd)
                    if cur is not None:
                        final_title = cur.window_title
                        if is_edge_search_verified(initial_title, final_title, query):
                            navigated = True
                            break
                    await asyncio.sleep(0.025)

                if navigated or self.ipc.emergency_stop:
                    break
                logger.warning(
                    "Edge search attempt %d timed out (title=%r); recovering focus & retrying",
                    attempt,
                    final_title,
                )

            await self.ipc.clear_overlay()
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            passed = navigated and not self.ipc.emergency_stop
            if passed:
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
                passed=passed,
                path_used="aborted" if self.ipc.emergency_stop else path_label,
                status="aborted" if self.ipc.emergency_stop else ("completed" if passed else "failed"),
                duration_ms=ms,
                readback=final_title,
                auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                details={
                    "query": query,
                    "initial_title": initial_title,
                    "final_title": final_title,
                    "launch_attempts": launch_attempts,
                    "nav_attempts": nav_attempts,
                    "focus_recoveries": focus_recoveries,
                    "warm_window": reused_warm,
                },
                blocked_reason=(
                    "EMERGENCY_STOP active"
                    if self.ipc.emergency_stop
                    else ("" if passed else f"Search navigation not verified after {nav_attempts} attempt(s) (title={final_title!r})")
                ),
            )
        finally:
            # Keep our isolated warm Edge window alive for fast subsequent searches when healthy;
            # close & clear it if navigation failed, E-Stop fired, or it became invalid.
            if not (navigated and not self.ipc.emergency_stop) and hwnd is not None and w32 is not None:
                try:
                    w32["post_close_window"](hwnd)
                    close_dl = time.perf_counter() + 0.12
                    while time.perf_counter() < close_dl and w32["is_window_alive"](hwnd):
                        await asyncio.sleep(0.015)
                except Exception:
                    pass
                if self._warm_edge_hwnd == hwnd:
                    self._warm_edge_hwnd = None
            if proc is not None and proc.poll() is None:
                try:
                    proc.wait(timeout=0.02)
                except Exception:
                    pass

    async def _run_vision_subtask(
        self, spec: SubTaskSpec, *, session_id: str, mode: str
    ) -> SubTaskOutcome:
        t0 = time.perf_counter()
        cfg = self.config.model_copy(deep=True)
        cfg.agent.mode = "guide" if mode == "guide" else "control"
        # Item #04: Always reset adapter per-task state cleanly
        self.model.reset_task_state()
        pipeline = VeriPanePipeline(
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
            status=res.status if not res.completed else "completed",
            duration_ms=ms,
            readback=res.readback_value or (res.summary if res.completed else ""),
            blocked_reason="" if res.completed else res.summary,
            details={"steps": len(res.steps), "stopped_by_emergency": res.stopped_by_emergency, **extra},
        )
