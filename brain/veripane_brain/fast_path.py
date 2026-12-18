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


@dataclass
class SubTaskSpec:
    kind: str  # "notepad_write" | "edge_search" | "calculator_eval" | "unseen_visual" | "unsupported"
    raw_goal: str
    params: dict = field(default_factory=dict)


@dataclass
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


@dataclass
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


# ---- Quote-aware decomposition (Fixes #06, #07, #24) ----

_QUOTE_SPAN_RX = re.compile(r"「[^」]*」|『[^』]*』|\"[^\"]*\"|'[^']*'")


def _mask_quotes(text: str) -> tuple[str, dict[str, str]]:
    spans: dict[str, str] = {}

    def _repl(m: re.Match[str]) -> str:
        key = f"__Q{len(spans)}__"
        spans[key] = m.group(0)
        return key

    masked = _QUOTE_SPAN_RX.sub(_repl, text)
    return (masked, spans)


def _unmask_quotes(text: str, spans: dict[str, str]) -> str:
    out = text
    for k, v in spans.items():
        out = out.replace(k, v)
    return out


def _strip_outer_quotes(s: str) -> str:
    s = s.strip()
    pairs = [("「", "」"), ("『", "』"), ('"', '"'), ("'", "'")]
    for lo, hi in pairs:
        if len(s) >= 2 and s.startswith(lo) and s.endswith(hi):
            return s[1:-1]
    return s


def extract_math_expression(clause: str) -> str | None:
    """Extracts a complete arithmetic expression (preserving leading minus, parentheses, decimals).

    Returns None when no valid arithmetic expression exists (NEVER substitutes a fake default!).
    """
    normalized = clause.replace("×", "*").replace("÷", "/").replace("−", "-").replace("–", "-")
    # Reject explicit unsupported math functions (sqrt / sin / log / etc.) instead of silently truncating
    if re.search(r"平方根|开方|sqrt|sin|cos|tan|log|\^", normalized, re.IGNORECASE):
        return None

    # Find longest contiguous arithmetic expression containing at least one operator
    candidates = re.findall(r"(?<!\d)-?\s*(?:\(?\s*-?\d+(?:\.\d+)?\s*\)?(?:\s*[\+\-\*\/]\s*\(?\s*-?\d+(?:\.\d+)?\s*\)?)+)", normalized)
    if not candidates:
        return None
    expr = max(candidates, key=len)
    expr = re.sub(r"\s+", "", expr)
    # Validate balanced parentheses & safe AST
    if eval_math_expression(expr) is None:
        return None
    return expr


def eval_math_expression(expr: str) -> Decimal | None:
    """Safely evaluates an arithmetic expression with exact Decimal math via AST."""
    if not expr or not re.fullmatch(r"[0-9\.\+\-\*\/\(\)]+", expr):
        return None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return None

    def _eval(node: ast.AST) -> Decimal:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return Decimal(str(node.value))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = _eval(node.operand)
            return -v if isinstance(node.op, ast.USub) else v
        if isinstance(node, ast.BinOp):
            left = _eval(node.left)
            right = _eval(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                if right == 0:
                    raise ZeroDivisionError("division by zero")
                return left / right
        raise ValueError("Unsupported AST node")

    try:
        return _eval(tree)
    except Exception:
        return None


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


def parse_calculator_raw_text(raw_text: str) -> tuple[str | None, str]:
    """Parses a Calculator display string strictly, preserving minus & scientific notation and rejecting error states."""
    raw = (raw_text or "").strip()
    if not raw:
        return (None, "")

    low = raw.lower()
    if any(err in low for err in _CALC_ERROR_PATTERNS):
        return (None, raw)

    # Strip "Display is " / "显示为 " prefix
    cleaned = re.sub(r"^(?:display\s+is|显示为|结果是)\s*", "", raw, flags=re.IGNORECASE).strip()
    # Normalize Unicode minus signs to ASCII '-'
    cleaned = cleaned.replace("\u2212", "-").replace("−", "-").replace("–", "-")
    # Strip narrow NBSP / NBSP / space thousands separators between digits (e.g. "1\u202f234")
    cleaned = re.sub(r"(?<=\d)[\u202f\u00a0\s](?=\d{3}(?:\b|[^\d]))", "", cleaned)

    # Detect locale decimal comma vs thousands grouping comma:
    # Thousands grouping: -?1,234 or 1,234,567.89 -> remove commas
    if "," in cleaned:
        if re.fullmatch(r"-?\d{1,3}(?:,\d{3})+(?:\.\d+)?(?:[eE][+-]?\d+)?", cleaned):
            cleaned = cleaned.replace(",", "")
        elif re.fullmatch(r"-?\d+,\d+", cleaned):
            # Ambiguous European decimal comma (e.g. "1,5") -> refuse silent corruption into "15"!
            return (None, raw)
        else:
            return (None, raw)

    if re.fullmatch(r"-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?", cleaned):
        return (cleaned, raw)

    # Fallback: extract only if there is a clean single numeric token with no error text
    m = re.search(r"(?<![A-Za-z0-9_])(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![A-Za-z0-9_])", cleaned)
    if m and cleaned.strip() == m.group(1):
        return (m.group(1), raw)
    return (None, raw)


def parse_calculator_display_number(uia_elements: list[UiaElementInfo]) -> str:
    """Extracts validated numeric result from Windows 11 Calculator UIA tree."""
    for el in uia_elements:
        if (
            el.automation_id == "CalculatorResults"
            or "display is" in (el.name or "").lower()
            or "显示为" in (el.name or "")
        ):
            num, _ = parse_calculator_raw_text(el.name or "")
            if num is not None:
                return num
            return ""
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


def is_edge_search_verified(initial_title: str, final_title: str, query: str) -> bool:
    """Requires genuine search navigation (excludes blank, generic Edge title, and error pages)."""
    fin = (final_title or "").strip()
    if not fin or fin == (initial_title or "").strip():
        return False
    low = fin.lower()
    # Reject generic empty browser title like "Microsoft Edge" or "个人 - Microsoft Edge"
    stripped_brand = re.sub(r"(?:个人\s*-\s*)?microsoft\u200b?\s*edge", "", low).strip(" -|")
    if not stripped_brand:
        return False
    if any(err in low for err in _EDGE_ERROR_OR_BLANK_TITLES):
        return False

    query_tokens = [t.lower() for t in re.split(r"[\s\+\-_,，]+", query.strip()) if len(t) >= 2]
    has_query_match = any(tok in low for tok in query_tokens) if query_tokens else (query.strip().lower() in low)
    has_search_marker = any(m in low for m in ("bing.com/search", "google.com/search", "- 搜索", "- search", "百度"))
    return has_query_match and (has_search_marker or len(stripped_brand) >= len(query.strip()))


def decompose_cross_app_goal(sentence: str) -> list[SubTaskSpec]:
    """Quote-safe single-sentence cross-app task decomposer (Fixes #06, #07)."""
    text = (sentence or "").strip()
    if not text:
        return []

    masked, spans = _mask_quotes(text)

    # Split ONLY on separators outside quoted spans!
    clauses_masked = [
        c.strip()
        for c in re.split(
            r"[；;。\n]|(?:，|,)\s*(?=再|然后|接着|并|用|打开|在|and\s+then|then\s+)",
            masked,
        )
        if c.strip()
    ]
    if len(clauses_masked) == 1:
        parts = [p.strip() for p in re.split(r"[，,]", masked) if p.strip()]
        app_hits = sum(
            1
            for p in parts
            if re.search(r"记事本|notepad|edge|浏览器|搜|计算器|calc|画图|mspaint|paint", p, re.IGNORECASE)
        )
        if app_hits >= 2:
            clauses_masked = parts

    specs: list[SubTaskSpec] = []
    for mc in clauses_masked:
        full_clause = _unmask_quotes(mc, spans)
        low_unquoted = mc.lower()

        # Check outer (unquoted!) app keywords in explicit priority:
        # 1. Edge browser search (outer intent mentions Edge/浏览器 + search verb)
        if any(k in low_unquoted for k in ("edge", "浏览器", "bing")) and any(
            k in low_unquoted for k in ("搜", "search", "查")
        ):
            qm = re.search(r"(__Q\d+__)", mc)
            if qm:
                query = _strip_outer_quotes(spans[qm.group(1)])
            else:
                m2 = re.search(
                    r"(?:搜索|搜|search(?:\s+for)?)\s*(.+?)(?:并读回|并关闭|$)",
                    full_clause,
                    re.IGNORECASE,
                )
                query = _strip_outer_quotes(m2.group(1).strip(" ，,。.")) if m2 else ""
            if query:
                specs.append(SubTaskSpec(kind="edge_search", raw_goal=full_clause, params={"query": query}))
            else:
                specs.append(SubTaskSpec(kind="unsupported", raw_goal=full_clause, params={"reason": "Missing search query"}))
            continue

        # 2. Notepad write & readback (outer intent mentions 记事本/notepad)
        if any(k in low_unquoted for k in ("记事本", "notepad")):
            qm = re.search(r"(__Q\d+__)", mc)
            if qm:
                content = _strip_outer_quotes(spans[qm.group(1)])
            else:
                m2 = re.search(
                    r"(?:写入并读回|写入|写|输入|打字|type|write)\s*(?:入|一段)?\s*(.+?)(?:并读回|并保存|$)",
                    full_clause,
                    re.IGNORECASE,
                )
                content = _strip_outer_quotes(m2.group(1).strip(" ，,。.")) if m2 else ""
            if content:
                specs.append(SubTaskSpec(kind="notepad_write", raw_goal=full_clause, params={"text": content}))
            else:
                specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 3. Calculator arithmetic (outer intent mentions 计算器/calc OR explicit arithmetic verb)
        if any(k in low_unquoted for k in ("计算器", "calculator", "calc")) or re.search(
            r"(?:算|计算)\s*-?\(?\d", full_clause
        ):
            expr = extract_math_expression(full_clause)
            if expr is not None:
                specs.append(SubTaskSpec(kind="calculator_eval", raw_goal=full_clause, params={"expr": expr}))
            else:
                specs.append(
                    SubTaskSpec(
                        kind="unsupported",
                        raw_goal=full_clause,
                        params={
                            "reason": (
                                f"No supported arithmetic expression found in {full_clause!r} "
                                f"(refusing to substitute a default expression)"
                            )
                        },
                    )
                )
            continue

        # 4. Any other app or read-only inspection -> Vision + UIA pipeline
        specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))

    return specs


def _win32_helpers():
    """Imports pure-ctypes Win32 window & clipboard helpers from core_py when running on Windows."""
    try:
        from veripane_core_py.dpi import physical_to_norm
        from veripane_core_py.uia import (
            find_visible_windows,
            focus_window,
            get_foreground_window_info,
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
            "get_foreground_window_info": get_foreground_window_info,
            "get_window_info": get_window_info,
            "get_window_rect": get_window_rect,
            "is_window_alive": is_window_alive,
            "read_clipboard_text": read_clipboard_text,
            "write_clipboard_text": write_clipboard_text,
        }
    except Exception:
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
                    hwnd = _find_calc_hwnd()
                    if hwnd is not None:
                        break
                    await asyncio.sleep(0.03)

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

            w32["focus_window"](hwnd)
            # Event-driven foreground check instead of flat 320ms sleep
            fg_deadline = time.perf_counter() + (0.35 if launched_here else 0.15)
            while time.perf_counter() < fg_deadline:
                cur_fg = w32["get_window_info"](hwnd)
                if cur_fg is not None:
                    break
                await asyncio.sleep(0.02)
            if launched_here:
                await asyncio.sleep(0.12)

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

                # Tight event-driven UIA poll (35ms intervals, max_elements=50 instead of 140)
                prev_read = ""
                stable_hits = 0
                poll_end = time.perf_counter() + 0.65
                while time.perf_counter() < poll_end:
                    await asyncio.sleep(0.035)
                    uia_snap = await self.ipc.request_uia(max_elements=50)
                    uia_count = len(uia_snap.elements)
                    if uia_snap.foreground and "calculator" not in uia_snap.foreground.process_name.lower():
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
        proc = subprocess.Popen(["notepad.exe", str(temp_file)])
        hwnd = None
        try:
            deadline = time.perf_counter() + 5.0
            while time.perf_counter() < deadline:
                wins = (
                    w32["find_visible_windows"](title_substr=temp_file.stem)
                    or w32["find_visible_windows"](process_name="Notepad.exe")
                )
                if wins:
                    hwnd = wins[0]
                    break
                await asyncio.sleep(0.025)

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

            w32["focus_window"](hwnd)
            await asyncio.sleep(0.09)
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

            ok, msg, tier = await self._audit_and_execute(ClickAction(x=cx_n, y=cy_n), foreground=fg, session_id=session_id)
            if not ok:
                return SubTaskOutcome("notepad_write", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="blocked", auth_tier=tier, blocked_reason=msg)

            gate_dec = self.gatekeeper.evaluate(action=TypeTextAction(text=content), foreground=fg, session_id=session_id)
            if gate_dec.verdict != GateVerdict.ALLOW:
                return SubTaskOutcome("notepad_write", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="blocked", auth_tier=gate_dec.tier.value, blocked_reason=gate_dec.reason)

            prev_clip = w32["read_clipboard_text"]()
            if w32["write_clipboard_text"](content):
                await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "v"]))
                await asyncio.sleep(0.04)
                if prev_clip:
                    w32["write_clipboard_text"](prev_clip)
            else:
                await self.ipc.execute_action(TypeTextAction(text=content))

            await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "s"]))
            expected_norm = content.replace("\r\n", "\n")
            saved = ""
            save_deadline = time.perf_counter() + 0.60
            while time.perf_counter() < save_deadline:
                await asyncio.sleep(0.025)
                try:
                    cur = temp_file.read_text(encoding="utf-8-sig").replace("\r\n", "\n")
                    if cur:
                        saved = cur
                        if saved == expected_norm:
                            break
                except Exception:
                    pass
            await self.ipc.execute_action(HotkeyAction(keys=["ctrl", "w"]))
            await self.ipc.clear_overlay()

            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            # Item #17: Strict exact equality (not loose substring!)
            passed = saved == expected_norm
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
                status="completed" if passed else "failed",
                duration_ms=ms,
                readback=saved,
                details={"expected": expected_norm, "saved": saved, "exact_match": passed},
                blocked_reason="" if passed else f"Saved content mismatch: expected {expected_norm!r}, got {saved!r}",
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

        profile_dir = tempfile.mkdtemp(prefix="veripane_edge_fast_")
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
                return SubTaskOutcome("edge_search", spec.raw_goal, False, path_label, round((time.perf_counter() - t0) * 1000.0, 1), status="failed", blocked_reason="Edge window did not appear")

            w32["focus_window"](hwnd)
            await asyncio.sleep(0.28)
            rc = w32["get_window_rect"](hwnd)
            assert rc is not None
            fg = w32["get_window_info"](hwnd)
            initial_title = fg.window_title if fg else "about:blank"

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
            nav_deadline = time.perf_counter() + 7.0
            while time.perf_counter() < nav_deadline:
                cur = w32["get_window_info"](hwnd)
                if cur is not None:
                    final_title = cur.window_title
                    # Item #10: Strict search-result verification (no generic/error titles!)
                    if is_edge_search_verified(initial_title, final_title, query):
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
                status="completed" if navigated else "failed",
                duration_ms=ms,
                readback=final_title,
                auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                details={"query": query, "initial_title": initial_title, "final_title": final_title},
                blocked_reason="" if navigated else f"Search navigation not verified (title={final_title!r})",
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
