from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from veripane_brain.config import BrainConfig
from veripane_brain.gatekeeper import GateDecision, GateVerdict, PreActionGatekeeper
from veripane_brain.grounding import (
    compute_zoom_roi,
    remap_crop_point_to_screen,
    snap_action_with_uia,
)
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.models.base import PlannedStep, VisionModelAdapter
from veripane_brain.protocol import (
    Action,
    ClickAction,
    DragAction,
    MoveAction,
    OverlayAnnotation,
    OverlayCountdown,
    OverlayState,
    ScrollAction,
)
from veripane_brain.verifier import ActionExpectation, PostActionVerifier

logger = logging.getLogger(__name__)

# Async confirmation callback: given a GateDecision, returns True to approve or False to cancel.
ConfirmationCallback = Callable[[GateDecision], Awaitable[bool]]


@dataclass(slots=True)
class StepRecord:
    step_index: int
    frame_id: int
    thought: str
    confidence: float
    executed_actions: list[str] = field(default_factory=list)
    gate_verdict: str = "allow"
    snapped_via_uia: bool = False
    refined_via_crop: bool = False


@dataclass(slots=True)
class RunResult:
    completed: bool
    stopped_by_emergency: bool
    blocked_by_safety: bool
    summary: str
    status: str = "completed"  # "completed" | "unsupported" | "needs_model" | "failed" | "blocked" | "emergency_stop"
    readback_value: str = ""
    steps: list[StepRecord] = field(default_factory=list)


class VeriPanePipeline:
    """Asynchronous VeriPane control/guide pipeline.

    Breaks turn-based RPA bottlenecks by decoupling:
      - Rust Core incremental DXGI capture stream -> `LatestFrameSlot` (drop-oldest)
      - Rust Core high-priority hardware kill-switch -> instant `emergency_stop_event`
      - Python VLM planning + UIA hybrid snapping + Stage-2 high-res ROI crop refinement
      - Deterministic Pre-Action Gatekeeper + click-through Overlay feedback & countdown bar
    """

    def __init__(
        self,
        *,
        config: BrainConfig,
        ipc: CoreIpcClient,
        model: VisionModelAdapter,
        gatekeeper: PreActionGatekeeper | None = None,
        confirm_callback: ConfirmationCallback | None = None,
    ) -> None:
        self.config = config
        self.ipc = ipc
        self.model = model
        self.gatekeeper = gatekeeper or PreActionGatekeeper(config.safety)
        self._confirm_callback = confirm_callback

    async def run(self, goal: str, *, session_id: str = "") -> RunResult:
        self.model.reset_task_state()
        history: list[str] = []
        records: list[StepRecord] = []
        last_frame_id = 0

        if self.ipc.emergency_stop:
            return RunResult(
                completed=False,
                stopped_by_emergency=True,
                blocked_by_safety=False,
                summary="Cannot start: hardware EMERGENCY_STOP is already active",
                steps=records,
            )

        # Request an initial frame immediately in case the desktop is currently static
        await self.ipc.request_frame()

        for step_idx in range(1, self.config.agent.max_steps + 1):
            if self.ipc.emergency_stop:
                await self._show_paused_overlay("EMERGENCY STOP triggered — control returned to user")
                return RunResult(
                    completed=False,
                    stopped_by_emergency=True,
                    blocked_by_safety=False,
                    summary="Aborted immediately by hardware EMERGENCY_STOP",
                    steps=records,
                )

            frame = await self.ipc.frames.wait_next(timeout=3.0, min_frame_id=last_frame_id)
            if frame is None:
                # Desktop remained static; explicitly pull latest frame
                await self.ipc.request_frame()
                frame = await self.ipc.frames.wait_next(timeout=3.0, min_frame_id=0)
                if frame is None:
                    return RunResult(
                        completed=False,
                        stopped_by_emergency=self.ipc.emergency_stop,
                        blocked_by_safety=False,
                        summary="Timed out waiting for screen frame from veripane-core",
                        steps=records,
                    )
            last_frame_id = frame.frame_id

            uia_snap = await self.ipc.request_uia(max_elements=140)

            step: PlannedStep = await self.model.plan_step(
                goal=goal,
                mode=self.config.agent.mode,
                image_base64=frame.image_base64,
                mime_type=frame.mime_type,
                foreground=uia_snap.foreground,
                uia_elements=uia_snap.elements,
                history=history,
            )

            # Check emergency stop again right after model latency
            if self.ipc.emergency_stop:
                await self._show_paused_overlay("EMERGENCY STOP triggered during reasoning")
                return RunResult(
                    completed=False,
                    stopped_by_emergency=True,
                    blocked_by_safety=False,
                    summary="Aborted immediately by hardware EMERGENCY_STOP",
                    steps=records,
                )

            # Layer 3: Prompt-injection shield
            inj = self.gatekeeper.inspect_prompt_injection(
                goal=goal,
                thought=step.thought,
                uia_elements=uia_snap.elements,
            )
            if inj is not None and inj.verdict == GateVerdict.DENY:
                await self._show_paused_overlay(f"Blocked: {inj.reason}")
                records.append(
                    StepRecord(
                        step_index=step_idx,
                        frame_id=frame.frame_id,
                        thought=step.thought,
                        confidence=step.confidence,
                        gate_verdict=inj.verdict.value,
                    )
                )
                return RunResult(
                    completed=False,
                    stopped_by_emergency=False,
                    blocked_by_safety=True,
                    summary=inj.reason,
                    steps=records,
                )

            if step.status in ("unsupported", "needs_model", "failed", "blocked"):
                await self.ipc.clear_overlay()
                records.append(
                    StepRecord(
                        step_index=step_idx,
                        frame_id=frame.frame_id,
                        thought=step.thought,
                        confidence=step.confidence,
                        gate_verdict=step.status,
                    )
                )
                return RunResult(
                    completed=False,
                    stopped_by_emergency=False,
                    blocked_by_safety=(step.status == "blocked"),
                    status=step.status,
                    summary=step.done_summary or step.thought or f"Task {step.status}",
                    readback_value=step.readback_value,
                    steps=records,
                )

            if step.done:
                await self.ipc.clear_overlay()
                records.append(
                    StepRecord(
                        step_index=step_idx,
                        frame_id=frame.frame_id,
                        thought=step.thought,
                        confidence=step.confidence,
                    )
                )
                return RunResult(
                    completed=True,
                    stopped_by_emergency=False,
                    blocked_by_safety=False,
                    status="completed",
                    summary=step.done_summary or step.thought or "Goal achieved",
                    readback_value=step.readback_value,
                    steps=records,
                )

            # GUIDE MODE: Never execute input — only draw circles/boxes & instructions on Overlay!
            if self.config.agent.mode == "guide":
                annotations = list(step.annotations)
                if not annotations:
                    annotations = _annotations_from_actions(step.actions, step.target_text, "#34C759")
                await self.ipc.set_overlay(
                    OverlayState(
                        visible=True,
                        mode="guide",
                        status_text=step.thought[:120] or "Guide Mode",
                        annotations=annotations,
                    )
                )
                records.append(
                    StepRecord(
                        step_index=step_idx,
                        frame_id=frame.frame_id,
                        thought=step.thought,
                        confidence=step.confidence,
                    )
                )
                history.append(f"[guide] {step.thought}")
                # Wait for the human to act and trigger a new dirty screen frame
                await asyncio.sleep(self.config.agent.step_cooldown_ms / 1000.0)
                continue

            # CONTROL MODE: Refine coordinates, audit with Gatekeeper, display Overlay, execute
            rec = StepRecord(
                step_index=step_idx,
                frame_id=frame.frame_id,
                thought=step.thought,
                confidence=step.confidence,
            )

            for raw_action in step.actions:
                if self.ipc.emergency_stop:
                    await self._show_paused_overlay("EMERGENCY STOP triggered")
                    records.append(rec)
                    return RunResult(
                        completed=False,
                        stopped_by_emergency=True,
                        blocked_by_safety=False,
                        summary="Aborted by hardware EMERGENCY_STOP",
                        steps=records,
                    )

                action: Action = raw_action
                refined = False

                # Stage-2 Dual-Stream High-Res Crop Refinement when visual confidence is low
                if (
                    self.config.agent.enable_crop_refinement
                    and step.confidence < self.config.agent.low_confidence_threshold
                    and isinstance(action, (ClickAction, MoveAction))
                ):
                    roi_box = step.zoom_box_norm or compute_zoom_roi(
                        action.x, action.y, self.config.agent.crop_radius_norm
                    )
                    crop_res = await self.ipc.request_crop(roi_box)
                    crop_ref = await self.model.refine_on_crop(
                        goal=goal,
                        target_description=step.target_text or step.thought or goal,
                        crop_image_base64=crop_res.image_base64,
                        mime_type=crop_res.mime_type,
                    )
                    new_x, new_y = remap_crop_point_to_screen(crop_ref.x, crop_ref.y, roi_box)
                    action = action.model_copy(update={"x": new_x, "y": new_y})
                    refined = True
                    rec.refined_via_crop = True

                # Hybrid Vision + Windows UIA BoundingRectangle Snapping
                matched_uia = None
                if self.config.agent.enable_uia_snapping:
                    grounded = snap_action_with_uia(
                        action, uia_snap.elements, target_text=step.target_text
                    )
                    action = grounded.action
                    matched_uia = grounded.matched_uia
                    if grounded.snapped_via_uia:
                        rec.snapped_via_uia = True

                # Layer 2 & 4-Tier Authorization: Pre-Action Gatekeeper Audit
                decision = self.gatekeeper.evaluate(
                    action=action,
                    foreground=uia_snap.foreground,
                    matched_uia=matched_uia,
                    target_text=step.target_text,
                    session_id=session_id,
                    screen_uia=uia_snap.elements,
                )
                rec.gate_verdict = f"{decision.tier.value}:{decision.verdict.value}"

                if decision.verdict == GateVerdict.DENY:
                    await self._show_paused_overlay(f"Denied: {decision.reason}")
                    records.append(rec)
                    return RunResult(
                        completed=False,
                        stopped_by_emergency=False,
                        blocked_by_safety=True,
                        summary=decision.reason,
                        steps=records,
                    )

                if decision.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                    approved = await self._run_confirmation_countdown(decision, action)
                    if not approved:
                        await self._show_paused_overlay(f"Cancelled: {decision.reason}")
                        records.append(rec)
                        return RunResult(
                            completed=False,
                            stopped_by_emergency=self.ipc.emergency_stop,
                            blocked_by_safety=not self.ipc.emergency_stop,
                            summary=f"High-risk action not approved: {decision.reason}",
                            steps=records,
                        )

                # Update click-through Overlay before execution (excluded from capture via WDA_EXCLUDEFROMCAPTURE)
                annotations = _annotations_from_actions([action], step.target_text, "#00D4FF")
                if matched_uia is not None:
                    annotations = [
                        OverlayAnnotation(
                            kind="box",
                            box_norm=matched_uia.bbox_norm,
                            label=matched_uia.name or matched_uia.control_type,
                            color="#00D4FF",
                        )
                    ]
                await self.ipc.set_overlay(
                    OverlayState(
                        visible=True,
                        mode="control",
                        status_text=step.thought[:110] or f"Executing {action.kind}",
                        annotations=annotations,
                    )
                )

                # Brain-level dry-run safety override
                if self.config.agent.dry_run and self.ipc.hello and not self.ipc.hello.dry_run:
                    rec.executed_actions.append(f"[brain-dry-run] {action.model_dump()}")
                    history.append(f"[brain-dry-run] {action.kind}: {step.thought}")
                    continue

                # Capture pre-action baseline for post-action visual/window verification
                should_verify = (
                    self.config.agent.enable_post_action_verification
                    and isinstance(action, (ClickAction, DragAction))
                    and not (self.ipc.hello and self.ipc.hello.dry_run)
                )
                before_b64 = frame.image_base64 if should_verify else None
                before_fg = uia_snap.foreground if should_verify else None

                res = await self.ipc.execute_action(action)
                rec.executed_actions.append(res.message)
                history.append(
                    f"{action.kind}({'crop+' if refined else ''}{'uia' if rec.snapped_via_uia else 'vis'}): {res.message}"
                )

                if res.blocked_by_emergency_stop or self.ipc.emergency_stop:
                    await self._show_paused_overlay("EMERGENCY STOP triggered during execution")
                    records.append(rec)
                    return RunResult(
                        completed=False,
                        stopped_by_emergency=True,
                        blocked_by_safety=False,
                        summary="Action blocked by hardware EMERGENCY_STOP",
                        steps=records,
                    )

                if should_verify:
                    await asyncio.sleep(0.18)
                    peeked = self.ipc.frames.peek()
                    prev_fid = max(frame.frame_id, peeked.frame_id if peeked is not None else 0)
                    await self.ipc.request_frame()
                    after_frame = await self.ipc.frames.wait_next(timeout=1.5, min_frame_id=prev_fid)
                    if after_frame is None:
                        # Retry once to avoid stale/missing frame
                        await self.ipc.request_frame()
                        after_frame = await self.ipc.frames.wait_next(timeout=1.5, min_frame_id=prev_fid)
                    after_uia = await self.ipc.request_uia(max_elements=40)
                    verifier = PostActionVerifier(ActionExpectation(require_visual_evidence=True))
                    vrep = verifier.verify(
                        action=action,
                        before_fg=before_fg,
                        after_fg=after_uia.foreground,
                        before_frame_b64=before_b64,
                        after_frame_b64=after_frame.image_base64 if after_frame else None,
                    )
                    if not vrep.ok:
                        await self._show_paused_overlay(f"Deviation aborted: {vrep.deviation_kind}")
                        rec.gate_verdict = f"aborted:{vrep.deviation_kind}"
                        records.append(rec)
                        return RunResult(
                            completed=False,
                            stopped_by_emergency=False,
                            blocked_by_safety=True,
                            status="failed",
                            summary=f"[POST-ACTION VERIFICATION FAILED: {vrep.deviation_kind}] {vrep.reason}",
                            steps=records,
                        )
                    if after_frame is not None:
                        frame = after_frame
                        last_frame_id = after_frame.frame_id

            records.append(rec)
            await asyncio.sleep(self.config.agent.step_cooldown_ms / 1000.0)

        await self.ipc.clear_overlay()
        return RunResult(
            completed=False,
            stopped_by_emergency=False,
            blocked_by_safety=False,
            summary=f"Reached max_steps ({self.config.agent.max_steps}) without completion",
            steps=records,
        )

    async def _show_paused_overlay(self, text: str) -> None:
        try:
            await self.ipc.set_overlay(
                OverlayState(visible=True, mode="paused", status_text=text[:140])
            )
        except Exception:
            pass

    async def _run_confirmation_countdown(
        self,
        decision: GateDecision,
        action: Action,
    ) -> bool:
        """Displays a live countdown bar on the Overlay and waits for explicit approval or timeout."""
        total_ms = max(500, decision.countdown_ms)
        annotations = _annotations_from_actions([action], "CONFIRM", "#FF9F0A")

        await self.ipc.set_overlay(
            OverlayState(
                visible=True,
                mode="confirm",
                status_text="High-risk action paused — confirmation required",
                annotations=annotations,
                countdown=OverlayCountdown(
                    title="High-Risk Action Paused",
                    detail=decision.reason[:100],
                    remaining_ms=total_ms,
                    total_ms=total_ms,
                ),
            )
        )

        if self._confirm_callback is not None:
            try:
                approved = await asyncio.wait_for(
                    self._confirm_callback(decision),
                    timeout=total_ms / 1000.0,
                )
            except asyncio.TimeoutError:
                return False
            return bool(approved) and not self.ipc.emergency_stop

        if self.config.safety.auto_approve_high_risk:
            return not self.ipc.emergency_stop

        # Default safe posture: countdown ticks down and auto-denies if no approver is attached.
        remaining = total_ms
        tick_ms = min(250, total_ms)
        while remaining > 0:
            if self.ipc.emergency_stop:
                return False
            await asyncio.sleep(tick_ms / 1000.0)
            remaining = max(0, remaining - tick_ms)
            try:
                await self.ipc.set_overlay(
                    OverlayState(
                        visible=True,
                        mode="confirm",
                        status_text="Auto-cancelling high-risk action...",
                        annotations=annotations,
                        countdown=OverlayCountdown(
                            title="High-Risk Action Paused",
                            detail=decision.reason[:100],
                            remaining_ms=remaining,
                            total_ms=total_ms,
                        ),
                    )
                )
            except Exception:
                return False
        return False


def _annotations_from_actions(
    actions: list[Action],
    label: str,
    color: str,
) -> list[OverlayAnnotation]:
    out: list[OverlayAnnotation] = []
    for act in actions:
        if isinstance(act, (ClickAction, MoveAction, ScrollAction)):
            x1 = max(0, act.x - 24)
            y1 = max(0, act.y - 24)
            x2 = min(1000, act.x + 24)
            y2 = min(1000, act.y + 24)
            out.append(
                OverlayAnnotation(
                    kind="target",
                    box_norm=(x1, y1, x2, y2),
                    label=label or act.kind,
                    color=color,
                )
            )
    return out
