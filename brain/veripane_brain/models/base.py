from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Literal

from pydantic import BaseModel, Field

from veripane_brain.protocol import (
    Action,
    ForegroundWindowInfo,
    OverlayAnnotation,
    UiaElementInfo,
)

PlanStatus = Literal["continue", "done", "unsupported", "needs_model", "failed", "blocked"]


class PlannedStep(BaseModel):
    """Normalized structured step returned by any VisionModelAdapter."""

    thought: str = ""
    confidence: float = Field(default=0.85, ge=0.0, le=1.0)
    target_text: str = ""
    actions: list[Action] = Field(default_factory=list)
    zoom_box_norm: tuple[int, int, int, int] | None = None
    annotations: list[OverlayAnnotation] = Field(default_factory=list)
    done: bool = False
    status: PlanStatus = "continue"
    done_summary: str = ""
    readback_value: str = ""
    raw_text: str = ""


class CropRefinement(BaseModel):
    """Stage-2 precision re-grounding result inside a cropped ROI [0, 1000] coordinate frame."""

    x: int = Field(ge=0, le=1000)
    y: int = Field(ge=0, le=1000)
    confidence: float = Field(default=0.9, ge=0.0, le=1.0)
    thought: str = ""


class VisionModelAdapter(ABC):
    """Unified interface for OpenAI, Gemini, Qwen-VL, UI-TARS, Ollama, and custom VLMs."""

    def reset_task_state(self) -> None:
        """Clears any per-task transient state before starting a new goal."""
        return None

    @abstractmethod
    async def plan_step(
        self,
        *,
        goal: str,
        mode: Literal["control", "guide"],
        image_base64: str,
        mime_type: str,
        foreground: ForegroundWindowInfo | None,
        uia_elements: list[UiaElementInfo],
        history: list[str],
    ) -> PlannedStep:
        """Plans the next step (actions or guide annotations) from the current screen frame."""

    @abstractmethod
    async def refine_on_crop(
        self,
        *,
        goal: str,
        target_description: str,
        crop_image_base64: str,
        mime_type: str,
    ) -> CropRefinement:
        """Re-localizes a target precisely within a high-resolution zoomed ROI crop [0, 1000]."""

    async def aclose(self) -> None:
        """Releases any underlying HTTP connections."""
        return None
