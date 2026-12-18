from __future__ import annotations

from typing import Any, Literal

import httpx

from veripane_brain.config import ModelConfig
from veripane_brain.models.base import CropRefinement, PlannedStep, VisionModelAdapter
from veripane_brain.models.prompts import (
    build_crop_refinement_prompt,
    build_system_prompt,
    build_user_context,
    parse_crop_refinement,
    parse_planned_step,
)
from veripane_brain.protocol import ForegroundWindowInfo, UiaElementInfo


class GeminiNativeAdapter(VisionModelAdapter):
    """Native Google Gemini REST multimodal adapter (zero heavy SDK dependencies)."""

    def __init__(self, config: ModelConfig, client: httpx.AsyncClient | None = None) -> None:
        self.config = config
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=config.timeout_sec)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _endpoint(self) -> str:
        base = self.config.resolved_base_url()
        model = self.config.model
        if not model.startswith("models/"):
            model = f"models/{model}"
        return f"{base}/{model}:generateContent"

    async def _generate(
        self,
        *,
        system_instruction: str | None,
        user_text: str,
        image_base64: str,
        mime_type: str,
    ) -> str:
        api_key = self.config.resolved_api_key()
        if not api_key:
            raise RuntimeError("GEMINI_API_KEY is not configured")

        body: dict[str, Any] = {
            "contents": [
                {
                    "role": "user",
                    "parts": [
                        {"text": user_text},
                        {"inline_data": {"mime_type": mime_type, "data": image_base64}},
                    ],
                }
            ],
            "generationConfig": {
                "temperature": self.config.temperature,
                "maxOutputTokens": self.config.max_tokens,
                "responseMimeType": "application/json",
            },
        }
        if system_instruction:
            body["systemInstruction"] = {"parts": [{"text": system_instruction}]}

        resp = await self._client.post(
            self._endpoint(),
            headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
            json=body,
        )
        resp.raise_for_status()
        payload = resp.json()
        candidates = payload.get("candidates") or []
        if not candidates:
            raise RuntimeError(f"Gemini returned no candidates: {payload}")
        parts = candidates[0].get("content", {}).get("parts") or []
        return "".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))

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
        sys_prompt = build_system_prompt(mode)
        user_text = build_user_context(
            goal=goal,
            foreground=foreground,
            uia_elements=uia_elements,
            history=history,
        )
        raw = await self._generate(
            system_instruction=sys_prompt,
            user_text=user_text,
            image_base64=image_base64,
            mime_type=mime_type,
        )
        return parse_planned_step(raw)

    async def refine_on_crop(
        self,
        *,
        goal: str,
        target_description: str,
        crop_image_base64: str,
        mime_type: str,
    ) -> CropRefinement:
        prompt = build_crop_refinement_prompt(goal, target_description)
        raw = await self._generate(
            system_instruction=None,
            user_text=prompt,
            image_base64=crop_image_base64,
            mime_type=mime_type,
        )
        return parse_crop_refinement(raw)
