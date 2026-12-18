"""Native local Ollama multimodal adapter (`/api/chat` + `/api/tags`).

Zero API keys, 100% offline local inference for vision-language models such as
`qwen2.5vl:7b`, `qwen3-vl`, `llava`, `llama3.2-vision`, or `minicpm-v`.
"""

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


class OllamaNativeAdapter(VisionModelAdapter):
    """Calls Ollama's native `/api/chat` endpoint with inline base64 `images`."""

    def __init__(self, config: ModelConfig, client: httpx.AsyncClient | None = None) -> None:
        self.config = config
        self._owns_client = client is None
        self._client = client or httpx.AsyncClient(timeout=config.timeout_sec)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _base_root(self) -> str:
        base = self.config.resolved_base_url().rstrip("/")
        if base.endswith("/v1"):
            base = base[:-3]
        if base.endswith("/api/chat"):
            base = base[: -len("/api/chat")]
        return base.rstrip("/")

    def _chat_endpoint(self) -> str:
        return f"{self._base_root()}/api/chat"

    async def list_local_models(self) -> list[str]:
        """Queries `GET /api/tags` to discover installed local Ollama models."""
        resp = await self._client.get(f"{self._base_root()}/api/tags")
        resp.raise_for_status()
        data = resp.json()
        return [str(m.get("name", "")) for m in data.get("models", []) if m.get("name")]

    async def _post_chat(self, messages: list[dict[str, Any]]) -> str:
        body: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_tokens,
            },
        }
        resp = await self._client.post(self._chat_endpoint(), json=body)
        resp.raise_for_status()
        payload = resp.json()
        msg = payload.get("message") or {}
        content = msg.get("content", "")
        if not content:
            raise RuntimeError(f"Ollama returned empty message content: {payload}")
        return str(content)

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
        messages = [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": user_text, "images": [image_base64]},
        ]
        raw = await self._post_chat(messages)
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
        messages = [
            {"role": "user", "content": prompt, "images": [crop_image_base64]},
        ]
        raw = await self._post_chat(messages)
        return parse_crop_refinement(raw)
