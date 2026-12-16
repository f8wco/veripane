from __future__ import annotations

from skydive_brain.config import ModelConfig
from skydive_brain.models.base import VisionModelAdapter
from skydive_brain.models.gemini import GeminiNativeAdapter
from skydive_brain.models.openai_compat import OpenAICompatibleAdapter


def create_model_adapter(config: ModelConfig) -> VisionModelAdapter:
    """Instantiates the appropriate multimodal adapter for the configured provider."""
    if config.provider == "gemini":
        return GeminiNativeAdapter(config)
    return OpenAICompatibleAdapter(config)
