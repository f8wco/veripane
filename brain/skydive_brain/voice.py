from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VoiceTranscript:
    text: str
    language: str
    source: str  # "faster_whisper" | "text_override"


class VoiceCommander:
    """Offline voice command entry powered by local `faster-whisper` (zero cloud audio upload)."""

    def __init__(self, model_size: str = "tiny", device: str = "cpu", compute_type: str = "int8") -> None:
        self.model_size = model_size
        self.device = device
        self.compute_type = compute_type
        self._whisper_model = None

    def _ensure_model(self):
        if self._whisper_model is None:
            from faster_whisper import WhisperModel

            self._whisper_model = WhisperModel(
                self.model_size, device=self.device, compute_type=self.compute_type
            )
        return self._whisper_model

    def transcribe_audio_file(self, audio_path: str | Path, language: str | None = None) -> VoiceTranscript:
        path = Path(audio_path)
        if not path.exists():
            raise FileNotFoundError(f"Audio file not found: {path}")
        model = self._ensure_model()
        segments, info = model.transcribe(str(path), language=language, vad_filter=True)
        text = " ".join(seg.text.strip() for seg in segments if seg.text.strip()).strip()
        return VoiceTranscript(
            text=text,
            language=getattr(info, "language", language or "auto"),
            source="faster_whisper",
        )

    def resolve_command(
        self,
        *,
        audio_path: str | Path | None = None,
        text_override: str = "",
        language: str | None = None,
    ) -> VoiceTranscript:
        """Accepts either a recorded WAV/MP3 audio file (local Whisper STT) or direct transcript."""
        if audio_path:
            return self.transcribe_audio_file(audio_path, language=language)
        cleaned = text_override.strip()
        if not cleaned:
            raise ValueError("Either `audio_path` or `text_override` must be provided")
        return VoiceTranscript(text=cleaned, language=language or "zh", source="text_override")
