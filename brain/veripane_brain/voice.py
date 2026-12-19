"""Offline, Windows Smart-App-Control-safe voice command & mid-execution voice-stop engine.

Backends (auto-selected in priority order, zero cloud audio upload):
  1. `sensevoice_onnx` (Alibaba SenseVoiceSmall int8 via pure `numpy` + Microsoft-SAC-safe `onnxruntime`:
     ~60-180 ms/utterance on CPU, built-in Chinese+English ITN, zero unsigned native binaries)
  2. `onnx_asr` (`whisper-base` int8 via `onnxruntime` + `numpy`)
  3. `faster_whisper` (when available and not blocked by Windows Smart App Control)
  4. `windows_sapi` (Microsoft-signed `System.Speech.Recognition` offline fallback)

Microphone input uses pure-`ctypes` Microsoft-signed `winmm.dll` (`waveIn*`),
requiring zero unsigned third-party audio DLLs (`pyaudio`/`sounddevice`).
"""

from __future__ import annotations

import asyncio
import ctypes
import logging
import math
import os
import re
import subprocess
import tempfile
import threading
import time
import wave
from ctypes import wintypes
from dataclasses import dataclass
from pathlib import Path
from typing import Awaitable, Callable

import numpy as np

logger = logging.getLogger(__name__)

# Pure-HTTPS model downloads without needing native `hf_xet` binaries under Windows SAC.
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

_STOP_PHRASE_LOW_RX = re.compile(
    r"停止|停下|停一下|快停|别动|不要动|别点|住手|急停|紧急停止|暂停|中止|终止|取消操作|取消任务|撤回|算了别弄|"
    r"\b(?:stop|halt|abort|freeze|cancel|emergency\s*stop)\b"
)
# Backward-compatible alias (compiled case-insensitively for external callers)
_STOP_PHRASE_RX = re.compile(_STOP_PHRASE_LOW_RX.pattern, re.IGNORECASE)

# Standalone short stop exclamation ("停", "停!", "停。") without matching words like "停留"
_SHORT_STOP_RX = re.compile(r"^[呃嗯啊喂哎诶\s]*(?:停+|停啊|停吧|停呀)[!！。.,，\s]*$")


def is_stop_phrase(text: str) -> bool:
    """Returns True when a voice transcript expresses an immediate stop/halt intent."""
    if not text:
        return False
    low = text.lower()
    # Exact C-level substring prefilter covering 100% of `_STOP_PHRASE_LOW_RX` & `_SHORT_STOP_RX` branches.
    if not (
        "停" in low
        or "别" in low
        or "不要动" in low
        or "取消" in low
        or "stop" in low
        or "abort" in low
        or "cancel" in low
        or "halt" in low
        or "freeze" in low
        or "住手" in low
        or "中止" in low
        or "终止" in low
        or "撤回" in low
    ):
        return False
    cleaned = low.strip()
    if not cleaned:
        return False
    if _STOP_PHRASE_LOW_RX.search(cleaned) is not None:
        return True
    if "停" in cleaned and _SHORT_STOP_RX.match(cleaned) is not None:
        return True
    return False


@dataclass(frozen=True, slots=True)
class VoiceTranscript:
    text: str
    language: str
    source: str  # "sensevoice_onnx" | "onnx_asr" | "faster_whisper" | "windows_sapi" | "text_override"
    transcribe_ms: float = 0.0
    audio_duration_ms: float = 0.0


class _SenseVoiceOnnxEngine:
    """Pure-numpy + onnxruntime SenseVoiceSmall int8 CTC recognizer (100% SAC-safe, ~60-180ms)."""

    REPO_ID = "csukuangfj/sherpa-onnx-sense-voice-zh-en-ja-ko-yue-2024-07-17"

    def __init__(self, repo_id: str = REPO_ID) -> None:
        import onnxruntime as ort
        from huggingface_hub import hf_hub_download

        try:
            ort.set_default_logger_severity(3)
        except Exception:
            pass

        model_path = hf_hub_download(repo_id=repo_id, filename="model.int8.onnx")
        tokens_path = hf_hub_download(repo_id=repo_id, filename="tokens.txt")

        opts = ort.SessionOptions()
        opts.intra_op_num_threads = max(2, min(8, (os.cpu_count() or 4)))
        opts.inter_op_num_threads = 1
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        self.sess = ort.InferenceSession(model_path, sess_options=opts, providers=["CPUExecutionProvider"])
        meta = self.sess.get_modelmeta().custom_metadata_map
        self.neg_mean = np.array([float(x) for x in meta["neg_mean"].split(",")], dtype=np.float32)
        self.inv_stddev = np.array([float(x) for x in meta["inv_stddev"].split(",")], dtype=np.float32)
        self.lfr_m = int(meta.get("lfr_window_size", 7))
        self.lfr_n = int(meta.get("lfr_window_shift", 6))
        self.lang_map = {
            "auto": int(meta.get("lang_auto", 0)),
            "zh": int(meta.get("lang_zh", 3)),
            "en": int(meta.get("lang_en", 4)),
            "yue": int(meta.get("lang_yue", 7)),
            "ja": int(meta.get("lang_ja", 11)),
            "ko": int(meta.get("lang_ko", 12)),
        }
        self.with_itn = int(meta.get("with_itn", 14))
        self.id2tok: dict[int, str] = {}
        for line in Path(tokens_path).read_text(encoding="utf-8").splitlines():
            parts = line.split()
            if len(parts) >= 2:
                self.id2tok[int(parts[-1])] = parts[0]

        # Precompute Hamming window and 80-dim Kaldi HTK mel filterbank once
        self._frame_len = 400
        self._frame_shift = 160
        self._n_fft = 512
        self._win = np.hamming(self._frame_len).astype(np.float32)
        low_mel = 1127.0 * math.log(1.0 + 20.0 / 700.0)
        high_mel = 1127.0 * math.log(1.0 + 8000.0 / 700.0)
        mels = np.linspace(low_mel, high_mel, 82)
        hz = 700.0 * (np.exp(mels / 1127.0) - 1.0)
        fft_freqs = np.linspace(0.0, 8000.0, self._n_fft // 2 + 1)
        fb = np.zeros((80, self._n_fft // 2 + 1), dtype=np.float32)
        for i in range(80):
            f_l, f_c, f_r = hz[i], hz[i + 1], hz[i + 2]
            up = (fft_freqs - f_l) / max(1e-6, f_c - f_l)
            dn = (f_r - fft_freqs) / max(1e-6, f_r - f_c)
            fb[i] = np.maximum(0.0, np.minimum(up, dn))
        self._fb_t = np.ascontiguousarray(fb.T, dtype=np.float32)

    def _fbank80(self, wav_pm32768: np.ndarray) -> np.ndarray:
        wav = (
            wav_pm32768
            if (wav_pm32768.dtype == np.float32 and wav_pm32768.flags.c_contiguous)
            else np.ascontiguousarray(wav_pm32768, dtype=np.float32)
        )
        if wav.size < self._frame_len:
            wav = np.pad(wav, (0, self._frame_len - wav.size))
        # Zero-index-array strided framing + in-place DC removal, pre-emphasis & Hamming window
        view = np.lib.stride_tricks.sliding_window_view(wav, self._frame_len)[:: self._frame_shift]
        frames = np.array(view, dtype=np.float32, copy=True)
        frames -= frames.mean(axis=1, keepdims=True)
        frames[:, 1:] -= np.float32(0.97) * frames[:, :-1]
        frames[:, 0] *= np.float32(0.03)
        frames *= self._win
        spec = np.fft.rfft(frames, n=self._n_fft, axis=1)
        power = spec.real * spec.real
        power += spec.imag * spec.imag
        if power.dtype != np.float32:
            power = power.astype(np.float32)
        mel_e = power @ self._fb_t
        np.maximum(mel_e, np.float32(1.1920929e-07), out=mel_e)
        np.log(mel_e, out=mel_e)
        return mel_e

    def _lfr(self, feats: np.ndarray) -> np.ndarray:
        t_len, d = feats.shape
        m, n = self.lfr_m, self.lfr_n
        t_lfr = (t_len + n - 1) // n
        left = (m - 1) // 2
        needed = (t_lfr - 1) * n + m
        total = max(left + t_len, needed)
        # Single-allocation padded buffer + zero-index strided view (bit-exact with vstack+fancy-index)
        padded = np.empty((total, d), dtype=np.float32)
        if left > 0:
            padded[:left] = feats[0]
        padded[left : left + t_len] = feats
        if total > left + t_len:
            padded[left + t_len :] = feats[-1]
        s0, s1 = padded.strides
        view = np.lib.stride_tricks.as_strided(padded, shape=(t_lfr, m * d), strides=(n * s0, s1))
        return np.ascontiguousarray(view, dtype=np.float32)

    def recognize(self, wav16_f32_unit: np.ndarray, *, language: str = "zh") -> str:
        pcm = (wav16_f32_unit * 32768.0).astype(np.float32)
        lfr = self._lfr(self._fbank80(pcm))
        x = ((lfr + self.neg_mean) * self.inv_stddev)[None, :, :].astype(np.float32)
        x_len = np.array([x.shape[1]], dtype=np.int32)
        lang_key = (language or "zh").split("-")[0].lower()
        lang_id = self.lang_map.get(lang_key, self.lang_map["auto"])
        lang = np.array([lang_id], dtype=np.int32)
        tn = np.array([self.with_itn], dtype=np.int32)
        logits = self.sess.run(None, {"x": x, "x_length": x_len, "language": lang, "text_norm": tn})[0][0]
        ids = np.argmax(logits, axis=-1).tolist()
        toks: list[str] = []
        prev = -1
        for i in ids:
            if i != prev and i != 0:
                tok = self.id2tok.get(i, "")
                if not (tok.startswith("<|") and tok.endswith("|>")):
                    toks.append(tok)
            prev = i
        return "".join(toks).replace("\u2581", " ").strip()


def read_wav_pcm16_mono(audio_path: str | Path) -> tuple[np.ndarray, int]:
    """Reads a WAV file into float32 mono samples in [-1.0, 1.0] plus sample rate (pure stdlib + numpy)."""
    path = Path(audio_path)
    if not path.exists():
        raise FileNotFoundError(f"Audio file not found: {path}")
    with wave.open(str(path), "rb") as wf:
        n_channels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        sample_rate = wf.getframerate()
        raw = wf.readframes(wf.getnframes())
    if sampwidth == 2:
        arr = np.frombuffer(raw, dtype=np.int16).astype(np.float32) / 32768.0
    elif sampwidth == 1:
        arr = (np.frombuffer(raw, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
    elif sampwidth == 4:
        arr = np.frombuffer(raw, dtype=np.int32).astype(np.float32) / 2147483648.0
    else:
        raise ValueError(f"Unsupported WAV sample width: {sampwidth} bytes")
    if n_channels > 1:
        arr = arr.reshape(-1, n_channels).mean(axis=1)
    return (np.ascontiguousarray(arr, dtype=np.float32), int(sample_rate))


def resample_linear(samples: np.ndarray, src_rate: int, dst_rate: int = 16000) -> np.ndarray:
    """Fast O(N) uniform-grid pure-numpy linear resampler to 16 kHz mono float32."""
    n_src = samples.size
    if src_rate == dst_rate or n_src == 0:
        return np.ascontiguousarray(samples, dtype=np.float32)
    dst_len = max(1, int(round(n_src * (dst_rate / float(src_rate)))))
    s32 = (
        samples
        if (samples.dtype == np.float32 and samples.flags.c_contiguous)
        else np.ascontiguousarray(samples, dtype=np.float32)
    )
    if n_src == 1:
        return np.full(dst_len, s32[0], dtype=np.float32)
    if dst_len == 1:
        return s32[:1].copy()
    step = (n_src - 1) / float(dst_len - 1)
    # In-place float64 fractional grid + single reused int32 index buffer (zero binary search!)
    pos = np.arange(dst_len, dtype=np.float64)
    pos *= step
    idx_dtype = np.int32 if n_src < 2_000_000_000 else np.intp
    idx = pos.astype(idx_dtype)
    pos -= idx
    frac = pos.astype(np.float32)
    if idx[-1] >= n_src:
        idx[-1] = n_src - 1
    y0 = s32[idx]
    idx += 1
    if idx[-1] >= n_src:
        idx[-1] = n_src - 1
    out = s32[idx]
    out -= y0
    out *= frac
    out += y0
    return out


def write_wav_pcm16_mono(path: str | Path, samples: np.ndarray, sample_rate: int = 16000) -> Path:
    """Writes float32 [-1, 1] mono samples to a standard 16-bit PCM WAV file."""
    dst = Path(path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    pcm = np.clip(samples * 32767.0, -32768, 32767).astype(np.int16)
    with wave.open(str(dst), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sample_rate)
        wf.writeframes(pcm.tobytes())
    return dst


# ---- Pure-ctypes winmm.dll Windows Microphone Capture (Zero Unsigned DLLs) ----


class _WAVEFORMATEX(ctypes.Structure):
    _fields_ = [
        ("wFormatTag", wintypes.WORD),
        ("nChannels", wintypes.WORD),
        ("nSamplesPerSec", wintypes.DWORD),
        ("nAvgBytesPerSec", wintypes.DWORD),
        ("nBlockAlign", wintypes.WORD),
        ("wBitsPerSample", wintypes.WORD),
        ("cbSize", wintypes.WORD),
    ]


class _WAVEHDR(ctypes.Structure):
    _fields_ = [
        ("lpData", ctypes.c_void_p),
        ("dwBufferLength", wintypes.DWORD),
        ("dwBytesRecorded", wintypes.DWORD),
        ("dwUser", ctypes.c_size_t),
        ("dwFlags", wintypes.DWORD),
        ("dwLoops", wintypes.DWORD),
        ("lpNext", ctypes.c_void_p),
        ("reserved", ctypes.c_size_t),
    ]


class _WAVEINCAPSW(ctypes.Structure):
    _fields_ = [
        ("wMid", wintypes.WORD),
        ("wPid", wintypes.WORD),
        ("vDriverVersion", wintypes.UINT),
        ("szPname", wintypes.WCHAR * 32),
        ("dwFormats", wintypes.DWORD),
        ("wChannels", wintypes.WORD),
        ("wReserved1", wintypes.WORD),
    ]


_WAVE_FORMAT_PCM = 1
_WHDR_DONE = 0x00000001


class WinMMRecorder:
    """Zero-dependency Windows microphone recorder via Microsoft-signed `winmm.dll`."""

    @staticmethod
    def list_input_devices() -> list[dict]:
        if os.name != "nt":
            return []
        try:
            winmm = ctypes.WinDLL("winmm")
            count = int(winmm.waveInGetNumDevs())
            devices: list[dict] = []
            for idx in range(count):
                caps = _WAVEINCAPSW()
                if winmm.waveInGetDevCapsW(idx, ctypes.byref(caps), ctypes.sizeof(caps)) == 0:
                    devices.append(
                        {"index": idx, "name": caps.szPname, "channels": int(caps.wChannels)}
                    )
            return devices
        except Exception as exc:
            logger.debug("winmm waveIn enumeration failed: %s", exc)
            return []

    @staticmethod
    def record_pcm16(
        *,
        max_seconds: float = 6.0,
        sample_rate: int = 16000,
        chunk_ms: int = 200,
        silence_rms: float = 0.012,
        silence_stop_sec: float = 0.8,
        device_id: int = 0xFFFFFFFF,  # WAVE_MAPPER
    ) -> np.ndarray:
        """Records live 16 kHz mono float32 audio from Windows mic until trailing silence or max_seconds."""
        if os.name != "nt":
            raise RuntimeError("WinMMRecorder is Windows-only")
        winmm = ctypes.WinDLL("winmm")
        if int(winmm.waveInGetNumDevs()) == 0:
            raise RuntimeError("No Windows microphone input device detected (waveInGetNumDevs == 0)")

        fmt = _WAVEFORMATEX()
        fmt.wFormatTag = _WAVE_FORMAT_PCM
        fmt.nChannels = 1
        fmt.nSamplesPerSec = sample_rate
        fmt.wBitsPerSample = 16
        fmt.nBlockAlign = 2
        fmt.nAvgBytesPerSec = sample_rate * 2
        fmt.cbSize = 0

        hwi = wintypes.HANDLE()
        rc = winmm.waveInOpen(ctypes.byref(hwi), device_id, ctypes.byref(fmt), 0, 0, 0)
        if rc != 0:
            raise RuntimeError(f"waveInOpen failed with MMRESULT={rc}")

        chunk_samples = max(320, int(sample_rate * chunk_ms / 1000))
        chunk_bytes = chunk_samples * 2
        n_bufs = 3
        raw_bufs = [ctypes.create_string_buffer(chunk_bytes) for _ in range(n_bufs)]
        hdrs = [_WAVEHDR() for _ in range(n_bufs)]
        for i in range(n_bufs):
            hdrs[i].lpData = ctypes.addressof(raw_bufs[i])
            hdrs[i].dwBufferLength = chunk_bytes
            winmm.waveInPrepareHeader(hwi, ctypes.byref(hdrs[i]), ctypes.sizeof(_WAVEHDR))
            winmm.waveInAddBuffer(hwi, ctypes.byref(hdrs[i]), ctypes.sizeof(_WAVEHDR))

        captured: list[np.ndarray] = []
        heard_speech = False
        silent_sec = 0.0
        t_start = time.perf_counter()
        try:
            winmm.waveInStart(hwi)
            idx = 0
            while (time.perf_counter() - t_start) < max_seconds:
                hdr = hdrs[idx]
                if hdr.dwFlags & _WHDR_DONE:
                    nbytes = int(hdr.dwBytesRecorded)
                    if nbytes > 0:
                        chunk = np.frombuffer(raw_bufs[idx].raw[:nbytes], dtype=np.int16).astype(np.float32) / 32768.0
                        captured.append(chunk)
                        rms = math.sqrt(float(np.dot(chunk, chunk)) / chunk.size) if chunk.size else 0.0
                        if rms >= silence_rms:
                            heard_speech = True
                            silent_sec = 0.0
                        elif heard_speech:
                            silent_sec += nbytes / float(sample_rate * 2)
                            if silent_sec >= silence_stop_sec:
                                break
                    hdr.dwFlags &= ~_WHDR_DONE
                    winmm.waveInAddBuffer(hwi, ctypes.byref(hdr), ctypes.sizeof(_WAVEHDR))
                    idx = (idx + 1) % n_bufs
                else:
                    time.sleep(0.015)
        finally:
            winmm.waveInStop(hwi)
            winmm.waveInReset(hwi)
            for hdr in hdrs:
                winmm.waveInUnprepareHeader(hwi, ctypes.byref(hdr), ctypes.sizeof(_WAVEHDR))
            winmm.waveInClose(hwi)

        if not captured:
            return np.zeros(0, dtype=np.float32)
        return np.ascontiguousarray(np.concatenate(captured), dtype=np.float32)


class VoiceCommander:
    """Offline voice command entry with automatic SAC-safe ONNX ASR backend selection."""

    def __init__(
        self,
        model_size: str = "sensevoice-small",
        device: str = "cpu",
        compute_type: str = "int8",
        backend: str = "auto",  # "auto" | "sensevoice_onnx" | "onnx_asr" | "faster_whisper" | "windows_sapi"
    ) -> None:
        self.model_size = model_size
        self.device = device
        self.compute_type = compute_type
        self.requested_backend = backend
        self.active_backend: str = ""
        self._sensevoice: _SenseVoiceOnnxEngine | None = None
        self._onnx_model = None
        self._whisper_model = None
        self._lock = threading.Lock()

    def _ensure_backend(self) -> str:
        with self._lock:
            if self.active_backend:
                return self.active_backend

            order = (
                ["sensevoice_onnx", "onnx_asr", "faster_whisper", "windows_sapi"]
                if self.requested_backend == "auto"
                else [self.requested_backend]
            )
            last_err: Exception | None = None
            for cand in order:
                if cand == "sensevoice_onnx":
                    try:
                        self._sensevoice = _SenseVoiceOnnxEngine()
                        self.active_backend = "sensevoice_onnx"
                        logger.info("Loaded offline SAC-safe SenseVoiceSmall int8 ONNX engine")
                        return self.active_backend
                    except Exception as exc:
                        last_err = exc
                        logger.warning("sensevoice_onnx unavailable (%s); trying next STT backend", exc)
                elif cand == "onnx_asr":
                    try:
                        import onnx_asr
                        import onnxruntime as ort

                        try:
                            ort.set_default_logger_severity(3)
                        except Exception:
                            pass
                        m_name = self.model_size if "whisper" in self.model_size else "whisper-base"
                        quant = "int8" if self.compute_type == "int8" else None
                        self._onnx_model = onnx_asr.load_model(m_name, quantization=quant)
                        self.active_backend = "onnx_asr"
                        logger.info("Loaded offline SAC-safe onnx_asr model (%s, quant=%s)", m_name, quant)
                        return self.active_backend
                    except Exception as exc:
                        last_err = exc
                        logger.warning("onnx_asr unavailable (%s); trying next STT backend", exc)
                elif cand == "faster_whisper":
                    try:
                        from faster_whisper import WhisperModel

                        fw_size = self.model_size.replace("whisper-", "")
                        self._whisper_model = WhisperModel(
                            fw_size, device=self.device, compute_type=self.compute_type
                        )
                        self.active_backend = "faster_whisper"
                        logger.info("Loaded offline faster_whisper model (%s)", fw_size)
                        return self.active_backend
                    except Exception as exc:
                        last_err = exc
                        logger.warning("faster_whisper unavailable (%s); trying next STT backend", exc)
                elif cand == "windows_sapi" and os.name == "nt":
                    self.active_backend = "windows_sapi"
                    return self.active_backend

            raise RuntimeError(f"No offline STT backend available (last error: {last_err})")

    def warm_up(self) -> dict:
        """Pre-loads the offline STT model into memory so live voice commands have zero cold-load wait."""
        t0 = time.perf_counter()
        backend = self._ensure_backend()
        if backend == "sensevoice_onnx" and self._sensevoice is not None:
            _ = self._sensevoice.recognize(np.zeros(4000, dtype=np.float32), language="zh")
        elif backend == "onnx_asr" and self._onnx_model is not None:
            _ = self._onnx_model.recognize(np.zeros(4000, dtype=np.float32), sample_rate=16000, language="zh")
        return {
            "backend": backend,
            "model": self.model_size,
            "warmup_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        }

    def transcribe_pcm(
        self,
        samples: np.ndarray,
        *,
        sample_rate: int = 16000,
        language: str | None = "zh",
    ) -> VoiceTranscript:
        """Transcribes in-memory mono float32 audio directly without temporary disk I/O."""
        backend = self._ensure_backend()
        audio_ms = round((samples.size / float(max(1, sample_rate))) * 1000.0, 1)
        t0 = time.perf_counter()

        if backend == "sensevoice_onnx":
            assert self._sensevoice is not None
            wav16 = resample_linear(samples, sample_rate, 16000)
            with self._lock:
                txt = self._sensevoice.recognize(wav16, language=language or "zh")
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            return VoiceTranscript(
                text=txt,
                language=language or "zh",
                source="sensevoice_onnx",
                transcribe_ms=dt,
                audio_duration_ms=audio_ms,
            )

        if backend == "onnx_asr":
            assert self._onnx_model is not None
            wav16 = resample_linear(samples, sample_rate, 16000)
            lang_arg = language if language and language != "auto" else None
            with self._lock:
                raw_txt = self._onnx_model.recognize(wav16, sample_rate=16000, language=lang_arg)
            txt = str(raw_txt or "").strip()
            dt = round((time.perf_counter() - t0) * 1000.0, 1)
            return VoiceTranscript(
                text=txt,
                language=language or "zh",
                source="onnx_asr",
                transcribe_ms=dt,
                audio_duration_ms=audio_ms,
            )

        # Fallback backends that read WAV files
        with tempfile.TemporaryDirectory(prefix="vp_voice_") as tmp:
            wav_p = write_wav_pcm16_mono(Path(tmp) / "clip.wav", resample_linear(samples, sample_rate, 16000), 16000)
            return self.transcribe_audio_file(wav_p, language=language)

    def transcribe_audio_file(self, audio_path: str | Path, language: str | None = "zh") -> VoiceTranscript:
        path = Path(audio_path)
        if not path.exists():
            raise FileNotFoundError(f"Audio file not found: {path}")

        backend = self._ensure_backend()
        if backend in ("sensevoice_onnx", "onnx_asr"):
            samples, sr = read_wav_pcm16_mono(path)
            return self.transcribe_pcm(samples, sample_rate=sr, language=language)

        t0 = time.perf_counter()
        if backend == "faster_whisper":
            assert self._whisper_model is not None
            segments, info = self._whisper_model.transcribe(str(path), language=language, vad_filter=True)
            text = " ".join(seg.text.strip() for seg in segments if seg.text.strip()).strip()
            return VoiceTranscript(
                text=text,
                language=getattr(info, "language", language or "auto"),
                source="faster_whisper",
                transcribe_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )

        if backend == "windows_sapi":
            culture = "en-US" if (language or "").lower().startswith("en") else "zh-CN"
            ps = (
                "Add-Type -AssemblyName System.Speech; "
                f"$r = New-Object System.Speech.Recognition.SpeechRecognitionEngine([System.Globalization.CultureInfo]::new('{culture}')); "
                "$r.LoadGrammar((New-Object System.Speech.Recognition.DictationGrammar)); "
                f"$r.SetInputToWaveFile('{str(path).replace(chr(39), chr(39)*2)}'); "
                "$res = $r.Recognize(); $r.Dispose(); "
                "if ($res) { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Write-Output $res.Text }"
            )
            p = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps],
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
            )
            return VoiceTranscript(
                text=(p.stdout or "").strip(),
                language=culture,
                source="windows_sapi",
                transcribe_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            )

        raise RuntimeError(f"Unsupported backend: {backend}")

    def resolve_command(
        self,
        *,
        audio_path: str | Path | None = None,
        text_override: str = "",
        language: str | None = "zh",
    ) -> VoiceTranscript:
        """Accepts either a recorded WAV audio file (offline STT) or direct transcript."""
        if audio_path:
            return self.transcribe_audio_file(audio_path, language=language)
        cleaned = text_override.strip()
        if not cleaned:
            raise ValueError("Either `audio_path` or `text_override` must be provided")
        return VoiceTranscript(text=cleaned, language=language or "zh", source="text_override")


@dataclass(slots=True)
class VoiceStopEvent:
    triggered: bool
    transcript: str
    transcribe_ms: float
    detect_to_stop_ms: float
    utterance_start_to_stop_ms: float
    source: str


class VoiceStopWatcher:
    """Concurrent voice-stop monitor that trips EMERGENCY_STOP mid-execution on stop commands.

    Works identically with live microphone PCM chunks (from `WinMMRecorder`) or
    real-time paced WAV audio injection (for reproducible headless/automated verification).
    """

    def __init__(
        self,
        commander: VoiceCommander,
        *,
        on_stop: Callable[[str], Awaitable[None] | None],
        language: str = "zh",
        rms_threshold: float = 0.015,
    ) -> None:
        self.commander = commander
        self.on_stop = on_stop
        self.language = language
        self.rms_threshold = rms_threshold
        self.last_event: VoiceStopEvent | None = None

    async def process_wav_stream_realtime(
        self,
        wav_path: str | Path,
        *,
        chunk_ms: int = 120,
        pace_realtime: bool = True,
        min_active_ms: int = 360,
        trailing_silence_ms: int = 120,
    ) -> VoiceStopEvent:
        """Streams a WAV clip in real-time chunks through VAD + offline STT and fires `on_stop` immediately."""
        samples, sr = read_wav_pcm16_mono(wav_path)
        wav16 = resample_linear(samples, sr, 16000)
        chunk_len = max(320, int(16000 * chunk_ms / 1000))

        speech_buf: list[np.ndarray] = []
        speech_started_at: float | None = None
        active_ms = 0
        silent_ms = 0

        for offset in range(0, wav16.size, chunk_len):
            chunk = wav16[offset : offset + chunk_len]
            if pace_realtime:
                await asyncio.sleep(chunk.size / 16000.0)
            rms = math.sqrt(float(np.dot(chunk, chunk)) / chunk.size) if chunk.size else 0.0
            if rms >= self.rms_threshold:
                if speech_started_at is None:
                    speech_started_at = time.perf_counter()
                speech_buf.append(chunk)
                active_ms += int(round(chunk.size / 16.0))
                silent_ms = 0
            elif speech_buf:
                speech_buf.append(chunk)
                silent_ms += int(round(chunk.size / 16.0))

            should_check = bool(speech_buf) and (
                (silent_ms >= trailing_silence_ms and active_ms >= 200)
                or (active_ms >= min_active_ms and offset + chunk_len >= wav16.size)
                or (active_ms >= 900)
            )
            if should_check:
                clip = np.concatenate(speech_buf)
                t_detect = time.perf_counter()
                tr = await asyncio.to_thread(self.commander.transcribe_pcm, clip, sample_rate=16000, language=self.language)
                if is_stop_phrase(tr.text):
                    res = self.on_stop(tr.text)
                    if asyncio.iscoroutine(res):
                        await res
                    now = time.perf_counter()
                    ev = VoiceStopEvent(
                        triggered=True,
                        transcript=tr.text,
                        transcribe_ms=tr.transcribe_ms,
                        detect_to_stop_ms=round((now - t_detect) * 1000.0, 1),
                        utterance_start_to_stop_ms=round(
                            (now - (speech_started_at or t_detect)) * 1000.0, 1
                        ),
                        source=tr.source,
                    )
                    self.last_event = ev
                    return ev
                # Reset rolling buffer if utterance wasn't a stop command
                if silent_ms >= trailing_silence_ms:
                    speech_buf.clear()
                    speech_started_at = None
                    active_ms = 0
                    silent_ms = 0

        # Final flush if speech reached EOF without trailing silence
        if speech_buf:
            clip = np.concatenate(speech_buf)
            t_detect = time.perf_counter()
            tr = await asyncio.to_thread(self.commander.transcribe_pcm, clip, sample_rate=16000, language=self.language)
            if is_stop_phrase(tr.text):
                res = self.on_stop(tr.text)
                if asyncio.iscoroutine(res):
                    await res
                now = time.perf_counter()
                ev = VoiceStopEvent(
                    triggered=True,
                    transcript=tr.text,
                    transcribe_ms=tr.transcribe_ms,
                    detect_to_stop_ms=round((now - t_detect) * 1000.0, 1),
                    utterance_start_to_stop_ms=round(
                        (now - (speech_started_at or t_detect)) * 1000.0, 1
                    ),
                    source=tr.source,
                )
                self.last_event = ev
                return ev

        ev = VoiceStopEvent(
            triggered=False,
            transcript="",
            transcribe_ms=0.0,
            detect_to_stop_ms=0.0,
            utterance_start_to_stop_ms=0.0,
            source=self.commander.active_backend or "onnx_asr",
        )
        self.last_event = ev
        return ev
