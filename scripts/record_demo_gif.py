"""SAC-safe animated GIF recorder & privacy-clean demo generator for VeriPane.

Zero Pillow dependency: includes a compact stdlib GIF89a LZW encoder using a 6x6x6 web-safe
color cube (216 colors + dark UI palette) so it runs natively even under enforced Windows
Smart App Control.

Usage:
  # Generate privacy-safe animated showcase GIF (safe to commit to GitHub)
  python scripts/record_demo_gif.py --showcase --output assets/veripane-demo.gif

  # Record real live Windows screen via DXGI Desktop Duplication
  python scripts/record_demo_gif.py --live --seconds 5 --fps 6 --output logs/live_demo.gif
"""

from __future__ import annotations

import argparse
import struct
import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core_py"))

from veripane_core_py.image_codec import draw_filled_rect, draw_thick_line, resize_rgb


# ---- Minimal pure-Python GIF89a LZW encoder (216-color 6x6x6 cube + 40 neutral grays) ----


def _build_palette() -> tuple[bytes, np.ndarray]:
    pal = np.zeros((256, 3), dtype=np.uint8)
    idx = 0
    levels = [0, 51, 102, 153, 204, 255]
    for r in levels:
        for g in levels:
            for b in levels:
                pal[idx] = (r, g, b)
                idx += 1
    # Fill remaining 40 slots with fine dark-UI shades
    for i in range(40):
        v = min(255, int(round(i * 6.3)))
        pal[216 + i] = (v, v, v)
    return (pal.tobytes(), pal)


def _quantize_rgb_to_cube(rgb: np.ndarray) -> np.ndarray:
    """Fast vectorized quantization to the 6x6x6 RGB palette (indices 0..215)."""
    r = (rgb[:, :, 0].astype(np.uint16) * 5 + 127) // 255
    g = (rgb[:, :, 1].astype(np.uint16) * 5 + 127) // 255
    b = (rgb[:, :, 2].astype(np.uint16) * 5 + 127) // 255
    return (r * 36 + g * 6 + b).astype(np.uint8)


def _lzw_encode(indices: bytes, min_code_size: int = 8) -> bytes:
    clear_code = 1 << min_code_size
    eoi_code = clear_code + 1
    code_size = min_code_size + 1
    next_code = eoi_code + 1
    table: dict[bytes, int] = {bytes([i]): i for i in range(clear_code)}

    out_bytes = bytearray()
    bit_buf = 0
    bit_count = 0

    def emit(code: int) -> None:
        nonlocal bit_buf, bit_count
        bit_buf |= code << bit_count
        bit_count += code_size
        while bit_count >= 8:
            out_bytes.append(bit_buf & 0xFF)
            bit_buf >>= 8
            bit_count -= 8

    emit(clear_code)
    w = b""
    for byte_val in indices:
        k = bytes([byte_val])
        wk = w + k
        if wk in table:
            w = wk
        else:
            if w:
                emit(table[w])
            if next_code < 4096:
                table[wk] = next_code
                next_code += 1
                if next_code > (1 << code_size) and code_size < 12:
                    code_size += 1
            else:
                emit(clear_code)
                table = {bytes([i]): i for i in range(clear_code)}
                code_size = min_code_size + 1
                next_code = eoi_code + 1
            w = k
    if w:
        emit(table[w])
    emit(eoi_code)
    if bit_count > 0:
        out_bytes.append(bit_buf & 0xFF)

    # Chunk into GIF sub-blocks (max 255 bytes each)
    blocks = bytearray([min_code_size])
    pos = 0
    n = len(out_bytes)
    while pos < n:
        chunk = out_bytes[pos : pos + 255]
        blocks.append(len(chunk))
        blocks.extend(chunk)
        pos += 255
    blocks.append(0)
    return bytes(blocks)


def write_animated_gif(frames_rgb: list[np.ndarray], output_path: Path, *, delay_cs: int = 16) -> int:
    """Writes a looping GIF89a file from a list of equal-sized HxWx3 uint8 RGB frames."""
    assert frames_rgb, "At least one frame is required"
    h, w, _ = frames_rgb[0].shape
    pal_bytes, _ = _build_palette()

    buf = bytearray()
    # Header + Logical Screen Descriptor (Global Color Table Flag=1, 8-bit color, size=7 -> 256 colors)
    buf.extend(b"GIF89a")
    buf.extend(struct.pack("<HHBBB", w, h, 0xF7, 0, 0))
    buf.extend(pal_bytes)
    # NETSCAPE2.0 infinite loop application extension
    buf.extend(b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00")

    for frame in frames_rgb:
        q = _quantize_rgb_to_cube(frame)
        # Graphic Control Extension (delay in centiseconds)
        buf.extend(struct.pack("<BBBHB B", 0x21, 0xF9, 4, 0x04, delay_cs, 0))
        buf.append(0x00)
        # Image Descriptor
        buf.extend(struct.pack("<BHHHHB", 0x2C, 0, 0, w, h, 0x00))
        buf.extend(_lzw_encode(q.tobytes(), min_code_size=8))

    buf.append(0x3B)  # Trailer
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(buf))
    return len(buf)


def _generate_showcase_frames(w: int = 640, h: int = 360) -> list[np.ndarray]:
    """Generates a clean privacy-safe 24-frame animation of VeriPane's live control loop & Paint safety."""
    frames: list[np.ndarray] = []
    for step in range(24):
        img = np.full((h, w, 3), (15, 23, 42), dtype=np.uint8)
        # Screen edge glow (cyan in control, amber during pre-action guard, red during E-Stop)
        if 8 <= step <= 11:
            border = (255, 159, 10)  # Amber pre-action leak guard!
        elif step >= 20:
            border = (255, 59, 48)  # Red E-Stop!
        else:
            border = (0, 212, 255)  # Cyan active control
        draw_filled_rect(img, 0, 0, w, 4, border)
        draw_filled_rect(img, 0, h - 4, w, h, border)
        draw_filled_rect(img, 0, 0, 4, h, border)
        draw_filled_rect(img, w - 4, 0, w, h, border)

        # Simulated Paint Window Chrome
        draw_filled_rect(img, 44, 48, 596, 324, (30, 41, 59))
        draw_filled_rect(img, 44, 48, 596, 78, (51, 65, 85))
        # Ribbon toolbar buttons (Rectangle, Fill, Red Swatch)
        draw_filled_rect(img, 62, 54, 114, 72, (0, 212, 255) if 1 <= step <= 5 else (71, 85, 105))
        draw_filled_rect(img, 126, 54, 178, 72, (0, 212, 255) if 12 <= step <= 18 else (71, 85, 105))
        draw_filled_rect(img, 192, 54, 214, 72, (220, 38, 38))
        # White Drawing Canvas
        draw_filled_rect(img, 76, 94, 564, 306, (255, 255, 255))

        # Phase 1 (steps 2..7): Draw mathematically closed Rectangle via UIA Rectangle tool
        if step >= 2:
            prog = min(1.0, (step - 1) / 4.0)
            rx2 = int(200 + 240 * prog)
            ry2 = int(136 + 128 * prog)
            draw_thick_line(img, 200, 136, rx2, 136, (15, 23, 42), width=4)
            draw_thick_line(img, rx2, 136, rx2, ry2, (15, 23, 42), width=4)
            draw_thick_line(img, rx2, ry2, 200, ry2, (15, 23, 42), width=4)
            draw_thick_line(img, 200, ry2, 200, 136, (15, 23, 42), width=4)

        # Phase 2 (steps 8..11): Pre-Action Flood-Leak Check on outside point -> AMBER ABORT!
        if 8 <= step <= 11:
            # Target reticle outside box (would leak 98.5% of canvas!)
            draw_filled_rect(img, 118, 170, 146, 198, (255, 159, 10))
            draw_filled_rect(img, 124, 176, 140, 192, (255, 255, 255))
            # Top-center warning pill
            draw_filled_rect(img, 170, 12, 470, 36, (120, 53, 15))
            draw_filled_rect(img, 174, 16, 466, 32, (255, 159, 10))
        elif 13 <= step <= 19:
            # Phase 3 (steps 13..19): Verified enclosed interior center -> Clean Red Fill (13.3%, 0% leak!)
            draw_filled_rect(img, 204, 140, 436, 260, (220, 38, 38))
            # Green verified status pill
            draw_filled_rect(img, 190, 12, 450, 36, (6, 78, 59))
            draw_filled_rect(img, 194, 16, 446, 32, (52, 211, 153))
        elif step >= 20:
            # Phase 4 (steps 20..23): Hardware Escx2 / Mouse Override E-Stop (4.1ms) + Local HUD pill
            draw_filled_rect(img, 204, 140, 436, 260, (220, 38, 38))
            draw_filled_rect(img, 180, 12, 460, 36, (127, 29, 29))
            draw_filled_rect(img, 184, 16, 456, 32, (239, 68, 68))
            # Bottom-right local reset HUD pill (amber reset button)
            draw_filled_rect(img, 412, 316, 626, 348, (59, 18, 25))
            draw_filled_rect(img, 520, 322, 618, 342, (217, 119, 6))
        else:
            # Normal cyan status pill
            draw_filled_rect(img, 200, 12, 440, 36, (12, 53, 71))
            draw_filled_rect(img, 204, 16, 436, 32, (0, 212, 255))

        # Animated target reticle tracking active step
        cx, cy = (200 + min(240, step * 40), 136 + min(128, step * 20)) if step < 8 else (
            (132, 184) if step < 12 else (320, 200)
        )
        draw_thick_line(img, cx - 10, cy, cx + 10, cy, border, width=2)
        draw_thick_line(img, cx, cy - 10, cx, cy + 10, border, width=2)

        frames.append(img)
    return frames


def _record_live_frames(*, seconds: float, fps: int, width: int) -> list[np.ndarray]:
    from veripane_core_py.capture import ScreenCapturer
    from veripane_core_py.dpi import init_dpi_awareness, query_monitors
    from veripane_core_py.image_codec import decode_image_base64_rgb

    init_dpi_awareness()
    mon = query_monitors()[0]
    cap = ScreenCapturer(mon, scale_width=width, jpeg_quality=80, min_dirty_ratio=0.0)
    frames: list[np.ndarray] = []
    interval = 1.0 / max(1, fps)
    end_t = time.perf_counter() + seconds
    try:
        while time.perf_counter() < end_t:
            t0 = time.perf_counter()
            pkt = cap.capture_next(force=True)
            if pkt is not None:
                rgb = decode_image_base64_rgb(pkt.image_base64)
                if rgb.shape[1] != width:
                    nh = max(1, int(round(rgb.shape[0] * (width / rgb.shape[1]))))
                    rgb = resize_rgb(rgb, width, nh)
                frames.append(rgb)
            sleep_for = interval - (time.perf_counter() - t0)
            if sleep_for > 0:
                time.sleep(sleep_for)
    finally:
        cap.close()
    return frames


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Record a live DXGI or privacy-safe showcase GIF for VeriPane")
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--showcase", action="store_true", help="Generate privacy-safe annotated showcase GIF")
    mode.add_argument("--live", action="store_true", help="Record live Windows desktop via DXGI capture")
    p.add_argument("--seconds", type=float, default=5.0)
    p.add_argument("--fps", type=int, default=6)
    p.add_argument("--width", type=int, default=640)
    p.add_argument("--output", default=str(ROOT / "assets" / "veripane-demo.gif"))
    args = p.parse_args(argv)

    out_path = Path(args.output)
    if args.showcase:
        frames = _generate_showcase_frames(w=args.width, h=max(180, int(round(args.width * 9 / 16))))
        delay_cs = 22
    else:
        frames = _record_live_frames(seconds=args.seconds, fps=args.fps, width=args.width)
        delay_cs = max(4, int(round(100.0 / max(1, args.fps))))

    nbytes = write_animated_gif(frames, out_path, delay_cs=delay_cs)
    print(f"Wrote {out_path} ({len(frames)} frames, {nbytes} bytes / {nbytes / 1024:.1f} KB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
