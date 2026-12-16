use std::sync::Arc;

use parking_lot::RwLock;
use tracing::{info, warn};

use crate::protocol::{AnnotationKind, MonitorInfo, OverlayMode, OverlayState};

/// Parses a `#RRGGBB` hex string into `(r, g, b)`.
pub fn parse_hex_color(hex: &str) -> (u8, u8, u8) {
    let s = hex.trim().trim_start_matches('#');
    if s.len() == 6 {
        if let (Ok(r), Ok(g), Ok(b)) = (
            u8::from_str_radix(&s[0..2], 16),
            u8::from_str_radix(&s[2..4], 16),
            u8::from_str_radix(&s[4..6], 16),
        ) {
            return (r, g, b);
        }
    }
    (0, 212, 255) // Skydive default cyan
}

/// Premultiplied BGRA software renderer for the transparent click-through overlay.
/// Kept pure-Rust so overlay layout & pixel blending can be unit-tested without creating a Win32 HWND.
pub fn render_overlay_bgra(state: &OverlayState, width: u32, height: u32) -> Vec<u8> {
    let w = width as usize;
    let h = height as usize;
    let mut buf = vec![0u8; w * h * 4];
    if !state.visible || w == 0 || h == 0 {
        return buf;
    }

    let border_rgb = match state.mode {
        OverlayMode::Control => (0, 212, 255),  // Electric Cyan
        OverlayMode::Guide => (52, 199, 89),    // Emerald Green
        OverlayMode::Confirm => (255, 159, 10), // Warning Amber
        OverlayMode::Paused => (255, 59, 48),   // Emergency Crimson
    };

    // 1. Subtle glowing screen-edge indicator border (4px solid + 4px soft inner glow)
    draw_rect_outline(&mut buf, w, h, 0, 0, w, h, 4, border_rgb, 210);
    draw_rect_outline(&mut buf, w, h, 4, 4, w.saturating_sub(4), h.saturating_sub(4), 3, border_rgb, 70);

    // 2. Render highlight boxes / circles / targets for visual grounding or Guide mode
    for ann in &state.annotations {
        let rgb = parse_hex_color(&ann.color);
        let x1 = ((ann.box_norm[0].min(1000) as f64 / 1000.0) * w as f64) as usize;
        let y1 = ((ann.box_norm[1].min(1000) as f64 / 1000.0) * h as f64) as usize;
        let x2 = ((ann.box_norm[2].min(1000) as f64 / 1000.0) * w as f64) as usize;
        let y2 = ((ann.box_norm[3].min(1000) as f64 / 1000.0) * h as f64) as usize;
        let (lx, rx) = (x1.min(x2), x1.max(x2).max(x1.min(x2) + 8).min(w));
        let (ty, by) = (y1.min(y2), y1.max(y2).max(y1.min(y2) + 8).min(h));

        match ann.kind {
            AnnotationKind::Box => {
                fill_rect(&mut buf, w, h, lx, ty, rx, by, rgb, 36);
                draw_rect_outline(&mut buf, w, h, lx, ty, rx, by, 3, rgb, 235);
            }
            AnnotationKind::Circle => {
                let cx = (lx + rx) / 2;
                let cy = (ty + by) / 2;
                let radius = ((rx - lx).max(by - ty) / 2).max(16);
                draw_circle_outline(&mut buf, w, h, cx as isize, cy as isize, radius as isize, 4, rgb, 235);
            }
            AnnotationKind::Target => {
                let cx = (lx + rx) / 2;
                let cy = (ty + by) / 2;
                draw_circle_outline(&mut buf, w, h, cx as isize, cy as isize, 18, 3, rgb, 240);
                draw_circle_outline(&mut buf, w, h, cx as isize, cy as isize, 5, 3, rgb, 255);
            }
        }
    }

    // 3. Top-center Skydive status pill backdrop
    if !state.status_text.is_empty() {
        let pill_w = (w / 3).clamp(240, 520).min(w);
        let pill_h = 44usize.min(h);
        let px1 = (w - pill_w) / 2;
        let py1 = 16usize.min(h.saturating_sub(pill_h));
        fill_rect(&mut buf, w, h, px1, py1, px1 + pill_w, py1 + pill_h, (18, 22, 28), 210);
        draw_rect_outline(&mut buf, w, h, px1, py1, px1 + pill_w, py1 + pill_h, 2, border_rgb, 220);
        // Active status indicator dot inside pill
        draw_circle_outline(
            &mut buf,
            w,
            h,
            (px1 + 22) as isize,
            (py1 + pill_h / 2) as isize,
            6,
            6,
            border_rgb,
            255,
        );
    }

    // 4. High-risk confirmation countdown bar (bottom-center)
    if let Some(ref cd) = state.countdown {
        let bar_w = (w / 2).clamp(360, 680).min(w);
        let bar_h = 68usize.min(h);
        let bx1 = (w - bar_w) / 2;
        let by1 = h.saturating_sub(bar_h + 48);
        fill_rect(&mut buf, w, h, bx1, by1, bx1 + bar_w, by1 + bar_h, (24, 18, 18), 230);
        draw_rect_outline(&mut buf, w, h, bx1, by1, bx1 + bar_w, by1 + bar_h, 2, (255, 159, 10), 245);

        let ratio = if cd.total_ms > 0 {
            (cd.remaining_ms as f64 / cd.total_ms as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let prog_h = 10usize;
        let prog_y = by1 + bar_h.saturating_sub(prog_h + 6);
        let prog_w = ((bar_w.saturating_sub(16)) as f64 * ratio) as usize;
        fill_rect(
            &mut buf,
            w,
            h,
            bx1 + 8,
            prog_y,
            bx1 + 8 + prog_w,
            prog_y + prog_h,
            (255, 159, 10),
            245,
        );
    }

    buf
}

fn blend_pixel(buf: &mut [u8], w: usize, h: usize, x: usize, y: usize, rgb: (u8, u8, u8), alpha: u8) {
    if x >= w || y >= h || alpha == 0 {
        return;
    }
    let idx = (y * w + x) * 4;
    let a = alpha as u32;
    let inv_a = 255 - a;

    // Premultiplied alpha-over compositing
    let src_b = (rgb.2 as u32 * a) / 255;
    let src_g = (rgb.1 as u32 * a) / 255;
    let src_r = (rgb.0 as u32 * a) / 255;

    buf[idx] = (src_b + (buf[idx] as u32 * inv_a) / 255).min(255) as u8;
    buf[idx + 1] = (src_g + (buf[idx + 1] as u32 * inv_a) / 255).min(255) as u8;
    buf[idx + 2] = (src_r + (buf[idx + 2] as u32 * inv_a) / 255).min(255) as u8;
    buf[idx + 3] = (a + (buf[idx + 3] as u32 * inv_a) / 255).min(255) as u8;
}

fn fill_rect(
    buf: &mut [u8],
    w: usize,
    h: usize,
    x1: usize,
    y1: usize,
    x2: usize,
    y2: usize,
    rgb: (u8, u8, u8),
    alpha: u8,
) {
    for y in y1.min(h)..y2.min(h) {
        for x in x1.min(w)..x2.min(w) {
            blend_pixel(buf, w, h, x, y, rgb, alpha);
        }
    }
}

fn draw_rect_outline(
    buf: &mut [u8],
    w: usize,
    h: usize,
    x1: usize,
    y1: usize,
    x2: usize,
    y2: usize,
    thickness: usize,
    rgb: (u8, u8, u8),
    alpha: u8,
) {
    if x2 <= x1 || y2 <= y1 {
        return;
    }
    let t = thickness.max(1);
    fill_rect(buf, w, h, x1, y1, x2, (y1 + t).min(y2), rgb, alpha);
    fill_rect(buf, w, h, x1, y2.saturating_sub(t).max(y1), x2, y2, rgb, alpha);
    fill_rect(buf, w, h, x1, (y1 + t).min(y2), (x1 + t).min(x2), y2.saturating_sub(t).max(y1), rgb, alpha);
    fill_rect(buf, w, h, x2.saturating_sub(t).max(x1), (y1 + t).min(y2), x2, y2.saturating_sub(t).max(y1), rgb, alpha);
}

fn draw_circle_outline(
    buf: &mut [u8],
    w: usize,
    h: usize,
    cx: isize,
    cy: isize,
    radius: isize,
    thickness: isize,
    rgb: (u8, u8, u8),
    alpha: u8,
) {
    let r_outer = radius.max(1);
    let r_inner = (radius - thickness.max(1)).max(0);
    let outer_sq = r_outer * r_outer;
    let inner_sq = r_inner * r_inner;

    let min_x = (cx - r_outer).max(0) as usize;
    let max_x = ((cx + r_outer).min(w as isize - 1)).max(0) as usize;
    let min_y = (cy - r_outer).max(0) as usize;
    let max_y = ((cy + r_outer).min(h as isize - 1)).max(0) as usize;

    for y in min_y..=max_y {
        let dy = y as isize - cy;
        for x in min_x..=max_x {
            let dx = x as isize - cx;
            let d2 = dx * dx + dy * dy;
            if d2 <= outer_sq && d2 >= inner_sq {
                blend_pixel(buf, w, h, x, y, rgb, alpha);
            }
        }
    }
}

/// Manages the click-through transparent topmost Win32 annotation window
/// with `WDA_EXCLUDEFROMCAPTURE` enabled so the screen capture loop never sees it.
pub struct OverlayManager {
    state: Arc<RwLock<OverlayState>>,
    #[cfg(windows)]
    hwnd_raw: Arc<RwLock<Option<isize>>>,
}

impl OverlayManager {
    pub fn new_disabled() -> Arc<Self> {
        Arc::new(Self {
            state: Arc::new(RwLock::new(OverlayState::default())),
            #[cfg(windows)]
            hwnd_raw: Arc::new(RwLock::new(None)),
        })
    }

    pub fn start(monitor: MonitorInfo) -> Arc<Self> {
        let mgr = Self::new_disabled();

        #[cfg(windows)]
        {
            let state_clone = Arc::clone(&mgr.state);
            let hwnd_slot = Arc::clone(&mgr.hwnd_raw);
            std::thread::Builder::new()
                .name("skydive-overlay".into())
                .spawn(move || {
                    win32_overlay::run_overlay_loop(monitor, state_clone, hwnd_slot);
                })
                .expect("failed to spawn overlay thread");
        }

        mgr
    }

    pub fn update(&self, new_state: OverlayState) {
        *self.state.write() = new_state;
        self.notify_redraw();
    }

    pub fn clear(&self) {
        *self.state.write() = OverlayState::default();
        self.notify_redraw();
    }

    pub fn current_state(&self) -> OverlayState {
        self.state.read().clone()
    }

    fn notify_redraw(&self) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
            use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
            if let Some(raw) = *self.hwnd_raw.read() {
                unsafe {
                    let _ = PostMessageW(
                        HWND(raw as *mut core::ffi::c_void),
                        win32_overlay::WM_APP_REDRAW,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
        }
    }

    pub fn shutdown(&self) {
        #[cfg(windows)]
        {
            use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
            use windows::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_CLOSE};
            if let Some(raw) = *self.hwnd_raw.read() {
                unsafe {
                    let _ = PostMessageW(
                        HWND(raw as *mut core::ffi::c_void),
                        WM_CLOSE,
                        WPARAM(0),
                        LPARAM(0),
                    );
                }
            }
        }
    }
}

#[cfg(windows)]
mod win32_overlay {
    use super::{render_overlay_bgra, OverlayState};
    use crate::protocol::MonitorInfo;
    use parking_lot::RwLock;
    use std::mem::size_of;
    use std::sync::Arc;
    use tracing::{info, warn};
    use windows::core::w;
    use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, POINT, SIZE, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GetDC, ReleaseDC,
        SelectObject, AC_SRC_ALPHA, AC_SRC_OVER, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        BLENDFUNCTION, DIB_RGB_COLORS,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        PostQuitMessage, RegisterClassW, SetWindowDisplayAffinity, ShowWindow, TranslateMessage,
        UpdateLayeredWindow, MSG, SW_HIDE, SW_SHOWNOACTIVATE, ULW_ALPHA, WDA_EXCLUDEFROMCAPTURE,
        WM_APP, WM_CLOSE, WM_DESTROY, WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
        WS_EX_TOPMOST, WS_EX_TRANSPARENT, WS_POPUP,
    };

    pub const WM_APP_REDRAW: u32 = WM_APP + 101;

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_CLOSE => {
                let _ = DestroyWindow(hwnd);
                LRESULT(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    pub fn run_overlay_loop(
        monitor: MonitorInfo,
        state: Arc<RwLock<OverlayState>>,
        hwnd_slot: Arc<RwLock<Option<isize>>>,
    ) {
        unsafe {
            let hinstance: HINSTANCE = GetModuleHandleW(None).unwrap_or_default().into();
            let class_name = w!("SkydiveClickThroughOverlay");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinstance,
                lpszClassName: class_name,
                ..Default::default()
            };
            RegisterClassW(&wc);

            let ex_style = WS_EX_LAYERED
                | WS_EX_TRANSPARENT
                | WS_EX_TOPMOST
                | WS_EX_NOACTIVATE
                | WS_EX_TOOLWINDOW;

            let Ok(hwnd) = CreateWindowExW(
                ex_style,
                class_name,
                w!("Skydive Overlay"),
                WS_POPUP,
                monitor.left,
                monitor.top,
                monitor.width,
                monitor.height,
                None,
                None,
                hinstance,
                None,
            ) else {
                warn!("Failed to create transparent overlay window");
                return;
            };

            // Crucial anti-self-loop protection: exclude overlay from DXGI & WGC screen capture!
            if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE).is_ok() {
                info!("Overlay window initialized with WDA_EXCLUDEFROMCAPTURE");
            } else {
                warn!("SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed (unsupported OS/driver)");
            }

            *hwnd_slot.write() = Some(hwnd.0 as isize);

            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                if msg.message == WM_APP_REDRAW {
                    let snapshot = state.read().clone();
                    commit_layered_surface(hwnd, &monitor, &snapshot);
                } else {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }

            *hwnd_slot.write() = None;
        }
    }

    unsafe fn commit_layered_surface(hwnd: HWND, monitor: &MonitorInfo, state: &OverlayState) {
        if !state.visible {
            let _ = ShowWindow(hwnd, SW_HIDE);
            return;
        }

        let w = monitor.width.max(1);
        let h = monitor.height.max(1);
        let pixels = render_overlay_bgra(state, w as u32, h as u32);

        let hdc_screen = GetDC(None);
        let hdc_mem = CreateCompatibleDC(hdc_screen);

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h, // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut bits_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let Ok(hbm) = CreateDIBSection(hdc_screen, &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0) else {
            let _ = DeleteDC(hdc_mem);
            ReleaseDC(None, hdc_screen);
            return;
        };

        if !bits_ptr.is_null() {
            std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits_ptr as *mut u8, pixels.len());
        }

        let old = SelectObject(hdc_mem, hbm.into());
        let pt_dst = POINT {
            x: monitor.left,
            y: monitor.top,
        };
        let size = SIZE { cx: w, cy: h };
        let pt_src = POINT { x: 0, y: 0 };
        let blend = BLENDFUNCTION {
            BlendOp: AC_SRC_OVER as u8,
            BlendFlags: 0,
            SourceConstantAlpha: 255,
            AlphaFormat: AC_SRC_ALPHA as u8,
        };

        let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
        let _ = UpdateLayeredWindow(
            hwnd,
            hdc_screen,
            Some(&pt_dst),
            Some(&size),
            hdc_mem,
            Some(&pt_src),
            COLORREF(0),
            Some(&blend),
            ULW_ALPHA,
        );

        SelectObject(hdc_mem, old);
        let _ = DeleteObject(hbm.into());
        let _ = DeleteDC(hdc_mem);
        ReleaseDC(None, hdc_screen);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{OverlayAnnotation, OverlayCountdown};

    #[test]
    fn hex_color_parsing_handles_valid_and_invalid() {
        assert_eq!(parse_hex_color("#FF3B30"), (255, 59, 48));
        assert_eq!(parse_hex_color("34C759"), (52, 199, 89));
        assert_eq!(parse_hex_color("bad"), (0, 212, 255));
    }

    #[test]
    fn software_overlay_renders_annotations_and_countdown() {
        let state = OverlayState {
            visible: true,
            mode: OverlayMode::Confirm,
            status_text: "Confirm Delete".into(),
            annotations: vec![OverlayAnnotation {
                kind: AnnotationKind::Box,
                box_norm: [200, 200, 400, 400],
                label: "Delete".into(),
                color: "#FF3B30".into(),
            }],
            countdown: Some(OverlayCountdown {
                title: "High Risk".into(),
                detail: "Shift+Delete".into(),
                remaining_ms: 2500,
                total_ms: 5000,
            }),
        };
        let buf = render_overlay_bgra(&state, 400, 300);
        assert_eq!(buf.len(), 400 * 300 * 4);
        // Top-left border pixel should be non-transparent
        assert!(buf[3] > 0);
        // Center of box annotation (x=120, y=90) should have subtle alpha fill
        let idx = (90 * 400 + 120) * 4;
        assert!(buf[idx + 3] > 0);
    }
}
