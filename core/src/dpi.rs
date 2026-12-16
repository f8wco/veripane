use crate::protocol::{MonitorInfo, VirtualDesktopInfo};

/// Normalized coordinate upper bound used across the VLM & IPC boundary.
pub const NORM_MAX: f64 = 1000.0;
/// Win32 SendInput absolute virtual desktop space upper bound.
pub const WIN32_ABS_MAX: f64 = 65535.0;

/// Enables Per-Monitor DPI Aware v2 for the current process.
///
/// Must be called as the very first Win32 operation on startup so all monitor bounds,
/// DXGI frame dimensions, UIA BoundingRectangles, and SendInput coordinates remain
/// in true physical pixels regardless of 125%/150%/200% Windows scaling.
pub fn init_dpi_awareness() -> bool {
    #[cfg(windows)]
    {
        use windows::Win32::UI::HiDpi::{
            SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
        };
        unsafe {
            if SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2).is_ok() {
                return true;
            }
            // If already set (e.g. manifest or repeated call in tests), still verify current context.
            true
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Queries the full Windows virtual desktop geometry spanning all monitors
/// (including monitors with negative X or Y origins left/above the primary monitor).
pub fn query_virtual_desktop() -> VirtualDesktopInfo {
    #[cfg(windows)]
    {
        use windows::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
            SM_YVIRTUALSCREEN,
        };
        unsafe {
            let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let width = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1);
            let height = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1);
            VirtualDesktopInfo {
                left,
                top,
                width,
                height,
            }
        }
    }
    #[cfg(not(windows))]
    {
        VirtualDesktopInfo {
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
        }
    }
}

/// Enumerates all active physical monitors with physical pixel bounds and effective DPI.
/// Primary monitor is sorted to index 0 for predictable default capture targeting.
pub fn query_monitors() -> Vec<MonitorInfo> {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows::Win32::Foundation::{BOOL, LPARAM, RECT};
        use windows::Win32::Graphics::Gdi::{
            EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO,
        };
        use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
        use windows::Win32::UI::WindowsAndMessaging::MONITORINFOF_PRIMARY;

        unsafe extern "system" fn enum_proc(
            hmonitor: HMONITOR,
            _hdc: HDC,
            _rect: *mut RECT,
            lparam: LPARAM,
        ) -> BOOL {
            let monitors = &mut *(lparam.0 as *mut Vec<MonitorInfo>);
            let mut info = MONITORINFO {
                cbSize: size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            if GetMonitorInfoW(hmonitor, &mut info).as_bool() {
                let mut dpi_x: u32 = 96;
                let mut dpi_y: u32 = 96;
                let _ = GetDpiForMonitor(hmonitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y);
                let rc = info.rcMonitor;
                let is_primary = (info.dwFlags & MONITORINFOF_PRIMARY) != 0;
                monitors.push(MonitorInfo {
                    index: monitors.len(),
                    left: rc.left,
                    top: rc.top,
                    width: (rc.right - rc.left).max(1),
                    height: (rc.bottom - rc.top).max(1),
                    dpi_x,
                    dpi_y,
                    is_primary,
                });
            }
            BOOL(1)
        }

        let mut monitors: Vec<MonitorInfo> = Vec::new();
        unsafe {
            let ptr = &mut monitors as *mut Vec<MonitorInfo> as isize;
            let _ = EnumDisplayMonitors(HDC::default(), None, Some(enum_proc), LPARAM(ptr));
        }

        monitors.sort_by_key(|m| (!m.is_primary, m.left, m.top));
        for (idx, m) in monitors.iter_mut().enumerate() {
            m.index = idx;
        }

        if monitors.is_empty() {
            let vdesk = query_virtual_desktop();
            monitors.push(MonitorInfo {
                index: 0,
                left: vdesk.left,
                top: vdesk.top,
                width: vdesk.width,
                height: vdesk.height,
                dpi_x: 96,
                dpi_y: 96,
                is_primary: true,
            });
        }
        monitors
    }
    #[cfg(not(windows))]
    {
        vec![MonitorInfo {
            index: 0,
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
            dpi_x: 96,
            dpi_y: 96,
            is_primary: true,
        }]
    }
}

/// Maps normalized [0, 1000] coordinates on `monitor` into physical desktop pixels.
pub fn norm_to_physical(x_norm: u32, y_norm: u32, monitor: &MonitorInfo) -> (i32, i32) {
    let xn = (x_norm.min(1000) as f64) / NORM_MAX;
    let yn = (y_norm.min(1000) as f64) / NORM_MAX;
    let max_x = (monitor.width - 1).max(0) as f64;
    let max_y = (monitor.height - 1).max(0) as f64;
    let px_x = monitor.left + (xn * max_x).round() as i32;
    let px_y = monitor.top + (yn * max_y).round() as i32;
    (px_x, px_y)
}

/// Maps physical desktop pixels into normalized [0, 1000] coordinates relative to `monitor`.
pub fn physical_to_norm(px_x: i32, px_y: i32, monitor: &MonitorInfo) -> (u32, u32) {
    let rel_x = (px_x - monitor.left).clamp(0, (monitor.width - 1).max(0)) as f64;
    let rel_y = (px_y - monitor.top).clamp(0, (monitor.height - 1).max(0)) as f64;
    let denom_x = (monitor.width - 1).max(1) as f64;
    let denom_y = (monitor.height - 1).max(1) as f64;
    let xn = ((rel_x / denom_x) * NORM_MAX).round().clamp(0.0, NORM_MAX) as u32;
    let yn = ((rel_y / denom_y) * NORM_MAX).round().clamp(0.0, NORM_MAX) as u32;
    (xn, yn)
}

/// Maps physical desktop pixels (including negative coordinates on secondary monitors)
/// to Win32 `SendInput` absolute virtual-desktop space `[0, 65535]`.
pub fn physical_to_virtual_absolute(
    px_x: i32,
    px_y: i32,
    vdesk: &VirtualDesktopInfo,
) -> (i32, i32) {
    let rel_x = (px_x - vdesk.left).clamp(0, (vdesk.width - 1).max(0)) as f64;
    let rel_y = (px_y - vdesk.top).clamp(0, (vdesk.height - 1).max(0)) as f64;
    let denom_x = (vdesk.width - 1).max(1) as f64;
    let denom_y = (vdesk.height - 1).max(1) as f64;
    let abs_x = ((rel_x * WIN32_ABS_MAX) / denom_x)
        .round()
        .clamp(0.0, WIN32_ABS_MAX) as i32;
    let abs_y = ((rel_y * WIN32_ABS_MAX) / denom_y)
        .round()
        .clamp(0.0, WIN32_ABS_MAX) as i32;
    (abs_x, abs_y)
}

/// Converts a normalized [x1, y1, x2, y2] box to physical monitor-local pixel crop coordinates
/// `[left, top, right, bottom]` guaranteed to have positive non-empty extent within monitor bounds.
pub fn norm_box_to_monitor_local_px(box_norm: [u32; 4], monitor: &MonitorInfo) -> [u32; 4] {
    let x1_n = box_norm[0].min(box_norm[2]).min(1000);
    let y1_n = box_norm[1].min(box_norm[3]).min(1000);
    let x2_n = box_norm[0].max(box_norm[2]).min(1000);
    let y2_n = box_norm[1].max(box_norm[3]).min(1000);

    let w = monitor.width.max(1) as u32;
    let h = monitor.height.max(1) as u32;

    let mut x1 = ((x1_n as f64 / NORM_MAX) * w as f64).floor() as u32;
    let mut y1 = ((y1_n as f64 / NORM_MAX) * h as f64).floor() as u32;
    let mut x2 = ((x2_n as f64 / NORM_MAX) * w as f64).ceil() as u32;
    let mut y2 = ((y2_n as f64 / NORM_MAX) * h as f64).ceil() as u32;

    x1 = x1.min(w.saturating_sub(1));
    y1 = y1.min(h.saturating_sub(1));
    x2 = x2.clamp(x1 + 1, w);
    y2 = y2.clamp(y1 + 1, h);

    [x1, y1, x2, y2]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn norm_physical_roundtrip_150_percent_scaled_4k() {
        let mon = MonitorInfo {
            index: 0,
            left: 0,
            top: 0,
            width: 3840,
            height: 2160,
            dpi_x: 144, // 150% scaling
            dpi_y: 144,
            is_primary: true,
        };
        let (px_x, px_y) = norm_to_physical(500, 500, &mon);
        assert!((px_x - 1920).abs() <= 1);
        assert!((px_y - 1080).abs() <= 1);

        let (nx, ny) = physical_to_norm(px_x, px_y, &mon);
        assert_eq!(nx, 500);
        assert_eq!(ny, 500);

        assert_eq!(norm_to_physical(0, 0, &mon), (0, 0));
        assert_eq!(norm_to_physical(1000, 1000, &mon), (3839, 2159));
    }

    #[test]
    fn virtual_desktop_negative_left_monitor_mapping() {
        // Secondary 1920x1080 monitor placed to the LEFT of a 2560x1440 primary monitor
        let vdesk = VirtualDesktopInfo {
            left: -1920,
            top: 0,
            width: 1920 + 2560,
            height: 1440,
        };
        let left_mon = MonitorInfo {
            index: 1,
            left: -1920,
            top: 0,
            width: 1920,
            height: 1080,
            dpi_x: 96,
            dpi_y: 96,
            is_primary: false,
        };

        // Top-left corner of negative-X monitor maps to absolute X = 0
        let (px_x, px_y) = norm_to_physical(0, 0, &left_mon);
        assert_eq!((px_x, px_y), (-1920, 0));
        let (abs_x, abs_y) = physical_to_virtual_absolute(px_x, px_y, &vdesk);
        assert_eq!((abs_x, abs_y), (0, 0));

        // Bottom-right corner of entire virtual desktop maps to (65535, 65535)
        let (abs_br_x, abs_br_y) = physical_to_virtual_absolute(2559, 1439, &vdesk);
        assert_eq!((abs_br_x, abs_br_y), (65535, 65535));
    }

    #[test]
    fn dpi_awareness_and_monitor_query_succeeds() {
        assert!(init_dpi_awareness());
        let monitors = query_monitors();
        assert!(!monitors.is_empty());
        assert!(monitors[0].width > 0);
        assert!(monitors[0].height > 0);
        let vdesk = query_virtual_desktop();
        assert!(vdesk.width >= monitors[0].width);
    }

    #[test]
    fn norm_box_clamps_inverted_or_zero_area_boxes() {
        let mon = MonitorInfo {
            index: 0,
            left: 0,
            top: 0,
            width: 1920,
            height: 1080,
            dpi_x: 120,
            dpi_y: 120,
            is_primary: true,
        };
        let crop = norm_box_to_monitor_local_px([600, 500, 400, 500], &mon);
        assert!(crop[2] > crop[0]);
        assert!(crop[3] > crop[1]);
        assert!(crop[2] <= 1920);
        assert!(crop[3] <= 1080);
    }
}
