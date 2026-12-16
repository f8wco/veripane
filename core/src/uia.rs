use crate::dpi::physical_to_norm;
use crate::protocol::{ForegroundWindowInfo, MonitorInfo, UiaElementInfo};

/// Reads the current foreground window's HWND, PID, executable basename, and title.
/// Uses `PROCESS_QUERY_LIMITED_INFORMATION` so process names can be inspected even for
/// elevated foreground apps (Task Manager, UAC, Security settings) without needing admin.
pub fn get_foreground_window_info() -> Option<ForegroundWindowInfo> {
    #[cfg(windows)]
    {
        use windows::core::PWSTR;
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Threading::{
            OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };
        use windows::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
        };

        unsafe {
            let hwnd = GetForegroundWindow();
            if hwnd.0.is_null() {
                return None;
            }

            let title_len = GetWindowTextLengthW(hwnd);
            let window_title = if title_len > 0 {
                let mut buf = vec![0u16; (title_len + 1) as usize];
                let copied = GetWindowTextW(hwnd, &mut buf);
                String::from_utf16_lossy(&buf[..copied as usize])
            } else {
                String::new()
            };

            let mut pid: u32 = 0;
            GetWindowThreadProcessId(hwnd, Some(&mut pid));

            let mut process_name = String::new();
            if pid != 0 {
                if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    let mut path_buf = vec![0u16; 1024];
                    let mut len = path_buf.len() as u32;
                    if QueryFullProcessImageNameW(
                        handle,
                        PROCESS_NAME_FORMAT(0),
                        PWSTR(path_buf.as_mut_ptr()),
                        &mut len,
                    )
                    .is_ok()
                    {
                        let full = String::from_utf16_lossy(&path_buf[..len as usize]);
                        process_name = full
                            .rsplit(['\\', '/'])
                            .next()
                            .unwrap_or(&full)
                            .to_string();
                    }
                    let _ = CloseHandle(handle);
                }
            }

            Some(ForegroundWindowInfo {
                hwnd: hwnd.0 as isize,
                pid,
                process_name,
                window_title,
            })
        }
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Maps UIA ControlTypeId integer constants into clean readable names for VLM & Gatekeeper.
pub fn control_type_name(id: i32) -> &'static str {
    match id {
        50000 => "Button",
        50001 => "Calendar",
        50002 => "CheckBox",
        50003 => "ComboBox",
        50004 => "Edit",
        50005 => "Hyperlink",
        50006 => "Image",
        50007 => "ListItem",
        50008 => "List",
        50009 => "Menu",
        50010 => "MenuBar",
        50011 => "MenuItem",
        50012 => "ProgressBar",
        50013 => "RadioButton",
        50014 => "ScrollBar",
        50015 => "Slider",
        50016 => "Spinner",
        50017 => "StatusBar",
        50018 => "Tab",
        50019 => "TabItem",
        50020 => "Text",
        50021 => "ToolBar",
        50022 => "ToolTip",
        50023 => "Tree",
        50024 => "TreeItem",
        50025 => "Custom",
        50026 => "Group",
        50027 => "Thumb",
        50028 => "DataGrid",
        50029 => "DataItem",
        50030 => "Document",
        50031 => "SplitButton",
        50032 => "Window",
        50033 => "Pane",
        50034 => "Header",
        50035 => "HeaderItem",
        50036 => "Table",
        50037 => "TitleBar",
        50038 => "Separator",
        _ => "Unknown",
    }
}

/// Returns true if a UIA control type is directly interactive or carries useful text context.
pub fn is_relevant_control_type(id: i32) -> bool {
    matches!(
        id,
        50000 // Button
        | 50002 // CheckBox
        | 50003 // ComboBox
        | 50004 // Edit
        | 50005 // Hyperlink
        | 50007 // ListItem
        | 50011 // MenuItem
        | 50013 // RadioButton
        | 50015 // Slider
        | 50019 // TabItem
        | 50020 // Text
        | 50024 // TreeItem
        | 50029 // DataItem
        | 50030 // Document
        | 50031 // SplitButton
    )
}

/// Captures the foreground window info and walks its Windows UI Automation control tree
/// breadth-first up to `max_elements` interactive controls.
pub fn capture_uia_snapshot(
    monitor: &MonitorInfo,
    max_elements: usize,
) -> (Option<ForegroundWindowInfo>, Vec<UiaElementInfo>) {
    let fg = get_foreground_window_info();
    let max_elements = max_elements.clamp(1, 200);

    #[cfg(windows)]
    {
        use std::collections::VecDeque;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::System::Com::{
            CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
            COINIT_MULTITHREADED,
        };
        use windows::Win32::UI::Accessibility::{
            CUIAutomation, IUIAutomation, IUIAutomationElement,
        };

        let Some(ref fg_info) = fg else {
            return (None, Vec::new());
        };

        let elements = unsafe {
            let com_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            let should_uninit = com_hr.is_ok();

            let collected = (|| -> Vec<UiaElementInfo> {
                let Ok(uia): Result<IUIAutomation, _> =
                    CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                else {
                    return Vec::new();
                };

                let hwnd = HWND(fg_info.hwnd as *mut core::ffi::c_void);
                let Ok(root) = uia.ElementFromHandle(hwnd) else {
                    return Vec::new();
                };
                let Ok(walker) = uia.ControlViewWalker() else {
                    return Vec::new();
                };

                let mut result = Vec::with_capacity(max_elements.min(64));
                let mut queue: VecDeque<(IUIAutomationElement, usize)> = VecDeque::new();
                queue.push_back((root, 0));

                let mut visited = 0usize;
                let max_visited = max_elements * 8;
                const MAX_DEPTH: usize = 8;

                while let Some((elem, depth)) = queue.pop_front() {
                    if result.len() >= max_elements || visited >= max_visited {
                        break;
                    }
                    visited += 1;

                    let ctrl_id = elem.CurrentControlType().map(|c| c.0 as i32).unwrap_or(0);
                    let is_offscreen = elem
                        .CurrentIsOffscreen()
                        .map(|b| b.as_bool())
                        .unwrap_or(false);

                    if !is_offscreen && is_relevant_control_type(ctrl_id) {
                        if let Ok(rect) = elem.CurrentBoundingRectangle() {
                            let w = rect.right - rect.left;
                            let h = rect.bottom - rect.top;
                            // Only include visible non-degenerate rectangles intersecting the monitor
                            let mon_right = monitor.left + monitor.width;
                            let mon_bottom = monitor.top + monitor.height;
                            if w >= 4
                                && h >= 4
                                && rect.right > monitor.left
                                && rect.left < mon_right
                                && rect.bottom > monitor.top
                                && rect.top < mon_bottom
                            {
                                let name = elem
                                    .CurrentName()
                                    .map(|s| s.to_string())
                                    .unwrap_or_default();
                                let automation_id = elem
                                    .CurrentAutomationId()
                                    .map(|s| s.to_string())
                                    .unwrap_or_default();
                                let is_enabled = elem
                                    .CurrentIsEnabled()
                                    .map(|b| b.as_bool())
                                    .unwrap_or(true);

                                // Skip unnamed plain Text nodes to save tokens
                                if !(ctrl_id == 50020 && name.trim().is_empty()) {
                                    let (x1n, y1n) = physical_to_norm(rect.left, rect.top, monitor);
                                    let (x2n, y2n) =
                                        physical_to_norm(rect.right, rect.bottom, monitor);
                                    result.push(UiaElementInfo {
                                        name: name.chars().take(120).collect(),
                                        control_type: control_type_name(ctrl_id).to_string(),
                                        automation_id: automation_id.chars().take(80).collect(),
                                        bbox_norm: [x1n, y1n, x2n, y2n],
                                        bbox_px: [rect.left, rect.top, rect.right, rect.bottom],
                                        is_enabled,
                                    });
                                }
                            }
                        }
                    }

                    if depth < MAX_DEPTH {
                        if let Ok(mut child) = walker.GetFirstChildElement(&elem) {
                            let mut siblings = 0usize;
                            loop {
                                queue.push_back((child.clone(), depth + 1));
                                siblings += 1;
                                if siblings >= 64 {
                                    break;
                                }
                                match walker.GetNextSiblingElement(&child) {
                                    Ok(next) => child = next,
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                }
                result
            })();

            if should_uninit {
                CoUninitialize();
            }
            collected
        };

        (fg, elements)
    }

    #[cfg(not(windows))]
    {
        let _ = (monitor, max_elements);
        (fg, Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_uia_control_types() {
        assert_eq!(control_type_name(50000), "Button");
        assert_eq!(control_type_name(50004), "Edit");
        assert_eq!(control_type_name(50011), "MenuItem");
        assert!(is_relevant_control_type(50000));
        assert!(!is_relevant_control_type(50038)); // Separator
    }

    #[test]
    fn foreground_window_query_does_not_panic() {
        let _ = get_foreground_window_info();
    }
}
