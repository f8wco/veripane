use std::sync::Arc;
use std::time::Duration;

use tracing::{info, warn};

use crate::dpi::{norm_to_physical, physical_to_virtual_absolute};
use crate::protocol::{Action, MonitorInfo, MouseButton, VirtualDesktopInfo};
use crate::safety::SafetyController;

/// Outcome of executing (or dry-run simulating) a single Action.
#[derive(Debug, Clone)]
pub struct ExecutionOutcome {
    pub ok: bool,
    pub dry_run: bool,
    pub blocked_by_emergency_stop: bool,
    pub message: String,
}

/// Win32 `SendInput`-based low-level input executor with mandatory `EMERGENCY_STOP`
/// pre-checks and a safe `dry_run` mode that never sends OS input events.
pub struct InputExecutor {
    dry_run: bool,
    monitor: MonitorInfo,
    virtual_desktop: VirtualDesktopInfo,
    safety: Arc<SafetyController>,
}

impl InputExecutor {
    pub fn new(
        dry_run: bool,
        monitor: MonitorInfo,
        virtual_desktop: VirtualDesktopInfo,
        safety: Arc<SafetyController>,
    ) -> Self {
        Self {
            dry_run,
            monitor,
            virtual_desktop,
            safety,
        }
    }

    pub fn is_dry_run(&self) -> bool {
        self.dry_run
    }

    /// Executes an action safely. Checks `EMERGENCY_STOP` before every OS injection step.
    pub fn execute(&self, action: &Action) -> ExecutionOutcome {
        if self.safety.is_stopped() {
            if !self.dry_run {
                release_all_modifiers();
            }
            return ExecutionOutcome {
                ok: false,
                dry_run: self.dry_run,
                blocked_by_emergency_stop: true,
                message: "Blocked: EMERGENCY_STOP is active".to_string(),
            };
        }

        if self.dry_run {
            return self.simulate_dry_run(action);
        }

        #[cfg(windows)]
        {
            match self.execute_win32(action) {
                Ok(msg) => ExecutionOutcome {
                    ok: true,
                    dry_run: false,
                    blocked_by_emergency_stop: false,
                    message: msg,
                },
                Err(ExecError::EmergencyStop) => {
                    release_all_modifiers();
                    ExecutionOutcome {
                        ok: false,
                        dry_run: false,
                        blocked_by_emergency_stop: true,
                        message: "Aborted mid-action: EMERGENCY_STOP triggered (modifiers released)"
                            .to_string(),
                    }
                }
                Err(ExecError::Invalid(msg)) => ExecutionOutcome {
                    ok: false,
                    dry_run: false,
                    blocked_by_emergency_stop: false,
                    message: msg,
                },
            }
        }

        #[cfg(not(windows))]
        {
            self.simulate_dry_run(action)
        }
    }

    fn simulate_dry_run(&self, action: &Action) -> ExecutionOutcome {
        match action {
            Action::Move { x, y } => {
                let (px, py) = norm_to_physical(*x, *y, &self.monitor);
                let (ax, ay) = physical_to_virtual_absolute(px, py, &self.virtual_desktop);
                info!(x, y, px, py, ax, ay, "[DRY-RUN] move");
                ExecutionOutcome {
                    ok: true,
                    dry_run: true,
                    blocked_by_emergency_stop: false,
                    message: format!("[dry-run] move physical=({px},{py}) abs=({ax},{ay})"),
                }
            }
            Action::Click {
                x,
                y,
                button,
                clicks,
            } => {
                let (px, py) = norm_to_physical(*x, *y, &self.monitor);
                let (ax, ay) = physical_to_virtual_absolute(px, py, &self.virtual_desktop);
                info!(?button, clicks, px, py, ax, ay, "[DRY-RUN] click");
                ExecutionOutcome {
                    ok: true,
                    dry_run: true,
                    blocked_by_emergency_stop: false,
                    message: format!(
                        "[dry-run] click button={button:?} x{clicks} physical=({px},{py}) abs=({ax},{ay})"
                    ),
                }
            }
            Action::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                duration_ms,
            } => {
                let (sx, sy) = norm_to_physical(*from_x, *from_y, &self.monitor);
                let (ex, ey) = norm_to_physical(*to_x, *to_y, &self.monitor);
                ExecutionOutcome {
                    ok: true,
                    dry_run: true,
                    blocked_by_emergency_stop: false,
                    message: format!(
                        "[dry-run] drag {button:?} ({sx},{sy})->({ex},{ey}) over {duration_ms}ms"
                    ),
                }
            }
            Action::Scroll {
                x,
                y,
                delta_x,
                delta_y,
            } => {
                let (px, py) = norm_to_physical(*x, *y, &self.monitor);
                ExecutionOutcome {
                    ok: true,
                    dry_run: true,
                    blocked_by_emergency_stop: false,
                    message: format!(
                        "[dry-run] scroll at ({px},{py}) dx={delta_x} dy={delta_y}"
                    ),
                }
            }
            Action::TypeText { text } => ExecutionOutcome {
                ok: true,
                dry_run: true,
                blocked_by_emergency_stop: false,
                message: format!("[dry-run] type_text ({} chars via KEYEVENTF_UNICODE)", text.chars().count()),
            },
            Action::Hotkey { keys } => {
                for k in keys {
                    if map_key_name_to_vk(k).is_none() {
                        return ExecutionOutcome {
                            ok: false,
                            dry_run: true,
                            blocked_by_emergency_stop: false,
                            message: format!("Unknown key in hotkey: '{k}'"),
                        };
                    }
                }
                ExecutionOutcome {
                    ok: true,
                    dry_run: true,
                    blocked_by_emergency_stop: false,
                    message: format!("[dry-run] hotkey {:?}", keys),
                }
            }
            Action::KeyPress { key } => {
                if map_key_name_to_vk(key).is_none() {
                    return ExecutionOutcome {
                        ok: false,
                        dry_run: true,
                        blocked_by_emergency_stop: false,
                        message: format!("Unknown key: '{key}'"),
                    };
                }
                ExecutionOutcome {
                    ok: true,
                    dry_run: true,
                    blocked_by_emergency_stop: false,
                    message: format!("[dry-run] key_press '{key}'"),
                }
            }
            Action::Wait { ms } => ExecutionOutcome {
                ok: true,
                dry_run: true,
                blocked_by_emergency_stop: false,
                message: format!("[dry-run] wait {ms}ms"),
            },
        }
    }

    #[cfg(windows)]
    fn execute_win32(&self, action: &Action) -> Result<String, ExecError> {
        match action {
            Action::Move { x, y } => {
                self.check_stop()?;
                let (px, py) = norm_to_physical(*x, *y, &self.monitor);
                let (ax, ay) = physical_to_virtual_absolute(px, py, &self.virtual_desktop);
                win32_send_mouse_abs(ax, ay, 0, 0)?;
                Ok(format!("moved to physical ({px},{py})"))
            }
            Action::Click {
                x,
                y,
                button,
                clicks,
            } => {
                let (px, py) = norm_to_physical(*x, *y, &self.monitor);
                let (ax, ay) = physical_to_virtual_absolute(px, py, &self.virtual_desktop);
                let (down_flag, up_flag) = mouse_button_flags(*button);
                let count = (*clicks).clamp(1, 3);
                for i in 0..count {
                    self.check_stop()?;
                    win32_send_mouse_abs(ax, ay, down_flag, 0)?;
                    std::thread::sleep(Duration::from_millis(12));
                    self.check_stop()?;
                    win32_send_mouse_abs(ax, ay, up_flag, 0)?;
                    if i + 1 < count {
                        std::thread::sleep(Duration::from_millis(45));
                    }
                }
                Ok(format!("clicked {button:?} x{count} at physical ({px},{py})"))
            }
            Action::Drag {
                from_x,
                from_y,
                to_x,
                to_y,
                button,
                duration_ms,
            } => {
                let (sx, sy) = norm_to_physical(*from_x, *from_y, &self.monitor);
                let (ex, ey) = norm_to_physical(*to_x, *to_y, &self.monitor);
                let (sax, say) = physical_to_virtual_absolute(sx, sy, &self.virtual_desktop);
                let (down_flag, up_flag) = mouse_button_flags(*button);

                self.check_stop()?;
                win32_send_mouse_abs(sax, say, down_flag, 0)?;

                let steps = ((*duration_ms / 16).clamp(4, 60)) as i32;
                let step_sleep = Duration::from_millis((*duration_ms as u64 / steps as u64).max(8));

                for step in 1..=steps {
                    if self.safety.is_stopped() {
                        // Release mouse button before aborting so drag never gets stuck!
                        let (cx, cy) = (
                            sx + (ex - sx) * step / steps,
                            sy + (ey - sy) * step / steps,
                        );
                        let (cax, cay) =
                            physical_to_virtual_absolute(cx, cy, &self.virtual_desktop);
                        let _ = win32_send_mouse_abs(cax, cay, up_flag, 0);
                        return Err(ExecError::EmergencyStop);
                    }
                    let cx = sx + (ex - sx) * step / steps;
                    let cy = sy + (ey - sy) * step / steps;
                    let (cax, cay) = physical_to_virtual_absolute(cx, cy, &self.virtual_desktop);
                    win32_send_mouse_abs(cax, cay, 0, 0)?;
                    std::thread::sleep(step_sleep);
                }

                let (eax, eay) = physical_to_virtual_absolute(ex, ey, &self.virtual_desktop);
                win32_send_mouse_abs(eax, eay, up_flag, 0)?;
                Ok(format!("dragged ({sx},{sy})->({ex},{ey})"))
            }
            Action::Scroll {
                x,
                y,
                delta_x,
                delta_y,
            } => {
                self.check_stop()?;
                let (px, py) = norm_to_physical(*x, *y, &self.monitor);
                let (ax, ay) = physical_to_virtual_absolute(px, py, &self.virtual_desktop);
                win32_send_mouse_abs(ax, ay, 0, 0)?;
                if *delta_y != 0 {
                    win32_send_wheel(*delta_y, false)?;
                }
                if *delta_x != 0 {
                    win32_send_wheel(*delta_x, true)?;
                }
                Ok(format!("scrolled at ({px},{py}) dx={delta_x} dy={delta_y}"))
            }
            Action::TypeText { text } => {
                // Inject each UTF-16 code unit using KEYEVENTF_UNICODE with TSF-safe pacing
                for unit in text.encode_utf16() {
                    self.check_stop()?;
                    win32_send_unicode_unit(unit)?;
                    std::thread::sleep(Duration::from_millis(16));
                }
                Ok(format!("typed {} chars via KEYEVENTF_UNICODE", text.chars().count()))
            }
            Action::Hotkey { keys } => {
                let mut vks = Vec::with_capacity(keys.len());
                for k in keys {
                    let vk = map_key_name_to_vk(k)
                        .ok_or_else(|| ExecError::Invalid(format!("Unknown key: '{k}'")))?;
                    vks.push(vk);
                }
                let mut pressed = Vec::new();
                for &vk in &vks {
                    if self.safety.is_stopped() {
                        for &p in pressed.iter().rev() {
                            let _ = win32_send_key_vk(p, true);
                        }
                        return Err(ExecError::EmergencyStop);
                    }
                    win32_send_key_vk(vk, false)?;
                    pressed.push(vk);
                    std::thread::sleep(Duration::from_millis(12));
                }
                std::thread::sleep(Duration::from_millis(20));
                for &vk in pressed.iter().rev() {
                    let _ = win32_send_key_vk(vk, true);
                    std::thread::sleep(Duration::from_millis(8));
                }
                Ok(format!("sent hotkey {:?}", keys))
            }
            Action::KeyPress { key } => {
                self.check_stop()?;
                let vk = map_key_name_to_vk(key)
                    .ok_or_else(|| ExecError::Invalid(format!("Unknown key: '{key}'")))?;
                win32_send_key_vk(vk, false)?;
                std::thread::sleep(Duration::from_millis(15));
                win32_send_key_vk(vk, true)?;
                Ok(format!("pressed key '{key}'"))
            }
            Action::Wait { ms } => {
                let capped = (*ms).min(10_000);
                let mut elapsed = 0u64;
                while elapsed < capped {
                    self.check_stop()?;
                    let chunk = (capped - elapsed).min(50);
                    std::thread::sleep(Duration::from_millis(chunk));
                    elapsed += chunk;
                }
                Ok(format!("waited {capped}ms"))
            }
        }
    }

    #[cfg(windows)]
    fn check_stop(&self) -> Result<(), ExecError> {
        if self.safety.is_stopped() {
            Err(ExecError::EmergencyStop)
        } else {
            Ok(())
        }
    }
}

#[cfg(windows)]
enum ExecError {
    EmergencyStop,
    Invalid(String),
}

/// Maps human-readable key names (used in JSON hotkeys) to Windows Virtual-Key codes.
pub fn map_key_name_to_vk(name: &str) -> Option<u16> {
    let lower = name.trim().to_ascii_lowercase();
    let vk: u16 = match lower.as_str() {
        "ctrl" | "control" | "lctrl" => 0xA2,   // VK_LCONTROL
        "rctrl" => 0xA3,                         // VK_RCONTROL
        "shift" | "lshift" => 0xA0,              // VK_LSHIFT
        "rshift" => 0xA1,                        // VK_RSHIFT
        "alt" | "lalt" | "menu" => 0xA4,         // VK_LMENU
        "ralt" => 0xA5,                          // VK_RMENU
        "win" | "lwin" | "meta" | "super" => 0x5B, // VK_LWIN
        "rwin" => 0x5C,
        "enter" | "return" => 0x0D,
        "tab" => 0x09,
        "esc" | "escape" => 0x1B,
        "space" => 0x20,
        "backspace" | "bs" => 0x08,
        "delete" | "del" => 0x2E,
        "insert" | "ins" => 0x2D,
        "home" => 0x24,
        "end" => 0x23,
        "pageup" | "pgup" => 0x21,
        "pagedown" | "pgdn" => 0x22,
        "left" => 0x25,
        "up" => 0x26,
        "right" => 0x27,
        "down" => 0x28,
        "printscreen" | "prtsc" => 0x2C,
        "multiply" => 0x6A,
        "add" => 0x6B,
        "subtract" => 0x6D,
        "decimal" => 0x6E,
        "divide" => 0x6F,
        "f1" => 0x70,
        "f2" => 0x71,
        "f3" => 0x72,
        "f4" => 0x73,
        "f5" => 0x74,
        "f6" => 0x75,
        "f7" => 0x76,
        "f8" => 0x77,
        "f9" => 0x78,
        "f10" => 0x79,
        "f11" => 0x7A,
        "f12" => 0x7B,
        s if s.len() == 1 => {
            let b = s.as_bytes()[0];
            if b.is_ascii_lowercase() {
                (b - b'a' + 0x41) as u16
            } else if b.is_ascii_digit() {
                b as u16
            } else {
                match b {
                    b'-' => 0xBD,
                    b'=' => 0xBB,
                    b'[' => 0xDB,
                    b']' => 0xDD,
                    b';' => 0xBA,
                    b'\'' => 0xDE,
                    b',' => 0xBC,
                    b'.' => 0xBE,
                    b'/' => 0xBF,
                    b'\\' => 0xDC,
                    b'`' => 0xC0,
                    _ => return None,
                }
            }
        }
        _ => return None,
    };
    Some(vk)
}

/// Immediately releases all modifier keys via `SendInput` to prevent stuck Ctrl/Shift/Alt/Win
/// when EMERGENCY_STOP interrupts an active hotkey sequence.
pub fn release_all_modifiers() {
    #[cfg(windows)]
    {
        const MODIFIERS: [u16; 8] = [
            0xA2, // VK_LCONTROL
            0xA3, // VK_RCONTROL
            0xA0, // VK_LSHIFT
            0xA1, // VK_RSHIFT
            0xA4, // VK_LMENU
            0xA5, // VK_RMENU
            0x5B, // VK_LWIN
            0x5C, // VK_RWIN
        ];
        for vk in MODIFIERS {
            let _ = win32_send_key_vk(vk, true);
        }
        warn!("Released all keyboard modifiers following EMERGENCY_STOP");
    }
}

#[cfg(windows)]
fn mouse_button_flags(button: MouseButton) -> (u32, u32) {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
        MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
    };
    match button {
        MouseButton::Left => (MOUSEEVENTF_LEFTDOWN.0, MOUSEEVENTF_LEFTUP.0),
        MouseButton::Right => (MOUSEEVENTF_RIGHTDOWN.0, MOUSEEVENTF_RIGHTUP.0),
        MouseButton::Middle => (MOUSEEVENTF_MIDDLEDOWN.0, MOUSEEVENTF_MIDDLEUP.0),
    }
}

#[cfg(windows)]
fn win32_send_mouse_abs(abs_x: i32, abs_y: i32, extra_flags: u32, mouse_data: u32) -> Result<(), ExecError> {
    use std::mem::size_of;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_MOVE,
        MOUSEEVENTF_VIRTUALDESK, MOUSEINPUT, MOUSE_EVENT_FLAGS,
    };
    let flags = MOUSEEVENTF_MOVE.0 | MOUSEEVENTF_ABSOLUTE.0 | MOUSEEVENTF_VIRTUALDESK.0 | extra_flags;
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: abs_x,
                dy: abs_y,
                mouseData: mouse_data,
                dwFlags: MOUSE_EVENT_FLAGS(flags),
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(ExecError::Invalid("SendInput(mouse) returned 0 (possibly blocked by UIPI)".into()));
    }
    Ok(())
}

#[cfg(windows)]
fn win32_send_wheel(delta: i32, horizontal: bool) -> Result<(), ExecError> {
    use std::mem::size_of;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_MOUSE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_WHEEL, MOUSEINPUT,
    };
    let flag = if horizontal {
        MOUSEEVENTF_HWHEEL
    } else {
        MOUSEEVENTF_WHEEL
    };
    let input = INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: delta as u32,
                dwFlags: flag,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(ExecError::Invalid("SendInput(wheel) returned 0".into()));
    }
    Ok(())
}

#[cfg(windows)]
fn win32_send_unicode_unit(utf16_unit: u16) -> Result<(), ExecError> {
    use std::mem::size_of;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
        VIRTUAL_KEY,
    };
    let down = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: utf16_unit,
                dwFlags: KEYEVENTF_UNICODE,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    if unsafe { SendInput(&[down], size_of::<INPUT>() as i32) } != 1 {
        return Err(ExecError::Invalid("SendInput(unicode down) failed".into()));
    }
    std::thread::sleep(Duration::from_millis(4));

    let up = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: utf16_unit,
                dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    if unsafe { SendInput(&[up], size_of::<INPUT>() as i32) } != 1 {
        return Err(ExecError::Invalid("SendInput(unicode up) failed".into()));
    }
    Ok(())
}

#[cfg(windows)]
fn win32_send_key_vk(vk: u16, key_up: bool) -> Result<(), ExecError> {
    use std::mem::size_of;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        MapVirtualKeyW, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
        KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MAPVK_VK_TO_VSC, VIRTUAL_KEY,
    };
    let scan = unsafe { MapVirtualKeyW(vk as u32, MAPVK_VK_TO_VSC) } as u16;
    let is_extended = matches!(
        vk,
        0x21..=0x28 | 0x2D | 0x2E | 0x5B | 0x5C | 0xA3 | 0xA5
    );

    let mut flags = KEYBD_EVENT_FLAGS(0);
    if scan != 0 {
        flags |= KEYEVENTF_SCANCODE;
    }
    if is_extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if key_up {
        flags |= KEYEVENTF_KEYUP;
    }

    let input = INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(vk),
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    };
    let sent = unsafe { SendInput(&[input], size_of::<INPUT>() as i32) };
    if sent != 1 {
        return Err(ExecError::Invalid("SendInput(key) failed".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::SafetyReason;
    use parking_lot::Mutex;

    /// Serializes unit tests that mutate the process-global `EMERGENCY_STOP` AtomicBool.
    static TEST_ESTOP_LOCK: Mutex<()> = Mutex::new(());

    fn test_executor() -> (InputExecutor, Arc<SafetyController>) {
        let safety = SafetyController::new(14, 1000);
        safety.reset();
        let mon = MonitorInfo {
            index: 0,
            left: 0,
            top: 0,
            width: 2560,
            height: 1440,
            dpi_x: 144,
            dpi_y: 144,
            is_primary: true,
        };
        let vdesk = VirtualDesktopInfo {
            left: 0,
            top: 0,
            width: 2560,
            height: 1440,
        };
        (InputExecutor::new(true, mon, vdesk, Arc::clone(&safety)), safety)
    }

    #[test]
    fn dry_run_blocks_immediately_when_emergency_stop_is_active() {
        let _guard = TEST_ESTOP_LOCK.lock();
        let (exec, safety) = test_executor();
        safety.trigger_stop(SafetyReason::ManualStop);
        let res = exec.execute(&Action::Click {
            x: 500,
            y: 500,
            button: MouseButton::Left,
            clicks: 1,
        });
        safety.reset();
        assert!(!res.ok);
        assert!(res.blocked_by_emergency_stop);
    }

    #[test]
    fn dry_run_simulates_click_and_unicode_and_validates_hotkeys() {
        let _guard = TEST_ESTOP_LOCK.lock();
        let (exec, _) = test_executor();
        let click = exec.execute(&Action::Click {
            x: 500,
            y: 500,
            button: MouseButton::Left,
            clicks: 1,
        });
        assert!(click.ok);
        assert!(click.dry_run);

        let cn = exec.execute(&Action::TypeText {
            text: "你好 VeriPane".into(),
        });
        assert!(cn.ok);

        let hk = exec.execute(&Action::Hotkey {
            keys: vec!["ctrl".into(), "s".into()],
        });
        assert!(hk.ok);

        let bad_hk = exec.execute(&Action::Hotkey {
            keys: vec!["ctrl".into(), "nonexistent_key".into()],
        });
        assert!(!bad_hk.ok);
    }

    #[test]
    fn key_name_mapping_covers_modifiers_and_alphanumeric() {
        assert_eq!(map_key_name_to_vk("ctrl"), Some(0xA2));
        assert_eq!(map_key_name_to_vk("Shift"), Some(0xA0));
        assert_eq!(map_key_name_to_vk("a"), Some(0x41));
        assert_eq!(map_key_name_to_vk("f5"), Some(0x74));
        assert_eq!(map_key_name_to_vk("unknown"), None);
    }
}
