"""MCP Computer-Use Server Plugin for external AI tools (Claude / Codex / Gemini / Antigravity / 甜豆).

Exposes live desktop vision, Windows IUIAutomation control inspection, 4-tier session
authorization, multi-step / fast-path / action-memory execution, voice command entry,
hardware kill-switch control, interactive local desktop reset HUD, and structured JSONL
audit logs over MCP (stdio / SSE / Streamable HTTP).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any

from pydantic import Field, ValidationError

from veripane_brain import get_build_version
from veripane_brain.audit import AuditLogger
from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.clipboard_ops import (
    ClipboardOpsSpec,
    execute_clipboard_ops,
    parse_clipboard_ops_spec,
)
from veripane_brain.config import BrainConfig
from veripane_brain.fast_path import CrossAppOrchestrator, parse_calculator_display_number
from veripane_brain.file_dialog import (
    FileDialogSpec,
    execute_file_dialog,
    parse_file_dialog_spec,
)
from veripane_brain.gatekeeper import DANGER_CATEGORY_LABELS, GateVerdict, PreActionGatekeeper
from veripane_brain.ipc_client import CoreIpcClient
from veripane_brain.local_consent import (
    ConsentHandler,
    build_danger_action_consent_request,
    build_one_time_auth_consent_request,
    build_reset_consent_request,
    build_session_consent_request,
    get_current_windows_session_id,
    prompt_local_desktop_consent,
)
from veripane_brain.local_hud import LocalDesktopResetHud
from veripane_brain.memory import ActionMemoryStore
from veripane_brain.models.factory import create_model_adapter
from veripane_brain.protocol import (
    ACTION_ADAPTER,
    Action,
    ClickAction,
    DragAction,
    ForegroundWindowInfo,
    HotkeyAction,
    MoveAction,
    OverlayState,
    TypeTextAction,
)
from veripane_brain.context_menu import (
    ContextMenuSpec,
    execute_context_menu,
    parse_context_menu_spec,
)
from veripane_brain.slider_control import (
    SetSliderSpec,
    execute_set_slider,
    parse_set_slider_spec,
)
from veripane_brain.tab_control import (
    SelectTabSpec,
    execute_select_tab,
    parse_select_tab_spec,
)
from veripane_brain.tree_control import (
    ExpandTreeSpec,
    execute_expand_tree,
    parse_expand_tree_spec,
)
from veripane_brain.menu_bar import (
    MenuBarSpec,
    execute_invoke_menu_bar,
    parse_menu_bar_spec,
)
from veripane_brain.control_state import (
    ReadAccessibilitySettingsSpec,
    ReadActiveDialogSpec,
    ReadActiveMenuSpec,
    ReadAudioStateSpec,
    ReadCaretPositionSpec,
    ReadClipboardMetaSpec,
    ReadControlStateSpec,
    ReadControlTreeSpec,
    ReadCursorStateSpec,
    ReadDefaultAppsSpec,
    ReadDiskSpaceSpec,
    ReadDisplayHdrAndNightlightSpec,
    ReadDisplayThemeSpec,
    ReadFocusedControlSpec,
    ReadGpuAndGraphicsAdaptersSpec,
    ReadInputDevicesSpec,
    ReadKeyboardStateSpec,
    ReadMediaAndCameraPrivacySpec,
    ReadNetworkStateSpec,
    ReadNotificationDndSpec,
    ReadOsAndHardwareProfileSpec,
    ReadPixelColorSpec,
    ReadPowerProfileSpec,
    ReadPrinterStatusSpec,
    ReadProcessListSpec,
    ReadProgressBarSpec,
    ReadScreenOrientationSpec,
    ReadScrollPositionSpec,
    ReadSecurityAndDefenderPostureSpec,
    ReadSleepAndDisplayTimeoutsSpec,
    ReadStatusBarSpec,
    ReadSystemLocaleSpec,
    ReadSystemMetricsSpec,
    ReadTextSelectionSpec,
    ReadTooltipSpec,
    ReadTrayIconsSpec,
    ReadVirtualDesktopSpec,
    ReadWindowStateSpec,
    ReadWindowZOrderSpec,
    ReadWindowsServicesSpec,
    ReadWindowsSessionInfoSpec,
    ReadWirelessAndBluetoothRadiosSpec,
    ReadFontAndClearTypeSettingsSpec,
    ReadTaskbarAndShellSettingsSpec,
    ReadCpuAndMemoryLoadSpec,
    ReadStartupAndBootPerformanceSpec,
    ReadUsbAndStorageTopologySpec,
    ReadDisplayDpiAndScalingProfileSpec,
    ReadScheduledMaintenanceAndUpdateStateSpec,
    ReadVirtualizationAndSandboxPostureSpec,
    ReadDisplayColorAndIcmProfileSpec,
    ReadWindowsTimeSyncAndClockHealthSpec,
    ReadWindowsClipboardAndShellHistoryPolicySpec,
    ReadWindowsFilesystemAndCodepagePostureSpec,
    execute_read_accessibility_settings,
    execute_read_active_dialog,
    execute_read_active_menu,
    execute_read_audio_state,
    execute_read_caret_position,
    execute_read_clipboard_meta,
    execute_read_control_state,
    execute_read_control_tree,
    execute_read_cursor_state,
    execute_read_default_apps,
    execute_read_disk_space,
    execute_read_display_hdr_and_nightlight,
    execute_read_display_theme,
    execute_read_focused_control,
    execute_read_gpu_and_graphics_adapters,
    execute_read_input_devices,
    execute_read_keyboard_state,
    execute_read_media_and_camera_privacy,
    execute_read_network_state,
    execute_read_notification_dnd,
    execute_read_os_and_hardware_profile,
    execute_read_pixel_color,
    execute_read_power_profile,
    execute_read_printer_status,
    execute_read_process_list,
    execute_read_progress_bar,
    execute_read_screen_orientation,
    execute_read_scroll_position,
    execute_read_security_and_defender_posture,
    execute_read_sleep_and_display_timeouts,
    execute_read_status_bar,
    execute_read_system_locale,
    execute_read_system_metrics,
    execute_read_text_selection,
    execute_read_tooltip,
    execute_read_tray_icons,
    execute_read_virtual_desktop,
    execute_read_window_state,
    execute_read_window_zorder,
    execute_read_windows_services,
    execute_read_windows_session_info,
    execute_read_wireless_and_bluetooth_radios,
    execute_read_font_and_cleartype_settings,
    execute_read_taskbar_and_shell_settings,
    execute_read_cpu_and_memory_load,
    execute_read_startup_and_boot_performance,
    execute_read_usb_and_storage_topology,
    execute_read_display_dpi_and_scaling_profile,
    execute_read_scheduled_maintenance_and_update_state,
    execute_read_virtualization_and_sandbox_posture,
    execute_read_display_color_and_icm_profile,
    execute_read_windows_time_sync_and_clock_health,
    execute_read_windows_clipboard_and_shell_history_policy,
    execute_read_windows_filesystem_and_codepage_posture,
    parse_read_accessibility_settings_spec,
    parse_read_active_dialog_spec,
    parse_read_active_menu_spec,
    parse_read_audio_state_spec,
    parse_read_caret_position_spec,
    parse_read_clipboard_meta_spec,
    parse_read_control_state_spec,
    parse_read_control_tree_spec,
    parse_read_cursor_state_spec,
    parse_read_default_apps_spec,
    parse_read_disk_space_spec,
    parse_read_display_hdr_and_nightlight_spec,
    parse_read_display_theme_spec,
    parse_read_focused_control_spec,
    parse_read_gpu_and_graphics_adapters_spec,
    parse_read_input_devices_spec,
    parse_read_keyboard_state_spec,
    parse_read_media_and_camera_privacy_spec,
    parse_read_network_state_spec,
    parse_read_notification_dnd_spec,
    parse_read_os_and_hardware_profile_spec,
    parse_read_pixel_color_spec,
    parse_read_power_profile_spec,
    parse_read_printer_status_spec,
    parse_read_process_list_spec,
    parse_read_progress_bar_spec,
    parse_read_screen_orientation_spec,
    parse_read_scroll_position_spec,
    parse_read_security_and_defender_posture_spec,
    parse_read_sleep_and_display_timeouts_spec,
    parse_read_status_bar_spec,
    parse_read_system_locale_spec,
    parse_read_system_metrics_spec,
    parse_read_text_selection_spec,
    parse_read_tooltip_spec,
    parse_read_tray_icons_spec,
    parse_read_virtual_desktop_spec,
    parse_read_window_state_spec,
    parse_read_window_zorder_spec,
    parse_read_windows_services_spec,
    parse_read_windows_session_info_spec,
    parse_read_wireless_and_bluetooth_radios_spec,
    parse_read_font_and_cleartype_settings_spec,
    parse_read_taskbar_and_shell_settings_spec,
    parse_read_cpu_and_memory_load_spec,
    parse_read_startup_and_boot_performance_spec,
    parse_read_usb_and_storage_topology_spec,
    parse_read_display_dpi_and_scaling_profile_spec,
    parse_read_scheduled_maintenance_and_update_state_spec,
    parse_read_virtualization_and_sandbox_posture_spec,
    parse_read_display_color_and_icm_profile_spec,
    parse_read_windows_time_sync_and_clock_health_spec,
    parse_read_windows_clipboard_and_shell_history_policy_spec,
    parse_read_windows_filesystem_and_codepage_posture_spec,
)
from veripane_brain.form_filler import (
    FillFormSpec,
    execute_fill_form,
    parse_fill_form_spec,
)
from veripane_brain.control_invoke import (
    FocusControlSpec,
    InvokeControlSpec,
    ScrollControlSpec,
    SelectListItemSpec,
    SetValueSpec,
    execute_focus_control,
    execute_invoke_control,
    execute_scroll_control,
    execute_select_list_item,
    execute_set_value,
    parse_focus_control_spec,
    parse_invoke_control_spec,
    parse_scroll_control_spec,
    parse_select_list_item_spec,
    parse_set_value_spec,
)
from veripane_brain.som import SomElement, build_som_elements, render_som_jpeg_base64
from veripane_brain.table_reader import (
    ReadTableSpec,
    execute_read_table,
    parse_read_table_spec,
)
from veripane_brain.text_grounding import (
    ClickTextSpec,
    DragTextSpec,
    HoverTextSpec,
    ReadTextSpec,
    ScrollUntilSpec,
    SelectOptionSpec,
    SetToggleSpec,
    TypeIntoSpec,
    execute_read_text,
    execute_scroll_until,
    execute_select_option,
    execute_set_toggle,
    parse_click_text_spec,
    parse_drag_text_spec,
    parse_hover_text_spec,
    parse_read_text_spec,
    parse_scroll_until_spec,
    parse_select_option_spec,
    parse_set_toggle_spec,
    parse_type_into_spec,
    resolve_click_text_target,
    resolve_drag_text_targets,
    resolve_hover_text_target,
    resolve_type_into_target,
)
from veripane_brain.verifier import (
    ActionExpectation,
    PostActionVerifier,
    parse_expectation,
    predict_flood_fill_coverage,
)
from veripane_brain.vision_brain import LocalVisualGroundingAdapter
from veripane_brain.voice import VoiceCommander, is_stop_phrase
from veripane_brain.wait_conditions import (
    AssertScreenSpec,
    WaitUntilSpec,
    execute_assert_screen,
    execute_wait_until,
    parse_assert_screen_spec,
    parse_wait_until_spec,
)
from veripane_brain.win_ocr import WinOcrEngine, ocr_boxes_to_uia_elements
from veripane_brain.window_manager import (
    CloseWindowSpec,
    FocusWindowSpec,
    LaunchAppSpec,
    ReadMonitorsSpec,
    ReadWindowListSpec,
    WindowArrangeSpec,
    WindowEntry,
    execute_close_window,
    execute_focus_window,
    execute_launch_app,
    execute_read_monitors,
    execute_read_window_list,
    execute_window_arrange,
    list_desktop_windows,
    parse_close_window_spec,
    parse_focus_window_spec,
    parse_launch_app_spec,
    parse_read_monitors_spec,
    parse_read_window_list_spec,
    parse_window_arrange_spec,
)

logger = logging.getLogger(__name__)

# O(1) semantic action parser dispatch & prebuilt module-level spec tuples (replaces 58-branch linear elif!)
_MCP_SEMANTIC_PARSERS: dict[str, Callable[..., Any]] = {
    "wait_until": parse_wait_until_spec,
    "assert_screen": parse_assert_screen_spec,
    "focus_window": parse_focus_window_spec,
    "window_arrange": parse_window_arrange_spec,
    "clipboard_ops": parse_clipboard_ops_spec,
    "file_dialog": parse_file_dialog_spec,
    "read_table": parse_read_table_spec,
    "context_menu": parse_context_menu_spec,
    "set_slider": parse_set_slider_spec,
    "select_tab": parse_select_tab_spec,
    "expand_tree": parse_expand_tree_spec,
    "invoke_menu_bar": parse_menu_bar_spec,
    "read_control_state": parse_read_control_state_spec,
    "read_focused_control": parse_read_focused_control_spec,
    "read_text_selection": parse_read_text_selection_spec,
    "read_control_tree": parse_read_control_tree_spec,
    "read_active_dialog": parse_read_active_dialog_spec,
    "read_caret_position": parse_read_caret_position_spec,
    "read_status_bar": parse_read_status_bar_spec,
    "read_pixel_color": parse_read_pixel_color_spec,
    "read_progress_bar": parse_read_progress_bar_spec,
    "read_tooltip": parse_read_tooltip_spec,
    "read_scroll_position": parse_read_scroll_position_spec,
    "read_cursor_state": parse_read_cursor_state_spec,
    "read_keyboard_state": parse_read_keyboard_state_spec,
    "read_system_metrics": parse_read_system_metrics_spec,
    "read_active_menu": parse_read_active_menu_spec,
    "read_window_state": parse_read_window_state_spec,
    "read_clipboard_meta": parse_read_clipboard_meta_spec,
    "read_audio_state": parse_read_audio_state_spec,
    "read_tray_icons": parse_read_tray_icons_spec,
    "read_network_state": parse_read_network_state_spec,
    "read_process_list": parse_read_process_list_spec,
    "read_disk_space": parse_read_disk_space_spec,
    "read_display_theme": parse_read_display_theme_spec,
    "read_system_locale": parse_read_system_locale_spec,
    "read_input_devices": parse_read_input_devices_spec,
    "read_screen_orientation": parse_read_screen_orientation_spec,
    "read_window_zorder": parse_read_window_zorder_spec,
    "read_power_profile": parse_read_power_profile_spec,
    "read_virtual_desktop": parse_read_virtual_desktop_spec,
    "read_notification_dnd": parse_read_notification_dnd_spec,
    "read_printer_status": parse_read_printer_status_spec,
    "read_accessibility_settings": parse_read_accessibility_settings_spec,
    "read_display_hdr_and_nightlight": parse_read_display_hdr_and_nightlight_spec,
    "read_windows_services": parse_read_windows_services_spec,
    "read_os_and_hardware_profile": parse_read_os_and_hardware_profile_spec,
    "read_default_apps": parse_read_default_apps_spec,
    "read_media_and_camera_privacy": parse_read_media_and_camera_privacy_spec,
    "read_sleep_and_display_timeouts": parse_read_sleep_and_display_timeouts_spec,
    "read_gpu_and_graphics_adapters": parse_read_gpu_and_graphics_adapters_spec,
    "read_security_and_defender_posture": parse_read_security_and_defender_posture_spec,
    "read_windows_session_info": parse_read_windows_session_info_spec,
    "read_wireless_and_bluetooth_radios": parse_read_wireless_and_bluetooth_radios_spec,
    "read_font_and_cleartype_settings": parse_read_font_and_cleartype_settings_spec,
    "read_taskbar_and_shell_settings": parse_read_taskbar_and_shell_settings_spec,
    "read_cpu_and_memory_load": parse_read_cpu_and_memory_load_spec,
    "read_startup_and_boot_performance": parse_read_startup_and_boot_performance_spec,
    "read_usb_and_storage_topology": parse_read_usb_and_storage_topology_spec,
    "read_display_dpi_and_scaling_profile": parse_read_display_dpi_and_scaling_profile_spec,
    "read_scheduled_maintenance_and_update_state": parse_read_scheduled_maintenance_and_update_state_spec,
    "read_virtualization_and_sandbox_posture": parse_read_virtualization_and_sandbox_posture_spec,
    "read_display_color_and_icm_profile": parse_read_display_color_and_icm_profile_spec,
    "read_windows_time_sync_and_clock_health": parse_read_windows_time_sync_and_clock_health_spec,
    "read_windows_clipboard_and_shell_history_policy": parse_read_windows_clipboard_and_shell_history_policy_spec,
    "read_windows_filesystem_and_codepage_posture": parse_read_windows_filesystem_and_codepage_posture_spec,
    "fill_form": parse_fill_form_spec,
    "read_window_list": parse_read_window_list_spec,
    "read_monitors": parse_read_monitors_spec,
    "invoke_control": parse_invoke_control_spec,
    "focus_control": parse_focus_control_spec,
    "set_value": parse_set_value_spec,
    "scroll_control": parse_scroll_control_spec,
    "select_list_item": parse_select_list_item_spec,
    "launch_app": parse_launch_app_spec,
    "close_window": parse_close_window_spec,
    "click_text": parse_click_text_spec,
    "hover_text": parse_hover_text_spec,
    "drag_text": parse_drag_text_spec,
    "set_toggle": parse_set_toggle_spec,
    "select_option": parse_select_option_spec,
    "type_into": parse_type_into_spec,
    "scroll_until": parse_scroll_until_spec,
    "read_text": parse_read_text_spec,
}

_READ_ONLY_SPEC_TYPES: tuple[type, ...] = (
    WaitUntilSpec,
    AssertScreenSpec,
    ReadTextSpec,
    ReadTableSpec,
    ReadControlStateSpec,
    ReadFocusedControlSpec,
    ReadTextSelectionSpec,
    ReadControlTreeSpec,
    ReadActiveDialogSpec,
    ReadCaretPositionSpec,
    ReadStatusBarSpec,
    ReadPixelColorSpec,
    ReadProgressBarSpec,
    ReadTooltipSpec,
    ReadScrollPositionSpec,
    ReadCursorStateSpec,
    ReadKeyboardStateSpec,
    ReadSystemMetricsSpec,
    ReadActiveMenuSpec,
    ReadWindowStateSpec,
    ReadClipboardMetaSpec,
    ReadAudioStateSpec,
    ReadTrayIconsSpec,
    ReadNetworkStateSpec,
    ReadProcessListSpec,
    ReadDiskSpaceSpec,
    ReadDisplayThemeSpec,
    ReadSystemLocaleSpec,
    ReadInputDevicesSpec,
    ReadScreenOrientationSpec,
    ReadWindowZOrderSpec,
    ReadPowerProfileSpec,
    ReadVirtualDesktopSpec,
    ReadNotificationDndSpec,
    ReadPrinterStatusSpec,
    ReadAccessibilitySettingsSpec,
    ReadDisplayHdrAndNightlightSpec,
    ReadWindowsServicesSpec,
    ReadOsAndHardwareProfileSpec,
    ReadDefaultAppsSpec,
    ReadMediaAndCameraPrivacySpec,
    ReadSleepAndDisplayTimeoutsSpec,
    ReadGpuAndGraphicsAdaptersSpec,
    ReadSecurityAndDefenderPostureSpec,
    ReadWindowsSessionInfoSpec,
    ReadWirelessAndBluetoothRadiosSpec,
    ReadFontAndClearTypeSettingsSpec,
    ReadTaskbarAndShellSettingsSpec,
    ReadCpuAndMemoryLoadSpec,
    ReadStartupAndBootPerformanceSpec,
    ReadUsbAndStorageTopologySpec,
    ReadDisplayDpiAndScalingProfileSpec,
    ReadScheduledMaintenanceAndUpdateStateSpec,
    ReadVirtualizationAndSandboxPostureSpec,
    ReadDisplayColorAndIcmProfileSpec,
    ReadWindowsTimeSyncAndClockHealthSpec,
    ReadWindowsClipboardAndShellHistoryPolicySpec,
    ReadWindowsFilesystemAndCodepagePostureSpec,
    ReadWindowListSpec,
    ReadMonitorsSpec,
)

_SELF_GROUNDING_SPEC_TYPES: tuple[type, ...] = (
    AssertScreenSpec,
    FocusWindowSpec,
    WindowArrangeSpec,
    ClipboardOpsSpec,
    FileDialogSpec,
    ReadTableSpec,
    ReadControlStateSpec,
    ReadFocusedControlSpec,
    ReadTextSelectionSpec,
    ReadControlTreeSpec,
    ReadActiveDialogSpec,
    ReadCaretPositionSpec,
    ReadStatusBarSpec,
    ReadPixelColorSpec,
    ReadProgressBarSpec,
    ReadTooltipSpec,
    ReadScrollPositionSpec,
    ReadCursorStateSpec,
    ReadKeyboardStateSpec,
    ReadSystemMetricsSpec,
    ReadActiveMenuSpec,
    ReadWindowStateSpec,
    ReadClipboardMetaSpec,
    ReadAudioStateSpec,
    ReadTrayIconsSpec,
    ReadNetworkStateSpec,
    ReadProcessListSpec,
    ReadDiskSpaceSpec,
    ReadDisplayThemeSpec,
    ReadSystemLocaleSpec,
    ReadInputDevicesSpec,
    ReadScreenOrientationSpec,
    ReadWindowZOrderSpec,
    ReadPowerProfileSpec,
    ReadVirtualDesktopSpec,
    ReadNotificationDndSpec,
    ReadPrinterStatusSpec,
    ReadAccessibilitySettingsSpec,
    ReadDisplayHdrAndNightlightSpec,
    ReadWindowsServicesSpec,
    ReadOsAndHardwareProfileSpec,
    ReadDefaultAppsSpec,
    ReadMediaAndCameraPrivacySpec,
    ReadSleepAndDisplayTimeoutsSpec,
    ReadGpuAndGraphicsAdaptersSpec,
    ReadSecurityAndDefenderPostureSpec,
    ReadWindowsSessionInfoSpec,
    ReadWirelessAndBluetoothRadiosSpec,
    ReadFontAndClearTypeSettingsSpec,
    ReadTaskbarAndShellSettingsSpec,
    ReadCpuAndMemoryLoadSpec,
    ReadStartupAndBootPerformanceSpec,
    ReadUsbAndStorageTopologySpec,
    ReadDisplayDpiAndScalingProfileSpec,
    ReadScheduledMaintenanceAndUpdateStateSpec,
    ReadVirtualizationAndSandboxPostureSpec,
    ReadDisplayColorAndIcmProfileSpec,
    ReadWindowsTimeSyncAndClockHealthSpec,
    ReadWindowsClipboardAndShellHistoryPolicySpec,
    ReadWindowsFilesystemAndCodepagePostureSpec,
    ReadWindowListSpec,
    ReadMonitorsSpec,
    FillFormSpec,
    MenuBarSpec,
    InvokeControlSpec,
    FocusControlSpec,
    SetValueSpec,
    ScrollControlSpec,
    SelectListItemSpec,
    ContextMenuSpec,
    SetSliderSpec,
    SelectTabSpec,
    ExpandTreeSpec,
    LaunchAppSpec,
    CloseWindowSpec,
    ClickTextSpec,
    HoverTextSpec,
    DragTextSpec,
    SetToggleSpec,
    SelectOptionSpec,
    TypeIntoSpec,
    ScrollUntilSpec,
    ReadTextSpec,
)

# Friendly app name aliases for desktop_read_result target binding (Item #11)
_APP_PROCESS_ALIASES: dict[str, set[str]] = {
    "calculator": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calculatorapp": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calculatorapp.exe": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calc": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "calc.exe": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "计算器": {"calculatorapp.exe", "calc.exe", "applicationframehost.exe"},
    "notepad": {"notepad.exe"},
    "notepad.exe": {"notepad.exe"},
    "记事本": {"notepad.exe"},
    "edge": {"msedge.exe"},
    "msedge": {"msedge.exe"},
    "msedge.exe": {"msedge.exe"},
    "paint": {"mspaint.exe"},
    "mspaint": {"mspaint.exe"},
    "mspaint.exe": {"mspaint.exe"},
    "画图": {"mspaint.exe"},
}

_CALCULATOR_TITLE_HINTS = ("calculator", "计算器")

_WINDOW_CHROME_NAMES = frozenset(
    {
        "minimize",
        "maximize",
        "close",
        "restore",
        "system",
        "application",
        "最小化",
        "最大化",
        "关闭",
        "还原",
        "向下还原",
        "系统",
        "应用程序",
    }
)
_WINDOW_CHROME_AUTO_IDS = frozenset(
    {"Minimize", "Maximize", "Close", "Restore", "Minimize-Restore", "TitleBar", "MenuBar"}
)

_INTERACTIVE_UIA_TYPES = frozenset(
    {
        "Button",
        "Edit",
        "MenuItem",
        "TabItem",
        "Hyperlink",
        "CheckBox",
        "RadioButton",
        "ComboBox",
        "ListItem",
        "Slider",
        "TreeItem",
        "SplitButton",
    }
)

_ACTION_ITEM_JSON_SCHEMA: dict[str, Any] = {
    "oneOf": [
        {
            "title": "ClickAction",
            "type": "object",
            "required": ["kind", "x", "y"],
            "properties": {
                "kind": {"const": "click"},
                "x": {"type": "integer", "minimum": 0, "maximum": 1000},
                "y": {"type": "integer", "minimum": 0, "maximum": 1000},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "clicks": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
            },
        },
        {
            "title": "ClickByElementIdAction",
            "type": "object",
            "required": ["kind", "element_id"],
            "properties": {
                "kind": {"const": "click"},
                "element_id": {"type": "integer", "minimum": 1},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "clicks": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
            },
        },
        {
            "title": "ClickTextAction",
            "type": "object",
            "required": ["kind", "text"],
            "properties": {
                "kind": {"const": "click_text"},
                "text": {"type": "string", "minLength": 1, "description": "Visible button/control/Canvas text to locate and click."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "clicks": {"type": "integer", "minimum": 1, "maximum": 3, "default": 1},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "default": 2000},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
            },
        },
        {
            "title": "HoverTextAction",
            "type": "object",
            "required": ["kind", "text"],
            "properties": {
                "kind": {"const": "hover_text"},
                "text": {"type": "string", "minLength": 1, "description": "Visible control/menu/tooltip text to hover cursor over without clicking."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "default": 2000},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
                "dwell_ms": {"type": "integer", "minimum": 0, "maximum": 3000, "default": 0, "description": "Optional dwell time (ms) after moving cursor so tooltips/hover menus open."},
            },
        },
        {
            "title": "DragAction",
            "type": "object",
            "required": ["kind", "from_x", "from_y", "to_x", "to_y"],
            "properties": {
                "kind": {"const": "drag"},
                "from_x": {"type": "integer", "minimum": 0, "maximum": 1000},
                "from_y": {"type": "integer", "minimum": 0, "maximum": 1000},
                "to_x": {"type": "integer", "minimum": 0, "maximum": 1000},
                "to_y": {"type": "integer", "minimum": 0, "maximum": 1000},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "duration_ms": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 250},
            },
        },
        {
            "title": "DragTextAction",
            "type": "object",
            "required": ["kind", "from_text"],
            "properties": {
                "kind": {"const": "drag_text"},
                "from_text": {"type": "string", "minLength": 1, "description": "Visible start control/slider/item text to drag from."},
                "to_text": {"type": "string", "default": "", "description": "Optional visible destination text to drag onto."},
                "dx_norm": {"type": "integer", "minimum": -1000, "maximum": 1000, "default": 0, "description": "Optional relative horizontal offset in [0,1000] units."},
                "dy_norm": {"type": "integer", "minimum": -1000, "maximum": 1000, "default": 0, "description": "Optional relative vertical offset in [0,1000] units."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "from_index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "to_index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "button": {"type": "string", "enum": ["left", "right", "middle"], "default": "left"},
                "duration_ms": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 250},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "default": 2000},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
            },
        },
        {
            "title": "TypeTextAction",
            "type": "object",
            "required": ["kind", "text"],
            "properties": {
                "kind": {"const": "type_text"},
                "text": {"type": "string"},
                "submit": {"type": "boolean", "default": False},
            },
        },
        {
            "title": "TypeIntoAction",
            "type": "object",
            "required": ["kind", "target", "text"],
            "properties": {
                "kind": {"const": "type_into"},
                "target": {"type": "string", "minLength": 1, "description": "Visible input field name or adjacent label text."},
                "text": {"type": "string", "description": "Text to enter into the resolved input control."},
                "clear_first": {"type": "boolean", "default": True, "description": "Select-all + Backspace existing text before typing."},
                "submit": {"type": "boolean", "default": False, "description": "Press Enter after typing."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "default": 2000},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
            },
        },
        {
            "title": "SetToggleAction",
            "type": "object",
            "required": ["kind", "target", "state"],
            "properties": {
                "kind": {"const": "set_toggle"},
                "target": {"type": "string", "minLength": 1, "description": "Visible CheckBox / ToggleSwitch / RadioButton name or automation_id."},
                "state": {"oneOf": [{"type": "string", "enum": ["on", "off"]}, {"type": "boolean"}], "description": "Desired idempotent target state ('on'/'off' or true/false)."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "default": 2000},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
                "verify_state": {"type": "boolean", "default": True, "description": "Re-read COM UIA TogglePattern after clicking to verify state flipped."},
            },
        },
        {
            "title": "SelectOptionAction",
            "type": "object",
            "required": ["kind", "target", "option"],
            "properties": {
                "kind": {"const": "select_option"},
                "target": {"type": "string", "minLength": 1, "description": "Visible ComboBox / dropdown name, automation_id, or adjacent label text."},
                "option": {"type": "string", "minLength": 1, "description": "Desired dropdown option text to select idempotently."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "timeout_ms": {"type": "integer", "minimum": 0, "maximum": 15000, "default": 2500},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
                "verify_value": {"type": "boolean", "default": True, "description": "Re-read COM UIA ValuePattern after selecting to verify option changed."},
            },
        },
        {
            "title": "HotkeyAction",
            "type": "object",
            "required": ["kind", "keys"],
            "properties": {
                "kind": {"const": "hotkey"},
                "keys": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
        },
        {
            "title": "ScrollAction",
            "type": "object",
            "required": ["kind", "delta_y"],
            "properties": {
                "kind": {"const": "scroll"},
                "x": {"type": "integer", "minimum": 0, "maximum": 1000},
                "y": {"type": "integer", "minimum": 0, "maximum": 1000},
                "delta_y": {"type": "integer", "minimum": -5000, "maximum": 5000},
            },
        },
        {
            "title": "ScrollUntilAction",
            "type": "object",
            "required": ["kind", "value"],
            "properties": {
                "kind": {"const": "scroll_until"},
                "value": {"type": "string", "minLength": 1, "description": "Target text/pattern to scroll until visible via UIA or OCR."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "direction": {"type": "string", "enum": ["down", "up"], "default": "down"},
                "delta_y": {"type": "integer", "minimum": 60, "maximum": 2400, "default": 420},
                "max_scrolls": {"type": "integer", "minimum": 1, "maximum": 40, "default": 12},
                "step_wait_ms": {"type": "integer", "minimum": 50, "maximum": 2000, "default": 180},
                "x": {"type": "integer", "minimum": 0, "maximum": 1000},
                "y": {"type": "integer", "minimum": 0, "maximum": 1000},
                "stop_on_unchanged": {"type": "boolean", "default": True},
            },
        },
        {
            "title": "ReadTextAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_text"},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "filter": {"type": "string", "default": "", "description": "Optional text/regex filter to narrow returned strings."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "max_items": {"type": "integer", "minimum": 1, "maximum": 120, "default": 40},
                "require_match": {"type": "boolean", "default": False},
            },
        },
        {
            "title": "WaitAction",
            "type": "object",
            "required": ["kind", "ms"],
            "properties": {
                "kind": {"const": "wait"},
                "ms": {"type": "integer", "minimum": 0, "maximum": 10000},
            },
        },
        {
            "title": "WaitUntilAction",
            "type": "object",
            "required": ["kind", "condition"],
            "properties": {
                "kind": {"const": "wait_until"},
                "condition": {
                    "type": "string",
                    "enum": ["window_title", "process_name", "uia_text", "ocr_text", "screen_changed", "screen_stable"],
                },
                "value": {
                    "type": "string",
                    "description": "Target text/pattern (required for window_title, process_name, uia_text, ocr_text).",
                },
                "match_mode": {
                    "type": "string",
                    "enum": ["contains", "exact", "regex"],
                    "default": "contains",
                },
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 30000, "default": 5000},
                "poll_ms": {"type": "integer", "minimum": 30, "maximum": 500, "default": 60},
                "stable_ms": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 250},
                "min_change_ratio": {"type": "number", "minimum": 0.0005, "maximum": 1.0, "default": 0.005},
                "max_change_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.003},
                "negate": {"type": "boolean", "default": False},
            },
        },
        {
            "title": "AssertScreenAction",
            "type": "object",
            "required": ["kind", "condition", "value"],
            "properties": {
                "kind": {"const": "assert_screen"},
                "condition": {
                    "type": "string",
                    "enum": ["window_title", "process_name", "uia_text", "ocr_text", "window_open"],
                },
                "value": {"type": "string", "minLength": 1, "description": "Expected text/process/window pattern to assert immediately."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "negate": {"type": "boolean", "default": False, "description": "Invert assertion (pass when condition is NOT matched)."},
                "message": {"type": "string", "default": "", "description": "Optional human-readable label for assertion diagnostics."},
            },
        },
        {
            "title": "FocusWindowAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "focus_window"},
                "hwnd": {"type": "integer", "minimum": 1, "description": "Exact HWND from screen_observe(include_windows=True)."},
                "process_name": {"type": "string", "description": "Target process name or alias (e.g. 'notepad.exe', 'calculator')."},
                "title_contains": {"type": "string", "description": "Case-insensitive window title substring filter."},
                "restore_minimized": {"type": "boolean", "default": True},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 10000, "default": 1500},
            },
        },
        {
            "title": "LaunchAppAction",
            "type": "object",
            "required": ["kind", "app"],
            "properties": {
                "kind": {"const": "launch_app"},
                "app": {"type": "string", "minLength": 1, "description": "App alias or executable (e.g. 'notepad', 'calculator', 'charmap', 'msinfo32', 'paint')."},
                "args": {"type": "array", "items": {"type": "string"}, "maxItems": 20, "default": []},
                "reuse_existing": {"type": "boolean", "default": True, "description": "Focus an already-open window instead of spawning a duplicate."},
                "wait_ms": {"type": "integer", "minimum": 500, "maximum": 15000, "default": 5000},
                "focus": {"type": "boolean", "default": True},
            },
        },
        {
            "title": "CloseWindowAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "close_window"},
                "hwnd": {"type": "integer", "minimum": 1, "description": "Exact HWND from screen_observe(include_windows=True) or launch_app."},
                "process_name": {"type": "string", "description": "Target process name or alias (e.g. 'charmap.exe', 'notepad', 'calculator')."},
                "title_contains": {"type": "string", "description": "Case-insensitive window title substring filter."},
                "wait_ms": {"type": "integer", "minimum": 100, "maximum": 10000, "default": 2000},
                "allow_missing": {"type": "boolean", "default": False, "description": "Succeed with status='already_closed' if no matching window is open."},
            },
        },
        {
            "title": "WindowArrangeAction",
            "type": "object",
            "required": ["kind", "layout"],
            "properties": {
                "kind": {"const": "window_arrange"},
                "layout": {
                    "type": "string",
                    "enum": ["minimize", "maximize", "restore", "snap_left", "snap_right", "snap_top", "snap_bottom", "move_resize"],
                    "description": "Zero-coordinate window layout mapped onto the target monitor's taskbar-free work_area.",
                },
                "hwnd": {"type": "integer", "minimum": 1, "description": "Exact HWND from screen_observe(include_windows=True) or launch_app."},
                "process_name": {"type": "string", "description": "Target process name or alias (e.g. 'notepad.exe', 'msedge.exe')."},
                "title_contains": {"type": "string", "description": "Case-insensitive window title substring filter."},
                "monitor_index": {"type": "integer", "minimum": 0, "maximum": 16, "description": "Optional target monitor index from screen_observe(include_windows=True).monitors."},
                "rect_norm": {
                    "type": "array",
                    "items": {"type": "integer", "minimum": 0, "maximum": 1000},
                    "minItems": 4,
                    "maxItems": 4,
                    "description": "Normalized [x1, y1, x2, y2] within target monitor work_area (required only for layout='move_resize').",
                },
            },
        },
        {
            "title": "ClipboardOpsAction",
            "type": "object",
            "required": ["kind", "op"],
            "properties": {
                "kind": {"const": "clipboard_ops"},
                "op": {
                    "type": "string",
                    "enum": ["read", "write", "clear", "copy_selection"],
                    "description": "Deterministic zero-coordinate clipboard operation with Tier-3 secret/privacy redaction.",
                },
                "text": {"type": "string", "description": "Unicode text to write (required only when op='write')."},
                "max_chars": {"type": "integer", "minimum": 1, "maximum": 65536, "default": 8000},
                "timeout_ms": {"type": "integer", "minimum": 50, "maximum": 5000, "default": 600},
                "restore_clipboard": {"type": "boolean", "default": False, "description": "When op='copy_selection', restore prior clipboard text after extracting selection."},
            },
        },
        {
            "title": "FileDialogAction",
            "type": "object",
            "required": ["kind", "path", "mode"],
            "properties": {
                "kind": {"const": "file_dialog"},
                "path": {"type": "string", "minLength": 1, "description": "Target local file path to open or save via active Windows #32770 file dialog."},
                "mode": {"type": "string", "enum": ["open", "save"], "description": "Dialog operation mode ('open' or 'save')."},
                "overwrite": {"type": "boolean", "default": False, "description": "Allow overwriting an existing file on mode='save' (still requires Tier-2 local confirmation)."},
                "timeout_ms": {"type": "integer", "minimum": 500, "maximum": 15000, "default": 4000},
                "verify_file": {"type": "boolean", "default": True, "description": "Verify the saved file exists on disk after dialog closes (mode='save')."},
            },
        },
        {
            "title": "ReadTableAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_table"},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto", "description": "Cell extraction source ('auto' enriches single-column Win32 ListViews with offline Windows OCR)."},
                "max_rows": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "row_tolerance_norm": {"type": "integer", "minimum": 2, "maximum": 50, "default": 10},
                "filter": {"type": "string", "default": "", "description": "Optional row text/regex filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "include_headers": {"type": "boolean", "default": True},
                "require_match": {"type": "boolean", "default": False},
            },
        },
        {
            "title": "ContextMenuAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "context_menu"},
                "target": {"type": "string", "default": "", "description": "Visible control/text to right-click (leave empty to open focused control's menu via Shift+F10)."},
                "item": {"type": "string", "description": "Single menu item text to click (mutually exclusive with menu_path)."},
                "menu_path": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5, "description": "Multi-level submenu chain (hover intermediate items, click leaf)."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 10000, "default": 2000},
                "submenu_delay_ms": {"type": "integer", "minimum": 50, "maximum": 1500, "default": 220},
                "dismiss_on_miss": {"type": "boolean", "default": True},
            },
        },
        {
            "title": "SetSliderAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "set_slider"},
                "target": {"type": "string", "default": "", "description": "Slider label or automation_id (e.g. '大小', '不透明度', '缩放', 'Volume'); leave empty for primary foreground slider."},
                "value": {"type": "number", "description": "Exact numeric value inside [minimum, maximum] (mutually exclusive with percent)."},
                "percent": {"type": "number", "minimum": 0, "maximum": 100, "description": "Target percentage [0, 100] mapped onto slider range (mutually exclusive with value)."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "tolerance": {"type": "number", "minimum": 0, "maximum": 100, "default": 0.01},
                "clamp": {"type": "boolean", "default": True},
            },
        },
        {
            "title": "SelectTabAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "select_tab"},
                "target": {"type": "string", "default": "", "description": "Tab title or automation_id to switch to (optional if index is given)."},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0, "description": "Zero-based tab index (or match occurrence index when target is provided)."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
            },
        },
        {
            "title": "ExpandTreeAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "expand_tree"},
                "target": {"type": "string", "description": "Single TreeItem label to expand/collapse/select (mutually exclusive with path)."},
                "path": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 6, "description": "Multi-level TreeItem path (expands parent nodes automatically, then applies state to leaf)."},
                "state": {"type": "string", "enum": ["expand", "collapse", "select"], "default": "expand"},
                "select_target": {"type": "boolean", "default": False, "description": "Also select the target node after expanding/collapsing."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "step_delay_ms": {"type": "integer", "minimum": 0, "maximum": 1000, "default": 80},
            },
        },
        {
            "title": "InvokeMenuBarAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "invoke_menu_bar"},
                "menu_path": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5, "description": "Top-level MenuBar label followed by nested submenu/command labels (auto-normalizes mnemonics like '文件(F)' -> '文件', '&File' -> 'File')."},
                "path": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 5, "description": "Alias for menu_path (mutually exclusive with menu_path)."},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "open_only": {"type": "boolean", "default": False, "description": "Open menu levels without clicking the final item."},
                "include_system_menu": {"type": "boolean", "default": False, "description": "Include title-bar SystemMenuBar (skipped by default)."},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 10000, "default": 2000},
                "submenu_delay_ms": {"type": "integer", "minimum": 50, "maximum": 1500, "default": 220},
                "dismiss_on_miss": {"type": "boolean", "default": True},
            },
        },
        {
            "title": "ReadControlStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_control_state"},
                "target": {"type": "string", "description": "Control name or AutomationId to inspect (at least one of target/control_type/automation_id required)."},
                "control_type": {"type": "string", "description": "Optional UIA ControlType filter (e.g. Slider, TreeItem, CheckBox, TabItem, Button, Edit)."},
                "automation_id": {"type": "string", "description": "Optional AutomationId filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "require_match": {"type": "boolean", "default": True},
                "expect_enabled": {"type": "boolean"},
                "expect_toggle": {"type": "string", "enum": ["on", "off", "indeterminate"]},
                "expect_selected": {"type": "boolean"},
                "expect_expand_state": {"type": "string", "enum": ["collapsed", "expanded", "partially_expanded", "leaf"]},
                "expect_value_contains": {"type": "string"},
                "expect_range_min": {"type": "number"},
                "expect_range_max": {"type": "number"},
            },
        },
        {
            "title": "FillFormAction",
            "type": "object",
            "required": ["kind", "fields"],
            "properties": {
                "kind": {"const": "fill_form"},
                "fields": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 20,
                    "description": "Ordered list of form fields (target + value + optional field_type: auto/text/toggle/select/slider).",
                    "items": {
                        "type": "object",
                        "required": ["target", "value"],
                        "properties": {
                            "target": {"type": "string"},
                            "value": {},
                            "field_type": {"type": "string", "enum": ["auto", "text", "toggle", "select", "slider"], "default": "auto"},
                            "clear_first": {"type": "boolean", "default": True},
                            "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                            "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                        },
                    },
                },
                "submit_button": {"type": "string", "default": "", "description": "Optional submit button label clicked after all fields succeed (pre-audited before field #1!)."},
                "submit_match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "source": {"type": "string", "enum": ["auto", "uia", "ocr"], "default": "auto"},
                "timeout_ms": {"type": "integer", "minimum": 100, "maximum": 10000, "default": 2000},
                "stop_on_error": {"type": "boolean", "default": True},
            },
        },
        {
            "title": "ReadWindowListAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_window_list"},
                "process_name": {"type": "string", "default": "", "description": "Optional process name or friendly alias filter (e.g. notepad, edge, msinfo32)."},
                "title_contains": {"type": "string", "default": "", "description": "Optional public window title substring filter (never matches redacted Tier-3 titles)."},
                "include_minimized": {"type": "boolean", "default": True},
                "monitor_index": {"type": "integer", "minimum": 0, "maximum": 15},
                "max_windows": {"type": "integer", "minimum": 1, "maximum": 100, "default": 40},
                "require_match": {"type": "boolean", "default": False},
            },
        },
        {
            "title": "ReadMonitorsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_monitors"},
                "include_cursor": {"type": "boolean", "default": True, "description": "Include live physical cursor coordinates and active monitor index."},
                "primary_only": {"type": "boolean", "default": False, "description": "Return only the primary display entry."},
            },
        },
        {
            "title": "InvokeControlAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "invoke_control"},
                "target": {"type": "string", "default": "", "description": "Visible control label or AutomationId to match (e.g. '七', '等于', 'OK', 'Apply')."},
                "control_type": {"type": "string", "default": "", "description": "Optional UIA control type filter (e.g. Button, MenuItem, CheckBox, TabItem)."},
                "automation_id": {"type": "string", "default": "", "description": "Optional UIA AutomationId filter (e.g. num7Button, equalButton)."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "allow_pattern_fallback": {"type": "boolean", "default": True, "description": "Allow TogglePattern / SelectionItemPattern / ExpandCollapsePattern when InvokePattern is absent."},
                "fallback_click": {"type": "boolean", "default": False, "description": "Optionally fall back to physical SendInput click if no COM UIA pattern is exposed."},
                "post_delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
            },
        },
        {
            "title": "FocusControlAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "focus_control"},
                "target": {"type": "string", "default": "", "description": "Visible control label or AutomationId to focus (e.g. '查找什么', 'Search', 'Address')."},
                "control_type": {"type": "string", "default": "", "description": "Optional UIA control type filter (e.g. Edit, ComboBox, Button, Document; PasswordBox hard-denied)."},
                "automation_id": {"type": "string", "default": "", "description": "Optional UIA AutomationId filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "verify_focus": {"type": "boolean", "default": True, "description": "Verify CurrentHasKeyboardFocus == True after SetFocus()."},
                "fallback_click": {"type": "boolean", "default": False, "description": "Optionally fall back to physical click if control is not natively focusable."},
                "post_delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
            },
        },
        {
            "title": "SetValueAction",
            "type": "object",
            "required": ["kind", "value"],
            "properties": {
                "kind": {"const": "set_value"},
                "value": {"type": "string", "maxLength": 8000, "description": "Exact string to write via COM UIA ValuePattern.SetValue() (empty string clears the control)."},
                "target": {"type": "string", "default": "", "description": "Visible control label or AutomationId (e.g. '查找什么', 'File name', 'Address')."},
                "control_type": {"type": "string", "default": "", "description": "Optional UIA control type filter (Edit, ComboBox, Document, Spinner; PasswordBox hard-denied)."},
                "automation_id": {"type": "string", "default": "", "description": "Optional UIA AutomationId filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "verify_value": {"type": "boolean", "default": True, "description": "Verify ValuePattern.CurrentValue matches written string immediately after SetValue()."},
                "skip_if_unchanged": {"type": "boolean", "default": True, "description": "Idempotent fast-path: return already_at_value with 0 writes when CurrentValue already equals value."},
                "post_delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
            },
        },
        {
            "title": "ScrollControlAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "scroll_control"},
                "target": {"type": "string", "default": "", "description": "Optional scrollable container or target item label/AutomationId."},
                "control_type": {"type": "string", "default": "", "description": "Optional UIA control type filter (List, Tree, DataGrid, Document, Pane, ListItem, TreeItem, etc.)."},
                "automation_id": {"type": "string", "default": "", "description": "Optional UIA AutomationId filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "scroll_into_view": {"type": "boolean", "default": False, "description": "Use COM UIA ScrollItemPattern.ScrollIntoView() to bring a specific (including offscreen) item into view with zero cursor movement."},
                "vertical_percent": {"type": "number", "minimum": 0, "maximum": 100, "description": "Exact vertical scroll percentage [0..100] via COM UIA ScrollPattern.SetScrollPercent()."},
                "horizontal_percent": {"type": "number", "minimum": 0, "maximum": 100, "description": "Exact horizontal scroll percentage [0..100] via COM UIA ScrollPattern.SetScrollPercent()."},
                "direction": {"type": "string", "enum": ["down", "up", "right", "left"], "description": "Directional step scroll via COM UIA ScrollPattern.Scroll()."},
                "amount": {"type": "string", "enum": ["small", "large"], "default": "large", "description": "Step increment size (large = page, small = line)."},
                "count": {"type": "integer", "minimum": 1, "maximum": 50, "default": 1, "description": "Number of directional scroll steps."},
                "skip_if_unchanged": {"type": "boolean", "default": True, "description": "Idempotent fast-path: skip when already at requested percent (within 0.5%) or already in view."},
                "post_delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
            },
        },
        {
            "title": "ReadFocusedControlAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_focused_control"},
                "include_value": {"type": "boolean", "default": True, "description": "Read ValuePattern/TogglePattern/SelectionItemPattern of focused control (skipped on PasswordBox)."},
                "require_focused": {"type": "boolean", "default": True, "description": "Fail cleanly with status='not_focused' if GetFocusedElement() returns no element."},
                "expect_control_type": {"type": "string", "default": "", "description": "Optional inline assertion on focused control_type (case-insensitive, e.g. 'Edit', 'Button')."},
                "expect_name_contains": {"type": "string", "description": "Optional inline assertion that focused element name contains substring."},
                "expect_automation_id": {"type": "string", "default": "", "description": "Optional inline assertion on focused element AutomationId (case-insensitive)."},
                "expect_value_contains": {"type": "string", "description": "Optional inline assertion that focused element value contains substring."},
            },
        },
        {
            "title": "SelectListItemAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "select_list_item"},
                "target": {"type": "string", "default": "", "description": "Visible list/data/tree item label or AutomationId."},
                "control_type": {"type": "string", "default": "", "description": "Optional UIA control type filter (ListItem, DataItem, TreeItem, TabItem)."},
                "automation_id": {"type": "string", "default": "", "description": "Optional UIA AutomationId filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "mode": {"type": "string", "enum": ["select", "add", "remove"], "default": "select", "description": "SelectionItemPattern operation: exclusive Select(), multi-select AddToSelection(), or RemoveFromSelection()."},
                "scroll_into_view": {"type": "boolean", "default": True, "description": "Automatically invoke ScrollItemPattern.ScrollIntoView() when matched item is offscreen."},
                "verify_selected": {"type": "boolean", "default": True, "description": "Verify SelectionItemPattern.CurrentIsSelected matches requested mode immediately after mutation."},
                "skip_if_unchanged": {"type": "boolean", "default": True, "description": "Idempotent fast-path: return already_selected/already_unselected with 0 writes when already in requested state."},
                "post_delay_ms": {"type": "integer", "minimum": 0, "maximum": 5000, "default": 0},
            },
        },
        {
            "title": "ReadTextSelectionAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_text_selection"},
                "scope": {"type": "string", "enum": ["selection", "document", "both"], "default": "selection", "description": "Read highlighted selection (GetSelection), full document text (DocumentRange), or both in one COM UIA TextPattern call (zero clipboard disturbance)."},
                "max_chars": {"type": "integer", "minimum": 1, "maximum": 32000, "default": 8000},
                "normalize_newlines": {"type": "boolean", "default": True, "description": "Normalize CR/CRLF newlines to LF."},
                "require_non_empty": {"type": "boolean", "default": False, "description": "Fail with status='empty' if extracted text is empty."},
                "expect_contains": {"type": "string", "description": "Optional case-insensitive substring assertion on extracted text."},
            },
        },
        {
            "title": "ReadControlTreeAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_control_tree"},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 8, "default": 4, "description": "Maximum hierarchy depth to traverse from window or scoped subtree root."},
                "max_nodes": {"type": "integer", "minimum": 1, "maximum": 200, "default": 80, "description": "Maximum total nodes returned in the nested JSON control tree."},
                "include_offscreen": {"type": "boolean", "default": False, "description": "Include offscreen controls in tree output."},
                "interactive_only": {"type": "boolean", "default": False, "description": "Prune non-interactive leaf branches while keeping container ancestors of interactive controls."},
                "root_target": {"type": "string", "default": "", "description": "Optional substring filter to scope tree capture to a specific descendant subtree."},
                "root_control_type": {"type": "string", "default": "", "description": "Optional UIA control type filter for subtree root (e.g. 'ToolBar', 'Tab', 'MenuBar', 'Group')."},
                "root_automation_id": {"type": "string", "default": "", "description": "Optional AutomationId filter for subtree root."},
            },
        },
        {
            "title": "ReadActiveDialogAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_active_dialog"},
                "include_inputs": {"type": "boolean", "default": True, "description": "Include Edit/ComboBox/CheckBox/RadioButton inputs inside a detected modal dialog (PasswordBox values are always redacted)."},
                "include_in_window_dialogs": {"type": "boolean", "default": True, "description": "Also inspect modern WinUI 3 / XAML in-window ContentDialog overlays in addition to Win32 #32770 & WindowPattern modals."},
                "require_dialog": {"type": "boolean", "default": False, "description": "Fail with status='no_active_dialog' when no modal/popup dialog is currently open."},
                "max_elements": {"type": "integer", "minimum": 10, "maximum": 200, "default": 80, "description": "Maximum controls inspected inside a detected dialog."},
            },
        },
        {
            "title": "ReadCaretPositionAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_caret_position"},
                "include_uia_fallback": {"type": "boolean", "default": True, "description": "Use COM UIA TextPattern2::GetCaretRange / TextPattern::GetSelection when Win32 GetGUIThreadInfo has no classic caret (e.g. WinUI 3 Notepad, Edge, VS Code)."},
                "require_caret": {"type": "boolean", "default": False, "description": "Fail with status='no_caret' if no active text caret is currently detected."},
            },
        },
        {
            "title": "ReadStatusBarAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_status_bar"},
                "include_bottom_strip_fallback": {"type": "boolean", "default": True, "description": "Fall back to bottom-anchored WinUI 3 / XAML status strips (e.g. Windows 11 Notepad/Paint) when no classic StatusBar (50017) control exists."},
                "max_segments": {"type": "integer", "minimum": 1, "maximum": 60, "default": 24, "description": "Maximum status segments returned left-to-right."},
                "require_non_empty": {"type": "boolean", "default": False, "description": "Fail if no status bar or zero text segments are found."},
                "expect_contains": {"type": "string", "default": "", "description": "Optional case-insensitive substring assertion across joined status bar text."},
            },
        },
        {
            "title": "ReadPixelColorAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_pixel_color"},
                "x": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Normalized X coordinate [0,1000] to sample (omit when using 'target')."},
                "y": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Normalized Y coordinate [0,1000] to sample (omit when using 'target')."},
                "target": {"type": "string", "default": "", "description": "Optional UIA control label to sample at its center (zero coordinates)."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 50, "default": 0},
                "radius_px": {"type": "integer", "minimum": 0, "maximum": 25, "default": 0, "description": "0 for single pixel; >0 averages a (2*r+1)x(2*r+1) square patch via single BitBlt."},
                "expect_hex": {"type": "string", "default": "", "description": "Optional '#RRGGBB' color assertion."},
                "expect_color_name": {"type": "string", "enum": ["", "white", "black", "gray", "red", "orange", "yellow", "green", "cyan", "blue", "purple", "pink", "brown"], "default": ""},
                "tolerance": {"type": "integer", "minimum": 0, "maximum": 255, "default": 16, "description": "Maximum per-channel delta allowed when asserting 'expect_hex'."},
            },
        },
        {
            "title": "ReadProgressBarAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_progress_bar"},
                "target": {"type": "string", "default": "", "description": "Optional filter matching progress bar name, automation_id, or value_text."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "max_items": {"type": "integer", "minimum": 1, "maximum": 40, "default": 16},
                "require_found": {"type": "boolean", "default": False, "description": "Fail if no matching progress bar is found."},
                "expect_min_percent": {"type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Optional lower bound assertion on primary progress percentage."},
                "expect_max_percent": {"type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Optional upper bound assertion on primary progress percentage."},
            },
        },
        {
            "title": "ReadTooltipAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_tooltip"},
                "max_items": {"type": "integer", "minimum": 1, "maximum": 30, "default": 12},
                "require_found": {"type": "boolean", "default": False, "description": "Fail if no active tooltip is visible."},
                "expect_contains": {"type": "string", "default": "", "description": "Optional case-insensitive substring assertion across visible tooltip texts."},
            },
        },
        {
            "title": "ReadScrollPositionAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_scroll_position"},
                "target": {"type": "string", "default": "", "description": "Optional scrollable container label/automation_id filter."},
                "control_type": {"type": "string", "default": ""},
                "automation_id": {"type": "string", "default": ""},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "index": {"type": "integer", "minimum": 0, "maximum": 30, "default": 0},
                "require_scrollable": {"type": "boolean", "default": False},
                "expect_at_top": {"type": "boolean"},
                "expect_at_bottom": {"type": "boolean"},
                "expect_min_vertical_percent": {"type": "number", "minimum": 0.0, "maximum": 100.0},
                "expect_max_vertical_percent": {"type": "number", "minimum": 0.0, "maximum": 100.0},
            },
        },
        {
            "title": "ReadCursorStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_cursor_state"},
                "expect_shape": {
                    "type": "string",
                    "enum": ["", "arrow", "ibeam", "wait", "cross", "uparrow", "sizenwse", "sizenesw", "sizewe", "sizens", "sizeall", "no", "hand", "appstarting", "help", "custom", "hidden"],
                    "default": "",
                    "description": "Optional expected cursor shape assertion.",
                },
                "expect_not_busy": {"type": "boolean", "default": False, "description": "Fail if the live cursor is in a busy/loading state (wait or appstarting)."},
                "expect_visible": {"type": "boolean", "description": "Optional cursor visibility assertion."},
            },
        },
        {
            "title": "ReadKeyboardStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_keyboard_state"},
                "expect_caps_lock": {"type": "boolean", "description": "Optional Caps Lock toggle state assertion."},
                "expect_num_lock": {"type": "boolean", "description": "Optional Num Lock toggle state assertion."},
                "expect_scroll_lock": {"type": "boolean", "description": "Optional Scroll Lock toggle state assertion."},
                "expect_no_modifiers_pressed": {"type": "boolean", "default": False, "description": "Fail if Ctrl/Shift/Alt/Win is currently held down."},
                "expect_locale_prefix": {"type": "string", "default": "", "description": "Optional case-insensitive BCP-47 keyboard layout prefix assertion (e.g. 'en', 'en-US', 'zh-CN', 'ja')."},
                "expect_ime_open": {"type": "boolean", "description": "Optional foreground IME open/closed status assertion."},
            },
        },
        {
            "title": "ReadSystemMetricsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_system_metrics"},
                "expect_unlocked": {"type": "boolean", "default": False, "description": "Fail if workstation/UAC secure desktop is locked."},
                "expect_min_idle_ms": {"type": "integer", "minimum": 0, "maximum": 86400000, "description": "Optional minimum human idle duration in ms before starting automated work."},
                "expect_max_memory_load_pct": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Optional maximum system RAM load percentage guard."},
                "expect_on_ac_power": {"type": "boolean", "description": "Optional AC mains power assertion."},
                "expect_min_battery_pct": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Optional minimum battery percentage guard when a battery is present."},
            },
        },
        {
            "title": "ReadActiveMenuAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_active_menu"},
                "require_open": {"type": "boolean", "default": False, "description": "Fail with active_menu_not_open if no popup/context menu is currently open."},
                "expect_item_contains": {"type": "string", "default": "", "description": "Optional case-insensitive substring assertion against open menu item labels."},
                "expect_item_enabled": {"type": "boolean", "description": "Optional enabled/disabled assertion on the item matched by expect_item_contains."},
                "include_separators": {"type": "boolean", "default": False, "description": "Include Win32 menu separator entries in items."},
                "max_items": {"type": "integer", "minimum": 1, "maximum": 200, "default": 80, "description": "Maximum menu items to return."},
            },
        },
        {
            "title": "ReadWindowStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_window_state"},
                "hwnd": {"type": "integer", "minimum": 1, "description": "Optional target window HWND (defaults to foreground window)."},
                "process_name": {"type": "string", "default": "", "description": "Optional target process name filter (e.g. notepad.exe)."},
                "title_contains": {"type": "string", "default": "", "description": "Optional target window title substring filter."},
                "expect_not_hung": {"type": "boolean", "default": False, "description": "Fail with window_hung if IsHungAppWindow reports Not Responding."},
                "expect_not_elevated": {"type": "boolean", "default": False, "description": "Fail with window_elevated_uipi if target window runs elevated (UIPI blocks standard input)."},
                "expect_state": {"type": "string", "enum": ["", "normal", "minimized", "maximized", "fullscreen"], "default": "", "description": "Optional window layout state assertion."},
                "expect_visible": {"type": "boolean", "description": "Optional visibility assertion."},
                "expect_enabled": {"type": "boolean", "description": "Optional enabled assertion (catches modal-blocked windows)."},
                "expect_not_cloaked": {"type": "boolean", "default": False, "description": "Fail with window_cloaked if DWM-cloaked on another Virtual Desktop."},
            },
        },
        {
            "title": "ReadClipboardMetaAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_clipboard_meta"},
                "expect_non_empty": {"type": "boolean", "default": False, "description": "Fail with clipboard_empty if clipboard has 0 formats."},
                "expect_has_format": {"type": "string", "enum": ["", "text", "image", "files", "html", "rtf"], "default": "", "description": "Optional semantic format availability assertion (never exposes raw clipboard text)."},
                "expect_min_sequence": {"type": "integer", "minimum": 0, "description": "Optional minimum Windows GetClipboardSequenceNumber() assertion."},
                "expect_sequence_changed_from": {"type": "integer", "minimum": 0, "description": "Fail with clipboard_sequence_unchanged if sequence number still equals this prior snapshot."},
                "expect_owner_process": {"type": "string", "default": "", "description": "Optional clipboard owner process name assertion (e.g. notepad.exe)."},
                "max_files": {"type": "integer", "minimum": 0, "maximum": 100, "default": 20, "description": "Maximum CF_HDROP file basenames to include (sensitive paths are always redacted)."},
            },
        },
        {
            "title": "ReadAudioStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_audio_state"},
                "include_capture": {"type": "boolean", "default": True, "description": "Also inspect the default microphone/capture endpoint volume, mute, and peak level."},
                "peak_threshold": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.001, "description": "Scalar peak level threshold [0..1] for is_audio_playing."},
                "expect_muted": {"type": "boolean", "description": "Optional speaker mute state assertion."},
                "expect_mic_muted": {"type": "boolean", "description": "Optional microphone mute state assertion."},
                "expect_audio_playing": {"type": "boolean", "description": "Optional live audio playback signal assertion."},
                "expect_min_volume": {"type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Optional minimum speaker volume percent [0..100] assertion."},
                "expect_max_volume": {"type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Optional maximum speaker volume percent [0..100] assertion."},
                "expect_device_contains": {"type": "string", "default": "", "description": "Optional case-insensitive substring assertion on active default playback device name."},
            },
        },
        {
            "title": "ReadTrayIconsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_tray_icons"},
                "category": {"type": "string", "enum": ["", "notify_app", "system_tray", "taskbar_app", "taskbar_shell"], "default": "", "description": "Optional taskbar/tray icon category filter."},
                "target": {"type": "string", "default": "", "description": "Optional label or automation_id filter."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "include_taskbar_apps": {"type": "boolean", "default": False, "description": "Also include pinned/running taskbar app buttons and shell buttons (Start/Search/Widgets)."},
                "include_overflow": {"type": "boolean", "default": True, "description": "Also inspect the open hidden-icons overflow popup if visible."},
                "max_items": {"type": "integer", "minimum": 1, "maximum": 120, "default": 60},
                "require_found": {"type": "boolean", "default": False, "description": "Fail with tray_icon_not_found if 0 matching icons are found."},
                "expect_contains": {"type": "string", "default": "", "description": "Optional case-insensitive substring assertion across returned tray icon labels."},
            },
        },
        {
            "title": "ReadNetworkStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_network_state"},
                "expect_online": {"type": "boolean", "description": "Optional connectivity assertion (InternetGetConnectedState, zero outbound packets)."},
                "expect_interface_type": {"type": "string", "enum": ["", "ethernet", "wifi", "vpn", "virtual", "other"], "default": "", "description": "Optional active interface category assertion."},
                "expect_proxy_enabled": {"type": "boolean", "description": "Optional system proxy toggle assertion (never exposes proxy URLs or credentials)."},
                "expect_min_interfaces": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Optional minimum active non-loopback interface count assertion."},
            },
        },
        {
            "title": "ReadProcessListAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_process_list"},
                "name": {"type": "string", "default": "", "description": "Optional process executable name filter (e.g. 'notepad.exe', 'msedge'). Zero command lines or file paths are ever read."},
                "match_mode": {"type": "string", "enum": ["contains", "exact", "regex"], "default": "contains"},
                "include_memory": {"type": "boolean", "default": False, "description": "Include per-process working set RAM (MB) via K32GetProcessMemoryInfo."},
                "top_by_memory": {"type": "boolean", "default": False, "description": "Sort matched processes descending by working set RAM (implies include_memory=true)."},
                "max_items": {"type": "integer", "minimum": 1, "maximum": 200, "default": 50},
                "require_running": {"type": "boolean", "default": False, "description": "Fail with process_not_running if 0 matching processes are running."},
                "expect_not_running": {"type": "boolean", "default": False, "description": "Fail with process_still_running if >= 1 matching process is running."},
                "expect_min_count": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Optional minimum matched process count assertion."},
                "expect_max_count": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Optional maximum matched process count assertion."},
            },
        },
        {
            "title": "ReadDiskSpaceAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_disk_space"},
                "drive": {"type": "string", "default": "", "description": "Optional single logical drive letter (e.g. 'C' or 'C:'). Never reads volume labels, serial numbers, or user paths."},
                "include_removable": {"type": "boolean", "default": False, "description": "Include removable/optical drives when scanning all drives."},
                "include_network": {"type": "boolean", "default": False, "description": "Include mapped network drives when scanning all drives (UNC paths are never exposed)."},
                "require_drive": {"type": "boolean", "default": False, "description": "Fail with disk_drive_not_found if 0 matching mounted drives are found."},
                "expect_min_free_gb": {"type": "number", "minimum": 0.0, "description": "Optional minimum available free space (GiB) assertion across matched drives."},
                "expect_min_free_pct": {"type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Optional minimum free space percentage [0, 100] assertion."},
                "expect_max_used_pct": {"type": "number", "minimum": 0.0, "maximum": 100.0, "description": "Optional maximum used space percentage [0, 100] assertion."},
            },
        },
        {
            "title": "ReadDisplayThemeAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_display_theme"},
                "expect_apps_theme": {"type": "string", "enum": ["", "light", "dark"], "default": "", "description": "Optional Windows apps Light/Dark theme assertion."},
                "expect_system_theme": {"type": "string", "enum": ["", "light", "dark"], "default": "", "description": "Optional Windows system shell Light/Dark theme assertion."},
                "expect_high_contrast": {"type": "boolean", "description": "Optional High Contrast accessibility mode assertion."},
                "expect_transparency": {"type": "boolean", "description": "Optional Acrylic/Mica transparency effect assertion."},
                "expect_animations": {"type": "boolean", "description": "Optional client-area animation preference assertion."},
                "expect_taskbar_auto_hide": {"type": "boolean", "description": "Optional Windows taskbar auto-hide state assertion."},
            },
        },
        {
            "title": "ReadSystemLocaleAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_system_locale"},
                "expect_ui_language_prefix": {"type": "string", "default": "", "description": "Optional BCP-47 UI display language prefix assertion (e.g. 'zh', 'en-US')."},
                "expect_user_locale_prefix": {"type": "string", "default": "", "description": "Optional BCP-47 user regional format locale prefix assertion."},
                "expect_is_24h_clock": {"type": "boolean", "description": "Optional 24-hour vs 12-hour clock preference assertion."},
                "expect_decimal_separator": {"type": "string", "default": "", "description": "Optional regional decimal separator assertion ('.' or ',')."},
                "expect_utc_offset_minutes": {"type": "integer", "minimum": -720, "maximum": 840, "description": "Optional signed UTC timezone offset assertion in minutes (e.g. 540 for UTC+9)."},
            },
        },
        {
            "title": "ReadInputDevicesAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_input_devices"},
                "expect_mouse_present": {"type": "boolean", "description": "Optional assertion that a pointing device is attached."},
                "expect_mouse_swapped": {"type": "boolean", "description": "Optional assertion on Windows SM_SWAPBUTTON (left-handed swapped primary/secondary mouse buttons)."},
                "expect_touch_supported": {"type": "boolean", "description": "Optional touch digitizer capability assertion."},
                "expect_min_keyboards": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Optional minimum RawInput keyboard count assertion (never reads device serials or paths)."},
                "expect_min_mice": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Optional minimum RawInput mouse count assertion."},
            },
        },
        {
            "title": "ReadScreenOrientationAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_screen_orientation"},
                "expect_orientation": {"type": "string", "enum": ["landscape", "portrait", "landscape_flipped", "portrait_flipped"], "description": "Optional assertion on primary monitor orientation."},
                "expect_orientation_degrees": {"type": "integer", "enum": [0, 90, 180, 270], "description": "Optional assertion on primary monitor rotation degrees."},
                "expect_min_refresh_hz": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "Optional minimum primary monitor refresh rate (Hz) assertion."},
                "expect_max_refresh_hz": {"type": "integer", "minimum": 1, "maximum": 1000, "description": "Optional maximum primary monitor refresh rate (Hz) assertion."},
                "expect_min_monitors": {"type": "integer", "minimum": 1, "maximum": 32, "description": "Optional minimum attached monitor count assertion."},
                "expect_has_rotated_monitor": {"type": "boolean", "description": "Optional assertion whether any attached monitor is rotated (orientation != 0 deg)."},
                "expect_has_portrait_monitor": {"type": "boolean", "description": "Optional assertion whether any attached monitor is in portrait aspect/orientation."},
                "expect_has_high_refresh_monitor": {"type": "boolean", "description": "Optional assertion whether any attached monitor runs at >= 100 Hz."},
                "expect_is_remote_session": {"type": "boolean", "description": "Optional assertion on Windows SM_REMOTESESSION (RDP remote desktop flag)."},
                "max_monitors": {"type": "integer", "minimum": 1, "maximum": 32, "default": 16, "description": "Maximum monitors returned (zero EDID/serial/device-path exposure)."},
            },
        },
        {
            "title": "ReadWindowZOrderAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_window_zorder"},
                "target_process": {"type": "string", "description": "Optional target process name to check occlusion/Z-index (defaults to foreground window)."},
                "target_title": {"type": "string", "description": "Optional target title substring filter."},
                "at_x": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Optional normalized X [0,1000] to identify which visible Z-order window owns the pixel (requires at_y)."},
                "at_y": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Optional normalized Y [0,1000] paired with at_x."},
                "max_windows": {"type": "integer", "minimum": 1, "maximum": 80, "default": 25, "description": "Maximum visible Z-stack windows returned (Tier-3 titles auto-redacted)."},
                "expect_target_unoccluded": {"type": "boolean", "description": "Optional assertion that zero higher-Z windows overlap the target window."},
                "expect_max_occluded_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "description": "Optional maximum exact 2D union occlusion fraction [0.0, 1.0]."},
                "expect_target_is_top": {"type": "boolean", "description": "Optional assertion that target window is at Z-index 0 (topmost visible)."},
                "expect_point_process": {"type": "string", "description": "Optional assertion that window owning (at_x, at_y) belongs to this process."},
                "expect_max_topmost_count": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Optional upper bound on WS_EX_TOPMOST floating windows."},
            },
        },
        {
            "title": "ReadPowerProfileAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_power_profile"},
                "expect_power_plan": {"type": "string", "enum": ["balanced", "high_performance", "power_saver", "ultimate_performance", "custom", "unknown"], "description": "Optional assertion on active Windows power plan category (zero custom scheme name/GUID PII)."},
                "expect_ac_online": {"type": "boolean", "description": "Optional assertion on AC mains power status."},
                "expect_battery_saver_active": {"type": "boolean", "description": "Optional assertion on Windows Battery Saver state."},
                "expect_has_battery": {"type": "boolean", "description": "Optional assertion on system battery presence."},
                "expect_min_battery_percent": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Optional minimum battery charge percent [0..100] assertion."},
                "expect_platform_role": {"type": "string", "enum": ["desktop", "mobile", "workstation", "enterprise_server", "soho_server", "appliance_pc", "performance_server", "slate", "unknown"], "description": "Optional assertion on Windows PowerDeterminePlatformRoleEx form factor."},
                "expect_min_uptime_seconds": {"type": "integer", "minimum": 0, "maximum": 315360000, "description": "Optional minimum system uptime in seconds."},
            },
        },
        {
            "title": "ReadVirtualDesktopAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_virtual_desktop"},
                "target_process": {"type": "string", "maxLength": 120, "description": "Optional process basename filter (e.g. 'notepad.exe') to check whether its window is on the current virtual desktop (Tier-3 windows excluded)."},
                "target_title": {"type": "string", "maxLength": 160, "description": "Optional window title substring filter to locate a non-Tier-3 window across virtual desktops."},
                "expect_min_desktop_count": {"type": "integer", "minimum": 1, "maximum": 64, "description": "Optional minimum total virtual desktop count assertion."},
                "expect_max_desktop_count": {"type": "integer", "minimum": 1, "maximum": 64, "description": "Optional maximum total virtual desktop count assertion."},
                "expect_current_desktop_index": {"type": "integer", "minimum": 0, "maximum": 63, "description": "Optional 0-based active virtual desktop index assertion."},
                "expect_multi_desktop_active": {"type": "boolean", "description": "Optional assertion on whether multiple virtual desktops exist."},
                "expect_foreground_on_current_desktop": {"type": "boolean", "description": "Optional assertion on whether the foreground window resides on the current virtual desktop."},
                "expect_target_on_current_desktop": {"type": "boolean", "description": "Optional assertion on whether the matched target window is on the current virtual desktop (requires target_process or target_title)."},
                "expect_max_other_desktop_windows": {"type": "integer", "minimum": 0, "maximum": 500, "description": "Optional upper bound on visible top-level windows located on other virtual desktops."},
            },
        },
        {
            "title": "ReadNotificationDndAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_notification_dnd"},
                "expect_notification_state": {"type": "string", "enum": ["not_present", "busy", "running_d3d_full_screen", "presentation_mode", "accepts_notifications", "quiet_time", "app", "unknown"], "description": "Optional assertion on Windows SHQueryUserNotificationState status."},
                "expect_focus_assist_mode": {"type": "string", "enum": ["off", "priority_only", "alarms_only", "unknown"], "description": "Optional assertion on Windows Focus Assist / Do-Not-Disturb mode (zero notification text/app PII)."},
                "expect_accepts_notifications": {"type": "boolean", "description": "Optional assertion on whether Windows currently accepts user notifications."},
                "expect_dnd_active": {"type": "boolean", "description": "Optional assertion on whether Focus Assist / Quiet Time / Presentation Mode / Fullscreen DND is active."},
                "expect_fullscreen_or_presentation": {"type": "boolean", "description": "Optional assertion on whether a fullscreen D3D app or presentation mode is active."},
                "expect_screensaver_running": {"type": "boolean", "description": "Optional assertion on SPI_GETSCREENSAVERRUNNING state."},
                "expect_toasts_enabled": {"type": "boolean", "description": "Optional assertion on global Windows toast notifications enabled flag."},
            },
        },
        {
            "title": "ReadPrinterStatusAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_printer_status"},
                "name_filter": {"type": "string", "maxLength": 120, "description": "Optional case-insensitive substring filter on sanitized printer display names."},
                "max_printers": {"type": "integer", "minimum": 1, "maximum": 50, "default": 20, "description": "Maximum printer entries returned (1..50)."},
                "expect_default_printer": {"type": "boolean", "description": "Optional assertion on whether a Windows default printer is configured."},
                "expect_default_ready": {"type": "boolean", "description": "Optional assertion on whether the default printer is ready (not offline/paused/error)."},
                "expect_min_ready_count": {"type": "integer", "minimum": 0, "maximum": 50, "description": "Optional minimum ready printer count assertion."},
                "expect_max_queued_jobs": {"type": "integer", "minimum": 0, "maximum": 10000, "description": "Optional maximum total queued spooler jobs assertion."},
                "expect_no_errors": {"type": "boolean", "description": "Optional assertion requiring zero printers in paper_jam/paper_out/error/door_open state."},
                "expect_printer_present": {"type": "string", "maxLength": 120, "description": "Optional assertion that a printer matching this substring is installed (zero UNC/IP/job-title PII)."},
            },
        },
        {
            "title": "ReadAccessibilitySettingsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_accessibility_settings"},
                "expect_screen_reader_active": {"type": "boolean", "description": "Optional assertion on SPI_GETSCREENREADER status."},
                "expect_high_contrast_active": {"type": "boolean", "description": "Optional assertion on Windows High Contrast mode."},
                "expect_sticky_keys_enabled": {"type": "boolean", "description": "Optional assertion on StickyKeys (modifier-key hold behavior) state."},
                "expect_filter_keys_enabled": {"type": "boolean", "description": "Optional assertion on FilterKeys (rapid keystroke filtering) state."},
                "expect_keyboard_assist_active": {"type": "boolean", "description": "Optional assertion on whether any keyboard assist (Sticky/Filter/Toggle/MouseKeys) is enabled."},
                "expect_magnifier_running": {"type": "boolean", "description": "Optional assertion on Windows Screen Magnifier active state."},
                "expect_min_text_scale_percent": {"type": "integer", "minimum": 100, "maximum": 225, "description": "Optional lower bound on Windows independent TextScaleFactor (100..225%)."},
                "expect_max_text_scale_percent": {"type": "integer", "minimum": 100, "maximum": 225, "description": "Optional upper bound on Windows independent TextScaleFactor (100..225%)."},
            },
        },
        {
            "title": "ReadDisplayHdrAndNightlightAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_display_hdr_and_nightlight"},
                "max_displays": {"type": "integer", "minimum": 1, "maximum": 32, "default": 16, "description": "Maximum active displays to enumerate."},
                "expect_hdr_active": {"type": "boolean", "description": "Optional assertion on whether Windows HDR (Advanced Color) is currently active on any display."},
                "expect_hdr_supported": {"type": "boolean", "description": "Optional assertion on whether any active display supports HDR."},
                "expect_night_light_active": {"type": "boolean", "description": "Optional assertion on whether Windows Night Light blue-light filter is currently active."},
                "expect_color_shift_active": {"type": "boolean", "description": "Optional assertion on whether HDR or Night Light color shift is active."},
                "expect_min_bits_per_channel": {"type": "integer", "minimum": 6, "maximum": 16, "description": "Optional minimum bits-per-color-channel assertion (e.g. 8 or 10)."},
            },
        },
        {
            "title": "ReadWindowsServicesAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_windows_services"},
                "services": {
                    "type": "array",
                    "maxItems": 14,
                    "items": {"type": "string"},
                    "description": "Optional subset of curated Windows core desktop services (Spooler, Audiosrv, AudioEndpointBuilder, Themes, WSearch, WinDefend, mpssvc, NlaSvc, Dnscache, Dhcp, LanmanWorkstation, BITS, wuauserv, TermService). Zero third-party/path/account PII.",
                },
                "expect_running": {"type": "array", "maxItems": 14, "items": {"type": "string"}, "description": "Optional curated service names that must be running."},
                "expect_stopped": {"type": "array", "maxItems": 14, "items": {"type": "string"}, "description": "Optional curated service names that must be stopped or not installed."},
                "expect_audio_ready": {"type": "boolean", "description": "Optional assertion that Windows Audio & AudioEndpointBuilder are running."},
                "expect_print_spooler_running": {"type": "boolean", "description": "Optional assertion on Print Spooler running state."},
                "expect_firewall_running": {"type": "boolean", "description": "Optional assertion on Windows Defender Firewall (mpssvc) running state."},
            },
        },
        {
            "title": "ReadOsAndHardwareProfileAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_os_and_hardware_profile"},
                "expect_os_family": {"type": "string", "enum": ["windows_11", "windows_10", "windows_legacy"], "description": "Optional Windows OS family assertion (derived from true RtlGetVersion build)."},
                "expect_min_os_build": {"type": "integer", "minimum": 10240, "maximum": 999999, "description": "Optional minimum Windows OS build number assertion (e.g. 22000 for Windows 11)."},
                "expect_architecture": {"type": "string", "enum": ["x64", "arm64", "x86", "arm"], "description": "Optional CPU architecture assertion."},
                "expect_smart_app_control_state": {"type": "string", "enum": ["enforced", "evaluation", "off", "unknown"], "description": "Optional Windows Smart App Control policy state assertion."},
                "expect_reboot_pending": {"type": "boolean", "description": "Optional assertion on whether Windows Update / CBS has a pending reboot."},
                "expect_safe_mode_boot": {"type": "boolean", "description": "Optional assertion on Windows Safe Mode boot status."},
                "expect_min_ram_gib": {"type": "number", "exclusiveMinimum": 0, "maximum": 16384, "description": "Optional minimum physical RAM (GiB) assertion."},
                "expect_min_logical_cpus": {"type": "integer", "minimum": 1, "maximum": 1024, "description": "Optional minimum logical CPU count assertion."},
            },
        },
        {
            "title": "ReadDefaultAppsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_default_apps"},
                "targets": {
                    "type": "array",
                    "maxItems": 13,
                    "items": {"type": "string"},
                    "description": "Optional subset of curated standard desktop protocols/extensions (http, https, mailto, .txt, .pdf, .html, .png, .jpg, .csv, .json, .xlsx, .docx, .zip). Zero full paths or user-profile PII.",
                },
                "expect_browser_contains": {"type": "string", "maxLength": 120, "description": "Optional substring assertion against default HTTP/HTTPS browser friendly name."},
                "expect_pdf_viewer_contains": {"type": "string", "maxLength": 120, "description": "Optional substring assertion against default .pdf handler friendly name."},
                "expect_text_editor_contains": {"type": "string", "maxLength": 120, "description": "Optional substring assertion against default .txt handler friendly name."},
                "expect_handled": {"type": "array", "maxItems": 13, "items": {"type": "string"}, "description": "Optional curated targets that must have a registered default handler (not Open-With picker)."},
            },
        },
        {
            "title": "ReadMediaAndCameraPrivacyAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_media_and_camera_privacy"},
                "expect_webcam_in_use": {"type": "boolean", "description": "Optional assertion on whether any app is actively using the webcam (never triggers camera LED)."},
                "expect_microphone_in_use": {"type": "boolean", "description": "Optional assertion on whether any app is actively using the microphone."},
                "expect_in_active_call_or_recording": {"type": "boolean", "description": "Optional assertion on whether webcam or microphone is currently active."},
                "expect_webcam_allowed": {"type": "boolean", "description": "Optional assertion on Windows webcam privacy Allow/Deny policy."},
                "expect_microphone_allowed": {"type": "boolean", "description": "Optional assertion on Windows microphone privacy Allow/Deny policy."},
                "expect_location_allowed": {"type": "boolean", "description": "Optional assertion on Windows location privacy Allow/Deny policy."},
            },
        },
        {
            "title": "ReadSleepAndDisplayTimeoutsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_sleep_and_display_timeouts"},
                "expect_system_never_sleeps": {"type": "boolean", "description": "Optional assertion that active system sleep timeout is 0 (Never)."},
                "expect_display_never_off": {"type": "boolean", "description": "Optional assertion that active display-off timeout is 0 (Never)."},
                "expect_safe_for_unattended": {"type": "boolean", "description": "Optional assertion that host is on AC power with safe sleep/screensaver policy for unattended runs."},
                "expect_screensaver_inactive": {"type": "boolean", "description": "Optional assertion that Windows screensaver is disabled."},
                "min_active_sleep_sec": {"type": "integer", "minimum": 0, "maximum": 604800, "description": "Optional minimum active sleep timeout seconds (0/Never always satisfies)."},
                "min_active_display_off_sec": {"type": "integer", "minimum": 0, "maximum": 604800, "description": "Optional minimum active display-off timeout seconds (0/Never always satisfies)."},
            },
        },
        {
            "title": "ReadGpuAndGraphicsAdaptersAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_gpu_and_graphics_adapters"},
                "include_software": {"type": "boolean", "default": True, "description": "Include Microsoft Basic Render Driver (WARP) software adapters in returned list."},
                "expect_hardware_gpu": {"type": "boolean", "description": "Optional assertion that at least one hardware (non-WARP) GPU is present."},
                "expect_dxgi_capture_ready": {"type": "boolean", "description": "Optional assertion that a hardware GPU has >=1 attached DXGI display output."},
                "expect_not_warp_only": {"type": "boolean", "description": "Optional assertion that host is not running purely on Microsoft Basic Render Driver (WARP)."},
                "expect_vendor": {"type": "string", "description": "Optional expected primary GPU vendor category (nvidia/amd/intel/microsoft_warp/qualcomm/vmware/parallels/virtio_qemu/other)."},
                "min_vram_gb": {"type": "number", "minimum": 0.0, "maximum": 2048.0, "description": "Optional minimum primary GPU dedicated VRAM in GiB."},
                "min_attached_outputs": {"type": "integer", "minimum": 0, "maximum": 32, "description": "Optional minimum total attached DXGI display outputs."},
            },
        },
        {
            "title": "ReadSecurityAndDefenderPostureAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_security_and_defender_posture"},
                "expect_uac_enabled": {"type": "boolean", "description": "Optional assertion on Windows UAC (EnableLUA) state."},
                "expect_not_elevated": {"type": "boolean", "description": "Optional assertion that VeriPane is running un-elevated (UIPI standard user safety)."},
                "expect_firewall_all_enabled": {"type": "boolean", "description": "Optional assertion that Domain, Private, and Public Windows Firewall profiles are all enabled."},
                "expect_defender_realtime": {"type": "boolean", "description": "Optional assertion on Windows Defender Real-Time Protection state."},
                "expect_tamper_protection": {"type": "boolean", "description": "Optional assertion on Windows Defender Tamper Protection state."},
                "expect_smart_app_control_state": {"type": "string", "enum": ["enforced", "evaluation", "off"], "description": "Optional expected Smart App Control policy state."},
                "expect_rdp_enabled": {"type": "boolean", "description": "Optional assertion on Remote Desktop server enablement."},
            },
        },
        {
            "title": "ReadWindowsSessionInfoAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_windows_session_info"},
                "expect_console_session": {"type": "boolean", "description": "Optional assertion that process runs on the active physical Console session."},
                "expect_not_rdp": {"type": "boolean", "description": "Optional assertion that session is not an RDP remote session."},
                "expect_unlocked": {"type": "boolean", "description": "Optional assertion on Windows session lock state (WTSSessionInfoEx)."},
                "expect_interactive_ready": {"type": "boolean", "description": "Optional assertion that session is active and unlocked for desktop automation."},
                "expect_connect_state": {"type": "string", "enum": ["active", "connected", "disconnected", "idle"], "description": "Optional expected WTS session connect state."},
            },
        },
        {
            "title": "ReadWirelessAndBluetoothRadiosAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_wireless_and_bluetooth_radios"},
                "expect_not_airplane_mode": {"type": "boolean", "description": "Optional assertion that Windows Airplane Mode is disabled (true) or enabled (false)."},
                "expect_wifi_connected": {"type": "boolean", "description": "Optional assertion on whether a Wi-Fi adapter is connected."},
                "expect_wifi_radio_on": {"type": "boolean", "description": "Optional assertion on whether a Wi-Fi PHY radio is powered on."},
                "expect_bluetooth_present": {"type": "boolean", "description": "Optional assertion on whether a local Bluetooth radio is present."},
                "expect_bluetooth_connectable": {"type": "boolean", "description": "Optional assertion on whether a local Bluetooth radio is connectable."},
                "expect_wireless_ready": {"type": "boolean", "description": "Optional assertion that Airplane Mode is off and at least one wireless/BT radio is active."},
            },
        },
        {
            "title": "ReadFontAndClearTypeSettingsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_font_and_cleartype_settings"},
                "expect_font_smoothing": {"type": "boolean", "description": "Optional assertion on Windows font smoothing enabled state."},
                "expect_cleartype": {"type": "boolean", "description": "Optional assertion on Windows ClearType subpixel rendering enabled state."},
                "expect_subpixel_orientation": {"type": "string", "enum": ["rgb", "bgr"], "description": "Optional assertion on ClearType subpixel pixel orientation ('rgb' or 'bgr')."},
                "expect_min_dpi_scale_percent": {"type": "integer", "minimum": 50, "maximum": 500, "description": "Optional minimum system DPI scale percent (e.g. 100)."},
                "expect_max_dpi_scale_percent": {"type": "integer", "minimum": 50, "maximum": 500, "description": "Optional maximum system DPI scale percent (e.g. 200)."},
                "expect_min_ui_font_pt": {"type": "number", "minimum": 4, "maximum": 72, "description": "Optional minimum Windows UI message font point size."},
            },
        },
        {
            "title": "ReadTaskbarAndShellSettingsAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_taskbar_and_shell_settings"},
                "expect_taskbar_edge": {"type": "string", "enum": ["bottom", "top", "left", "right"], "description": "Optional expected taskbar dock edge."},
                "expect_auto_hide": {"type": "boolean", "description": "Optional assertion on taskbar auto-hide setting."},
                "expect_alignment": {"type": "string", "enum": ["center", "left"], "description": "Optional expected Windows 11 taskbar alignment."},
                "expect_show_file_extensions": {"type": "boolean", "description": "Optional assertion on Explorer show-file-extensions setting."},
                "expect_show_hidden_files": {"type": "boolean", "description": "Optional assertion on Explorer show-hidden-files setting."},
            },
        },
        {
            "title": "ReadCpuAndMemoryLoadAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_cpu_and_memory_load"},
                "sample_window_ms": {"type": "integer", "minimum": 0, "maximum": 500, "description": "Optional CPU sampling window in ms (0 = instant delta since previous sample)."},
                "expect_max_cpu_percent": {"type": "number", "minimum": 0, "maximum": 100, "description": "Optional upper bound assertion on live CPU utilization percent."},
                "expect_max_memory_load_percent": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Optional upper bound assertion on physical memory load percent."},
                "expect_min_available_ram_gib": {"type": "number", "exclusiveMinimum": 0, "maximum": 16384, "description": "Optional minimum available physical RAM in GiB."},
                "expect_pressure_level": {"type": "string", "enum": ["normal", "elevated", "high"], "description": "Optional expected system load pressure level."},
            },
        },
        {
            "title": "ReadStartupAndBootPerformanceAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_startup_and_boot_performance"},
                "expect_boot_mode": {"type": "string", "enum": ["normal", "safe_mode", "safe_mode_with_network"], "description": "Optional expected Windows boot mode."},
                "expect_firmware_type": {"type": "string", "enum": ["uefi", "bios"], "description": "Optional expected system firmware type."},
                "expect_fast_startup_enabled": {"type": "boolean", "description": "Optional assertion on Windows Fast Startup (Hiberboot) enabled state."},
                "expect_hibernation_enabled": {"type": "boolean", "description": "Optional assertion on hibernation file / S4 capability."},
                "expect_min_uptime_seconds": {"type": "integer", "minimum": 0, "maximum": 315360000, "description": "Optional minimum system uptime in seconds."},
                "expect_ready_for_normal_automation": {"type": "boolean", "description": "Optional assertion on normal boot + warm-up readiness."},
            },
        },
        {
            "title": "ReadUsbAndStorageTopologyAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_usb_and_storage_topology"},
                "drive": {"type": "string", "description": "Optional single drive letter filter (e.g. 'C' or 'C:')."},
                "include_network": {"type": "boolean", "default": False, "description": "Include mapped network drives (default false to avoid offline SMB stalls)."},
                "expect_system_drive_ssd": {"type": "boolean", "description": "Optional assertion that the Windows system drive is SSD (no seek penalty)."},
                "expect_has_removable_usb": {"type": "boolean", "description": "Optional assertion on removable/USB storage presence."},
                "expect_filesystem": {"type": "string", "enum": ["ntfs", "fat32", "exfat", "refs"], "description": "Optional expected filesystem present among returned volumes."},
                "expect_bus_type": {"type": "string", "enum": ["nvme", "sata", "usb", "scsi", "ata", "virtual", "file_backed_virtual", "raid", "sd", "mmc", "spaces", "sas"], "description": "Optional expected storage bus type."},
                "expect_min_fixed_drives": {"type": "integer", "minimum": 0, "maximum": 26, "description": "Optional minimum count of fixed local drives."},
            },
        },
        {
            "title": "ReadDisplayDpiAndScalingProfileAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_display_dpi_and_scaling_profile"},
                "expect_per_monitor_v2": {"type": "boolean", "description": "Optional assertion that the active process is Per-Monitor DPI Aware v2."},
                "expect_primary_scale_percent": {"type": "integer", "minimum": 50, "maximum": 500, "description": "Optional expected primary monitor scale percent (e.g. 100, 125, 150, 200)."},
                "expect_max_scale_percent": {"type": "integer", "minimum": 50, "maximum": 500, "description": "Optional upper bound on scale percent across all attached monitors."},
                "expect_mixed_dpi_active": {"type": "boolean", "description": "Optional assertion on whether multi-monitor mixed DPI scaling is active."},
                "expect_fractional_scaling": {"type": "boolean", "description": "Optional assertion on whether any monitor uses non-100%-multiple fractional scaling."},
                "expect_coordinate_mapping_safe": {"type": "boolean", "description": "Optional assertion that physical-to-normalized coordinate mapping is DPI-safe."},
            },
        },
        {
            "title": "ReadScheduledMaintenanceAndUpdateStateAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_scheduled_maintenance_and_update_state"},
                "expect_reboot_pending": {"type": "boolean", "description": "Optional assertion on whether Windows Update / CBS has a pending reboot."},
                "expect_in_active_hours": {"type": "boolean", "description": "Optional assertion that the current local hour falls within Windows Update Active Hours."},
                "expect_updates_paused": {"type": "boolean", "description": "Optional assertion on whether Windows Updates are currently paused."},
                "expect_safe_from_imminent_update_reboot": {"type": "boolean", "description": "Optional assertion that the host is safe from an unexpected Windows Update forced reboot right now."},
                "expect_auto_reboot_blocked": {"type": "boolean", "description": "Optional assertion on whether NoAutoRebootWithLoggedOnUsers policy is enabled."},
            },
        },
        {
            "title": "ReadVirtualizationAndSandboxPostureAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_virtualization_and_sandbox_posture"},
                "expect_is_virtual_machine": {"type": "boolean", "description": "Optional assertion on whether Windows is running inside a VM guest."},
                "expect_vbs_enabled": {"type": "boolean", "description": "Optional assertion on whether Virtualization-Based Security (VBS) is enabled."},
                "expect_hvci_enabled": {"type": "boolean", "description": "Optional assertion on whether HVCI Memory Integrity is enabled."},
                "expect_hypervisor_active": {"type": "boolean", "description": "Optional assertion on whether the Windows hypervisor is active."},
                "expect_sandbox_capable": {"type": "boolean", "description": "Optional assertion on whether the host supports Windows Sandbox / container isolation."},
                "expect_wsl_installed": {"type": "boolean", "description": "Optional assertion on whether WSL is installed."},
                "expect_environment_category": {"type": "string", "enum": ["physical_hardware", "hyper_v", "vmware", "virtualbox", "kvm_qemu", "xen", "parallels", "unknown"], "description": "Optional expected sanitized host environment category."},
            },
        },
        {
            "title": "ReadDisplayColorAndIcmProfileAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_display_color_and_icm_profile"},
                "expect_true_color": {"type": "boolean", "description": "Optional assertion that desktop runs in 24-bit/32bpp true color."},
                "expect_color_filter_active": {"type": "boolean", "description": "Optional assertion on whether Windows Color Filters are enabled."},
                "expect_color_filter_mode": {"type": "string", "enum": ["none", "grayscale", "inverted", "grayscale_inverted", "deuteranopia", "protanopia", "tritanopia", "other"], "description": "Optional expected Windows Color Filter mode."},
                "expect_magnifier_inversion": {"type": "boolean", "description": "Optional assertion on whether Windows Magnifier color inversion is active."},
                "expect_has_icm_profile": {"type": "boolean", "description": "Optional assertion on whether an ICM color profile is attached to the display DC."},
                "expect_pixel_colors_untransformed": {"type": "boolean", "description": "Optional assertion that screen pixels are untransformed (true color + no Color Filter + no Magnifier invert)."},
            },
        },
        {
            "title": "ReadWindowsTimeSyncAndClockHealthAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_windows_time_sync_and_clock_health"},
                "expect_time_sync_configured": {"type": "boolean", "description": "Optional assertion that Windows Time sync is configured and enabled."},
                "expect_time_sync_type": {"type": "string", "enum": ["ntp", "nt5ds", "allsync", "nosync", "unknown"], "description": "Optional expected W32Time sync type."},
                "expect_w32time_running": {"type": "boolean", "description": "Optional assertion on whether the W32Time service is actively running right now."},
                "expect_auto_dst_enabled": {"type": "boolean", "description": "Optional assertion that automatic Daylight Saving Time adjustment is enabled."},
                "expect_rtc_is_utc": {"type": "boolean", "description": "Optional assertion on whether hardware RTC is configured in UTC mode."},
                "expect_clock_healthy": {"type": "boolean", "description": "Optional assertion that Windows time sync is configured and drift is within healthy bounds."},
            },
        },
        {
            "title": "ReadWindowsClipboardAndShellHistoryPolicyAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_windows_clipboard_and_shell_history_policy"},
                "expect_clipboard_history_enabled": {"type": "boolean", "description": "Optional assertion on whether Windows Clipboard History is effectively enabled."},
                "expect_cloud_clipboard_enabled": {"type": "boolean", "description": "Optional assertion on whether Cross-Device Cloud Clipboard sync is enabled."},
                "expect_clipboard_cloud_isolated": {"type": "boolean", "description": "Optional assertion that clipboard data does not sync or auto-upload to cloud."},
                "expect_clipboard_local_ephemeral": {"type": "boolean", "description": "Optional assertion that clipboard history is off and cloud clipboard is isolated."},
                "expect_recall_ai_analysis_disabled": {"type": "boolean", "description": "Optional assertion on whether Windows Recall / AI Data Analysis is disabled by policy."},
                "expect_recent_docs_tracking_enabled": {"type": "boolean", "description": "Optional assertion on whether Explorer Recent Documents history tracking is enabled."},
                "expect_activity_upload_policy_enabled": {"type": "boolean", "description": "Optional assertion on whether Activity History cloud upload policy is allowed."},
            },
        },
        {
            "title": "ReadWindowsFilesystemAndCodepagePostureAction",
            "type": "object",
            "required": ["kind"],
            "properties": {
                "kind": {"const": "read_windows_filesystem_and_codepage_posture"},
                "expect_utf8_system_beta": {"type": "boolean", "description": "Optional assertion on whether Windows UTF-8 system codepage (CP 65001) is active."},
                "expect_ansi_codepage": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Optional expected Windows ANSI codepage (e.g. 936 or 65001)."},
                "expect_long_paths_enabled": {"type": "boolean", "description": "Optional assertion on whether Win32 LongPathsEnabled (>260 chars) is active."},
                "expect_developer_mode_enabled": {"type": "boolean", "description": "Optional assertion on whether Windows Developer Mode is enabled."},
                "expect_powershell_effective_policy": {"type": "string", "enum": ["restricted", "allsigned", "remotesigned", "unrestricted", "bypass", "undefined"], "description": "Optional expected effective PowerShell execution policy."},
                "expect_default_terminal_mode": {"type": "string", "enum": ["windows_terminal", "conhost", "system_default", "custom"], "description": "Optional expected default Windows console delegation mode."},
                "expect_dev_symlink_ready": {"type": "boolean", "description": "Optional assertion that Developer Mode and local-to-local symlinks are both enabled."},
            },
        },
    ]
}

_EXPECT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "keep_process": {"type": "string", "description": "Expected foreground process name (e.g. mspaint.exe)."},
        "allow_window_switch": {"type": "boolean", "default": False},
        "allow_same_process_window_switch": {"type": "boolean", "default": False},
        "require_visual_evidence": {"type": "boolean", "default": True},
        "prevent_flood_leak": {"type": "boolean", "default": False},
        "max_click_change_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.35},
        "max_white_canvas_loss_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.45},
        "max_dominant_fill_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.65},
        "min_drag_change_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.0005},
        "max_drag_change_ratio": {"type": "number", "minimum": 0.0, "maximum": 1.0, "default": 0.45},
    },
}


def _load_mcp_server_class():
    try:
        from mcp.server.mcpserver import MCPServer

        return MCPServer
    except ImportError:
        from mcp.server.fastmcp import FastMCP  # type: ignore

        return FastMCP


def _as_tool_result(
    payload: dict[str, Any],
    *,
    image_base64: str | None = None,
    mime_type: str | None = None,
):
    """Wraps a JSON payload into an MCP CallToolResult with structured_content and single ImageContent.

    Eliminates base64 image duplication (Codex #33) while preserving `content[0].text` JSON
    compatibility for older clients AND direct `structuredContent` access for modern clients.
    """
    try:
        from mcp.types import CallToolResult, ImageContent, TextContent

        content: list[Any] = [TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))]
        if image_base64:
            content.append(
                ImageContent(
                    type="image",
                    data=image_base64,
                    mime_type=mime_type or "image/jpeg",
                )
            )
        return CallToolResult(content=content, structured_content=payload)
    except Exception:
        return json.dumps(payload, ensure_ascii=False)


def _foreground_matches_requested_app(app: str, fg: ForegroundWindowInfo | None) -> bool:
    """Checks whether `fg` genuinely matches requested `app` (Item #11)."""
    req = app.strip().lower()
    if not req or req == "foreground":
        return True
    if fg is None or not fg.process_name.strip():
        return False

    fg_proc = fg.process_name.strip().lower()
    fg_stem = fg_proc[:-4] if fg_proc.endswith(".exe") else fg_proc
    fg_title = (fg.window_title or "").strip().lower()
    req_stem = req[:-4] if req.endswith(".exe") else req

    if req in _APP_PROCESS_ALIASES:
        allowed = _APP_PROCESS_ALIASES[req]
        if fg_proc in allowed:
            # Windows UWP apps host under ApplicationFrameHost.exe — verify window title matches!
            if fg_proc == "applicationframehost.exe":
                if req in ("calculator", "calculatorapp", "calculatorapp.exe", "calc", "calc.exe", "计算器"):
                    return any(h in fg_title for h in _CALCULATOR_TITLE_HINTS)
                return req_stem in fg_title
            return True
        return False

    if fg_proc == req or fg_stem == req_stem:
        return True
    if fg_proc == "applicationframehost.exe" and req_stem and req_stem in fg_title:
        return True
    return False


def _format_pydantic_validation_error(exc: ValidationError, *, index: int | None = None) -> tuple[str, str]:
    """Returns `(field_path, human_reason)` from a Pydantic ValidationError (Item #29)."""
    errs = exc.errors()
    if not errs:
        prefix = f"actions[{index}]" if index is not None else "input"
        return (prefix, str(exc))
    first = errs[0]
    loc_parts = [str(p) for p in first.get("loc", ())]
    if index is not None:
        field_path = f"actions[{index}]" + ("." + ".".join(loc_parts) if loc_parts else "")
    else:
        field_path = ".".join(loc_parts) or "input"
    msg = str(first.get("msg", "validation error"))
    return (field_path, f"Validation failed at '{field_path}': {msg}")


class VeriPanePluginRuntime:
    """Stateful runtime backing the MCP server tools (reusable in-process for tests & stdio/HTTP)."""

    def __init__(
        self,
        *,
        config: BrainConfig,
        embedded_core: bool = True,
        core_live: bool = False,
        enable_hooks: bool = True,
        enable_overlay: bool = True,
        enable_hud: bool = False,
        audit_log_path: str | Path | None = None,
        memory_path: str | Path | None = None,
        consent_handler: ConsentHandler | None = None,
        danger_consent_handler: ConsentHandler | None = None,
        ocr_engine: Any | None = None,
        window_lister: Any | None = None,
        window_focuser: Any | None = None,
        window_closer: Any | None = None,
        window_alive_fn: Any | None = None,
        window_arranger: Any | None = None,
        app_spawner: Any | None = None,
        clipboard_reader: Any | None = None,
        clipboard_writer: Any | None = None,
        clipboard_clearer: Any | None = None,
        clipboard_seq_fn: Any | None = None,
        monitor_lister: Any | None = None,
        monitor_capturer: Any | None = None,
    ) -> None:
        self.config = config
        self.embedded_core = embedded_core
        self.core_live = core_live
        self.enable_hooks = enable_hooks
        self.enable_overlay = enable_overlay
        self.enable_hud = enable_hud
        self._custom_consent_handler: bool = consent_handler is not None
        self.consent_handler: ConsentHandler = consent_handler or prompt_local_desktop_consent
        self._danger_consent_handler: ConsentHandler | None = danger_consent_handler
        self.server_version: str = get_build_version()

        here = Path(__file__).resolve()
        pyz_root = next((p.parent for p in here.parents if p.suffix.lower() == ".pyz"), None)
        root = pyz_root if pyz_root is not None else here.parents[2]
        log_dir = root / "logs"
        self.audit = AuditLogger(audit_log_path or (log_dir / "mcp_audit.jsonl"))
        self.memory = ActionMemoryStore(memory_path or (log_dir / "action_memory.json"))
        self.auth = AuthorizationManager()
        self.gatekeeper = PreActionGatekeeper(config.safety, auth_manager=self.auth)
        self.voice = VoiceCommander()
        self._win_ocr: Any = ocr_engine if ocr_engine is not None else WinOcrEngine()
        self._window_lister: Any = window_lister
        self._window_focuser: Any = window_focuser
        self._window_closer: Any = window_closer
        self._window_alive_fn: Any = window_alive_fn
        self._window_arranger: Any = window_arranger
        self._app_spawner: Any = app_spawner
        self._clipboard_reader: Any = clipboard_reader
        self._clipboard_writer: Any = clipboard_writer
        self._clipboard_clearer: Any = clipboard_clearer
        self._clipboard_seq_fn: Any = clipboard_seq_fn
        self._monitor_lister: Any = monitor_lister
        self._monitor_capturer: Any = monitor_capturer

        self._embedded_server: Any = None
        self._ipc: CoreIpcClient | None = None
        self._orchestrator: CrossAppOrchestrator | None = None
        self._init_lock = asyncio.Lock()

        # Live operational telemetry (Items #18, #19), One-Time Auth counters & undo history
        self._pending_approvals: dict[str, dict[str, Any]] = {}
        self._one_time_prompt_count: int = 0
        self._danger_prompt_count: int = 0
        self._reversible_actions: list[dict[str, Any]] = []
        self._last_observed_estop: bool | None = None
        self._emergency_stop_updated_at_ms: int | None = None
        self._last_som_map: dict[int, SomElement] = {}
        self._last_som_hwnd: int = 0
        self._last_som_at_ms: int = 0
        self._hud_sync_task: asyncio.Task[None] | None = None
        self._hud = LocalDesktopResetHud(
            on_request_reset=self._on_hud_reset_clicked,
            on_request_estop=self._on_hud_estop_clicked,
            on_request_revoke_auth=self._on_hud_revoke_auth_clicked,
            enabled=enable_hud,
        )

    def _current_emergency_stop(self) -> bool | None:
        """Reads live emergency_stop state (True/False if connected, None if not yet started)."""
        cur: bool | None = None
        if self._embedded_server is not None:
            try:
                cur = bool(self._embedded_server.safety.is_stopped())
            except Exception:
                cur = None
        if cur is None and self._ipc is not None:
            cur = bool(self._ipc.emergency_stop)
        if cur is not None and cur != self._last_observed_estop:
            self._last_observed_estop = cur
            self._emergency_stop_updated_at_ms = int(time.time() * 1000)
        return cur

    async def _sync_hud_state(self) -> None:
        if not self._hud.enabled:
            return
        estop = self._current_emergency_stop()
        ota = self.auth.one_time_state()
        active_sessions = self.auth.list_active_sessions()
        await self._hud.update_state(
            emergency_stop=bool(estop),
            pending_approvals=len(self._pending_approvals),
            active_sessions=len(active_sessions),
            strict_mode=bool(self.config.safety.strict_mode),
            auth_state=str(ota.get("state", "not_granted")),
            auth_scope=str(ota.get("scope", "read_only")),
            auth_remaining_human=str(ota.get("remaining_human", "")),
            can_revoke=bool(ota.get("active") or len(active_sessions) > 0),
        )

    async def _hud_sync_loop(self) -> None:
        try:
            while True:
                await self._sync_hud_state()
                await asyncio.sleep(0.5)
        except asyncio.CancelledError:
            return

    async def _on_hud_reset_clicked(self) -> None:
        await self.local_safety_reset(
            require_confirm=True,
            reason="本机桌面悬浮急停控制条点击触发复位",
        )
        await self._sync_hud_state()

    async def _on_hud_estop_clicked(self) -> None:
        await self.tool_safety_emergency_stop()
        await self._sync_hud_state()

    async def _on_hud_revoke_auth_clicked(self) -> None:
        await self.local_revoke_one_time_auth(
            reason="本机桌面悬浮控制条一键撤销授权",
        )
        await self._sync_hud_state()

    # ---- One-Time Authorization Local Controls & Best-Effort Undo ----

    async def local_grant_one_time_auth(
        self,
        *,
        client_name: str = "local-user",
        scope: str | None = None,
        duration_mode: str | None = None,
        allowed_apps: list[str] | None = None,
        ttl_sec: float | None = None,
        require_confirm: bool = True,
        note: str = "",
    ) -> dict[str, Any]:
        """Local-only One-Time Authorization grant (remote callers CANNOT bypass local consent)."""
        t0 = time.perf_counter()
        eff_scope = scope if scope in ("all", "allowlist", "read_only") else self.config.safety.one_time_default_scope
        eff_duration = (
            duration_mode if duration_mode in ("session", "24h") else self.config.safety.one_time_default_duration
        )
        eff_apps = list(allowed_apps or [])
        consent_diag: dict[str, Any] = {}

        if require_confirm:
            req = build_one_time_auth_consent_request(
                client_name=client_name,
                default_scope=eff_scope,
                default_duration=eff_duration,
                allowed_apps=eff_apps or None,
                note=note,
                timeout_sec=self.config.safety.session_approval_timeout_sec,
            )
            approval_id = f"apr-{uuid.uuid4().hex[:8]}"
            now_ms = int(time.time() * 1000)
            self._pending_approvals[approval_id] = {
                "approval_id": approval_id,
                "kind": "one_time_auth",
                "client_name": client_name,
                "scope": eff_scope,
                "duration_mode": eff_duration,
                "started_at_ms": now_ms,
                "expires_at_ms": now_ms + req.timeout_sec * 1000,
            }
            self._one_time_prompt_count += 1
            await self._sync_hud_state()
            try:
                consent = await self.consent_handler(req)
            finally:
                self._pending_approvals.pop(approval_id, None)
                await self._sync_hud_state()

            consent_diag = {
                "dialog_shown": consent.dialog_shown,
                "windows_session_id": consent.windows_session_id,
            }
            if not consent.approved:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                self.audit.record(
                    event_type="one_time_auth",
                    tool="local_grant_one_time_auth",
                    client_name=client_name,
                    auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                    verdict=f"local_consent_{consent.status}",
                    ok=False,
                    duration_ms=ms,
                    details={"scope": eff_scope, "duration_mode": eff_duration, "reason": consent.reason, **consent_diag},
                )
                return {
                    "ok": False,
                    "approved": False,
                    "status": consent.status,
                    "error_code": f"local_consent_{consent.status}",
                    "reason": consent.reason or f"Local one-time authorization {consent.status}",
                    "one_time_auth": self.auth.one_time_state(),
                    "duration_ms": ms,
                    **consent_diag,
                }
            if consent.selected_scope in ("all", "allowlist", "read_only"):
                eff_scope = consent.selected_scope
            if consent.selected_duration in ("session", "24h"):
                eff_duration = consent.selected_duration
            if consent.selected_allowlist:
                eff_apps = list(consent.selected_allowlist)

        grant = self.auth.grant_one_time(
            scope=eff_scope,  # type: ignore[arg-type]
            duration_mode=eff_duration,  # type: ignore[arg-type]
            allowed_apps=eff_apps,
            ttl_sec=ttl_sec,
            idle_timeout_sec=self.config.safety.one_time_idle_timeout_sec,
            client_name=client_name,
            granted_by="local_user",
            note=note,
        )
        await self._sync_hud_state()
        ms = round((time.perf_counter() - t0) * 1000, 1)
        pub = grant.to_public_dict()
        self.audit.record(
            event_type="one_time_auth",
            tool="local_grant_one_time_auth",
            client_name=grant.client_name,
            session_id=grant.grant_id,
            auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            verdict="approved_by_local_user" if require_confirm else "granted_local_api",
            ok=True,
            duration_ms=ms,
            details={"scope": grant.scope, "duration_mode": grant.duration_mode, "allowed_apps": pub["allowed_apps"], **consent_diag},
        )
        return {
            "ok": True,
            "approved": True,
            "status": "approved" if require_confirm else "granted",
            "auth_mode": "strict_4tier" if self.config.safety.strict_mode else "one_time",
            "grant_id": grant.grant_id,
            "session_id": grant.grant_id,
            "one_time_auth": pub,
            "duration_ms": ms,
            **consent_diag,
        }

    async def local_revoke_one_time_auth(self, *, reason: str = "user_revoked") -> dict[str, Any]:
        """Immediately revokes One-Time Authorization and active sessions, reverting to read-only."""
        t0 = time.perf_counter()
        revoked = self.auth.revoke_one_time(reason=reason, revoke_sessions=True)
        await self._sync_hud_state()
        ms = round((time.perf_counter() - t0) * 1000, 1)
        state = self.auth.one_time_state()
        self.audit.record(
            event_type="one_time_auth",
            tool="local_revoke_one_time_auth",
            auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            verdict="revoked" if revoked else "already_inactive",
            ok=True,
            duration_ms=ms,
            details={"reason": reason, "state": state["state"]},
        )
        return {
            "ok": True,
            "revoked": revoked,
            "status": "revoked" if revoked else "already_read_only",
            "reason": reason,
            "one_time_auth": state,
            "duration_ms": ms,
        }

    async def reject_remote_one_time_extend(
        self, *, client_name: str = "remote-ai", reason: str = ""
    ) -> dict[str, Any]:
        """Explicitly rejects any remote attempt to self-grant or silently extend One-Time Authorization."""
        t0 = time.perf_counter()
        ms = round((time.perf_counter() - t0) * 1000, 2)
        msg = (
            "Remote AI cannot self-grant or silently extend One-Time Authorization. "
            "Only the local user on the host desktop can approve or renew authorization."
        )
        self.audit.record(
            event_type="one_time_auth",
            tool="remote_one_time_extend",
            client_name=client_name,
            auth_tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            verdict="denied_remote_extend",
            ok=False,
            duration_ms=ms,
            details={"reason": reason or msg},
        )
        return {
            "ok": False,
            "approved": False,
            "status": "denied",
            "error_code": "remote_one_time_extend_denied",
            "reason": msg,
            "duration_ms": ms,
        }

    async def _ensure_one_time_auth_if_needed(
        self,
        *,
        client_name: str = "external-ai",
        session_id: str = "",
        is_write: bool = True,
    ) -> dict[str, Any] | None:
        """Auto-prompts ONCE on first write command when `auto_prompt_one_time_auth=True` in One-Time Mode."""
        if not is_write or self.config.safety.strict_mode or not self.config.safety.auto_prompt_one_time_auth:
            return None
        ota = self.auth.one_time_state()
        if ota["active"] and ota["can_write"]:
            return None
        if session_id:
            sess = self.auth.get_session(session_id)
            if sess is not None and sess.is_active():
                return None
        if ota["state"] in ("read_only", "expired", "revoked"):
            return {
                "ok": False,
                "status": "read_only_mode",
                "error_code": f"one_time_auth_{ota['state']}",
                "tier": AuthTier.TIER_1_SESSION_GRANT.value,
                "reason": (
                    f"One-Time Authorization is in {ota['state']} state (read-only mode); "
                    "local user must re-authorize before write operations."
                ),
                "one_time_auth": ota,
            }
        # First command (`not_granted`): prompt the local user ONCE!
        res = await self.local_grant_one_time_auth(
            client_name=client_name,
            require_confirm=self.config.safety.require_local_session_approval,
            note="首次控屏指挥请求一次授权",
        )
        if not res.get("ok"):
            return {
                "ok": False,
                "status": res.get("status", "denied"),
                "error_code": res.get("error_code", "one_time_auth_denied"),
                "tier": AuthTier.TIER_1_SESSION_GRANT.value,
                "reason": res.get("reason", "Local user did not approve one-time authorization"),
                "one_time_auth": self.auth.one_time_state(),
            }
        ota_after = self.auth.one_time_state()
        if not ota_after.get("can_write"):
            return {
                "ok": False,
                "status": "read_only_mode",
                "error_code": "one_time_auth_read_only",
                "tier": AuthTier.TIER_1_SESSION_GRANT.value,
                "reason": "Local user selected read-only mode — write operations are blocked.",
                "one_time_auth": ota_after,
            }
        return None

    async def _maybe_confirm_danger_action(
        self,
        *,
        danger_category: str,
        reason: str,
        action_summary: str,
        foreground_app: str = "",
    ) -> tuple[bool, dict[str, Any]]:
        """Prompts local-only confirmation modal for the 5 real danger classes (fail-closed!)."""
        handler: ConsentHandler | None = self._danger_consent_handler
        if (
            handler is None
            and self.core_live
            and self.config.safety.prompt_local_danger_confirmation
            and not self._custom_consent_handler
            and not self.config.safety.strict_mode
        ):
            handler = prompt_local_desktop_consent

        cat = danger_category or "system_security"
        label = DANGER_CATEGORY_LABELS.get(cat, cat)
        if handler is None:
            return (
                False,
                {
                    "confirmation_status": "confirmation_required_not_prompted",
                    "danger_category": cat,
                    "danger_label": label,
                },
            )

        req = build_danger_action_consent_request(
            danger_category=cat,
            danger_label=label,
            action_summary=action_summary,
            foreground_app=foreground_app,
            reason=reason,
            timeout_sec=max(5, int(self.config.safety.session_approval_timeout_sec)),
        )
        approval_id = f"dng-{uuid.uuid4().hex[:8]}"
        now_ms = int(time.time() * 1000)
        self._pending_approvals[approval_id] = {
            "approval_id": approval_id,
            "kind": "danger_action",
            "danger_category": cat,
            "started_at_ms": now_ms,
            "expires_at_ms": now_ms + req.timeout_sec * 1000,
        }
        self._danger_prompt_count += 1
        await self._sync_hud_state()
        try:
            consent = await handler(req)
        finally:
            self._pending_approvals.pop(approval_id, None)
            await self._sync_hud_state()

        self.audit.record(
            event_type="danger_confirm",
            tool="local_danger_confirmation",
            auth_tier=AuthTier.TIER_2_CONFIRM_EACH.value,
            verdict="approved_by_local_user" if consent.approved else f"local_consent_{consent.status}",
            ok=consent.approved,
            duration_ms=consent.elapsed_ms,
            details={
                "danger_category": cat,
                "foreground_app": foreground_app,
                "action_summary": action_summary[:120],
                "dialog_shown": consent.dialog_shown,
            },
        )
        if consent.approved:
            return (
                True,
                {
                    "confirmation_status": "approved_by_local_user",
                    "danger_category": cat,
                    "danger_label": label,
                    "dialog_shown": consent.dialog_shown,
                },
            )
        return (
            False,
            {
                "confirmation_status": f"local_consent_{consent.status}",
                "danger_category": cat,
                "danger_label": label,
                "dialog_shown": consent.dialog_shown,
                "reason": consent.reason or f"Local danger confirmation {consent.status}",
            },
        )

    def _record_reversible_action(self, *, kind: str, foreground: ForegroundWindowInfo | None, detail: str) -> None:
        self._reversible_actions.append(
            {
                "timestamp_ms": int(time.time() * 1000),
                "kind": kind,
                "process_name": foreground.process_name if foreground else "",
                "hwnd": int(foreground.hwnd) if foreground else 0,
                "detail": detail[:120],
                "undo_hotkey": ["ctrl", "z"],
            }
        )
        if len(self._reversible_actions) > 50:
            self._reversible_actions = self._reversible_actions[-50:]

    async def local_undo_last_action(self) -> dict[str, Any]:
        """Best-effort undo (`Ctrl+Z`) for the most recent reversible desktop action."""
        t0 = time.perf_counter()
        if not self._reversible_actions:
            return {
                "ok": False,
                "status": "nothing_to_undo",
                "reason": "No reversible actions recorded in current session.",
                "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            }
        ipc = await self.ensure_connected()
        if self._current_emergency_stop() or ipc.emergency_stop:
            return {
                "ok": False,
                "status": "blocked_by_emergency_stop",
                "reason": "Cannot undo while EMERGENCY_STOP is active.",
                "duration_ms": round((time.perf_counter() - t0) * 1000, 1),
            }
        last = self._reversible_actions.pop()
        res = await ipc.execute_action(HotkeyAction(keys=["ctrl", "z"]))
        ms = round((time.perf_counter() - t0) * 1000, 1)
        self.audit.record(
            event_type="undo",
            tool="local_undo_last_action",
            verdict="undone" if res.ok else "undo_failed",
            ok=res.ok,
            duration_ms=ms,
            details={"reverted_action": last},
        )
        return {
            "ok": res.ok,
            "status": "undone" if res.ok else "undo_failed",
            "reverted_action": last,
            "remaining_reversible": len(self._reversible_actions),
            "duration_ms": ms,
        }

    async def start_background_services(self) -> None:
        """Eagerly boots embedded core + interactive desktop HUD when running as live daemon."""
        await self.ensure_connected()
        if self.enable_hud:
            await self._hud.start()
            await self._sync_hud_state()
            if self._hud_sync_task is None or self._hud_sync_task.done():
                self._hud_sync_task = asyncio.create_task(self._hud_sync_loop())

    async def ensure_connected(self) -> CoreIpcClient:
        async with self._init_lock:
            if self._ipc is not None and self._ipc.hello is not None:
                return self._ipc

            if self.embedded_core and self._embedded_server is None:
                core_py_dir = str(Path(__file__).resolve().parents[2] / "core_py")
                if core_py_dir not in sys.path:
                    sys.path.insert(0, core_py_dir)
                from veripane_core_py.config import EngineConfig
                from veripane_core_py.ipc import CoreEngineServer

                core_cfg = EngineConfig(
                    host=self.config.ipc.host,
                    port=0 if self.config.ipc.port == 0 else self.config.ipc.port,
                    auth_token=self.config.ipc.token,
                    dry_run=not self.core_live,
                    enable_hooks=self.enable_hooks,
                    enable_overlay=self.enable_overlay,
                    max_fps=10,
                    scale_width=1280,
                )
                self._embedded_server = CoreEngineServer(core_cfg)
                bound_port = await self._embedded_server.start()
                self.config.ipc.port = bound_port

            self._ipc = CoreIpcClient(self.config.ipc)
            await self._ipc.connect()
            self._current_emergency_stop()

            api_key = self.config.model.resolved_api_key()
            if self.config.model.provider in ("ollama", "ui-tars", "lmstudio", "vllm") or bool(api_key):
                model_adapter = create_model_adapter(self.config.model)
            else:
                model_adapter = LocalVisualGroundingAdapter()

            self._orchestrator = CrossAppOrchestrator(
                config=self.config,
                ipc=self._ipc,
                model=model_adapter,
                auth_manager=self.auth,
                gatekeeper=self.gatekeeper,
                memory=self.memory,
            )
            return self._ipc

    async def shutdown(self) -> None:
        if self._hud_sync_task is not None and not self._hud_sync_task.done():
            self._hud_sync_task.cancel()
        self._hud_sync_task = None
        await self._hud.stop()
        if self._ipc is not None:
            await self._ipc.close()
            self._ipc = None
        if self._embedded_server is not None:
            await self._embedded_server.stop()
            self._embedded_server = None
        if hasattr(self._win_ocr, "close"):
            try:
                self._win_ocr.close()
            except Exception:
                pass
        if self._orchestrator is not None and hasattr(self._orchestrator, "close"):
            try:
                self._orchestrator.close()
            except Exception:
                pass
        self._orchestrator = None

    # ---- Tool implementations (also callable directly in Python tests) ----

    async def tool_session_open(
        self,
        *,
        client_name: str,
        allowed_apps: list[str],
        allow_login: bool = False,
        ttl_sec: int = 600,
        note: str = "",
        scope: str = "",
        duration_mode: str = "",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not client_name or not client_name.strip():
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "approved": False,
                "active": False,
                "status": "invalid_input",
                "error_code": "invalid_client_name",
                "field": "client_name",
                "session_id": None,
                "reason": "client_name must be a non-empty string",
                "duration_ms": ms,
            }

        use_one_time = (
            not self.config.safety.strict_mode
            and (
                scope in ("all", "allowlist", "read_only")
                or duration_mode in ("session", "24h")
                or (len(allowed_apps) == 1 and allowed_apps[0].strip() == "*")
            )
        )
        eff_scope = scope if scope in ("all", "allowlist", "read_only") else (
            "all" if (not allowed_apps or "*" in allowed_apps) else "allowlist"
        )
        eff_duration = duration_mode if duration_mode in ("session", "24h") else self.config.safety.one_time_default_duration
        eff_apps = list(allowed_apps)

        consent_diag: dict[str, Any] = {}
        if self.config.safety.require_local_session_approval:
            if use_one_time:
                req = build_one_time_auth_consent_request(
                    client_name=client_name,
                    default_scope=eff_scope,
                    default_duration=eff_duration,
                    allowed_apps=eff_apps if eff_apps and eff_apps != ["*"] else None,
                    note=note,
                    timeout_sec=self.config.safety.session_approval_timeout_sec,
                )
                self._one_time_prompt_count += 1
            else:
                req = build_session_consent_request(
                    client_name=client_name,
                    allowed_apps=allowed_apps,
                    allow_login=allow_login,
                    ttl_sec=ttl_sec,
                    note=note,
                    timeout_sec=self.config.safety.session_approval_timeout_sec,
                )
            approval_id = f"apr-{uuid.uuid4().hex[:8]}"
            now_ms = int(time.time() * 1000)
            self._pending_approvals[approval_id] = {
                "approval_id": approval_id,
                "kind": "one_time_auth" if use_one_time else "session_open",
                "client_name": client_name,
                "allowed_apps": list(allowed_apps),
                "allow_login": bool(allow_login),
                "started_at_ms": now_ms,
                "expires_at_ms": now_ms + req.timeout_sec * 1000,
            }
            await self._sync_hud_state()
            try:
                consent = await self.consent_handler(req)
            finally:
                self._pending_approvals.pop(approval_id, None)
                await self._sync_hud_state()

            consent_diag = {
                "dialog_shown": consent.dialog_shown,
                "windows_session_id": consent.windows_session_id,
            }
            if not consent.approved:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                self.audit.record(
                    event_type="session",
                    tool="session_open",
                    client_name=client_name,
                    session_id="",
                    auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                    verdict=f"local_consent_{consent.status}",
                    ok=False,
                    duration_ms=ms,
                    details={
                        "allowed_apps": allowed_apps,
                        "allow_login": allow_login,
                        "ttl_sec": ttl_sec,
                        "reason": consent.reason,
                        **consent_diag,
                    },
                )
                return {
                    "ok": False,
                    "approved": False,
                    "active": False,
                    "status": consent.status,
                    "error_code": f"local_consent_{consent.status}",
                    "session_id": None,
                    "client_name": client_name,
                    "allowed_apps": allowed_apps,
                    "reason": consent.reason or f"Local user consent {consent.status}",
                    "duration_ms": ms,
                    **consent_diag,
                }
            if use_one_time:
                if consent.selected_scope in ("all", "allowlist", "read_only"):
                    eff_scope = consent.selected_scope
                if consent.selected_duration in ("session", "24h"):
                    eff_duration = consent.selected_duration
                if consent.selected_allowlist:
                    eff_apps = list(consent.selected_allowlist)
            verdict_label = "approved_by_local_user"
        else:
            verdict_label = "granted_config_bypass"

        if use_one_time:
            ota_grant = self.auth.grant_one_time(
                scope=eff_scope,  # type: ignore[arg-type]
                duration_mode=eff_duration,  # type: ignore[arg-type]
                allowed_apps=eff_apps,
                ttl_sec=None if duration_mode in ("session", "24h") else (ttl_sec if ttl_sec != 600 else None),
                idle_timeout_sec=self.config.safety.one_time_idle_timeout_sec,
                client_name=client_name,
                granted_by="local_user" if self.config.safety.require_local_session_approval else "local_config",
                note=note,
            )
            ota_pub = ota_grant.to_public_dict()
            ms = round((time.perf_counter() - t0) * 1000, 1)
            res = {
                "ok": True,
                "auth_mode": "one_time",
                "session_id": ota_grant.grant_id,
                "grant_id": ota_grant.grant_id,
                "client_name": ota_grant.client_name,
                "allowed_apps": ota_pub["allowed_apps"],
                "allow_login": eff_scope != "read_only",
                "active": ota_pub["active"],
                "revoked": False,
                "remaining_sec": ota_pub["remaining_sec"],
                "remaining_human": ota_pub["remaining_human"],
                "scope": ota_grant.scope,
                "duration_mode": ota_grant.duration_mode,
                "one_time_auth": ota_pub,
                "approved": True,
                "status": "approved" if self.config.safety.require_local_session_approval else "approved_by_config",
                "duration_ms": ms,
                **consent_diag,
            }
            await self._sync_hud_state()
            self.audit.record(
                event_type="one_time_auth",
                tool="session_open",
                client_name=ota_grant.client_name,
                session_id=ota_grant.grant_id,
                auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
                verdict=verdict_label,
                ok=True,
                duration_ms=ms,
                details={
                    "scope": ota_grant.scope,
                    "duration_mode": ota_grant.duration_mode,
                    "allowed_apps": ota_pub["allowed_apps"],
                    **consent_diag,
                },
            )
            return res

        grant = self.auth.open_session(
            client_name=client_name,
            allowed_apps=allowed_apps,
            allow_login=allow_login,
            ttl_sec=ttl_sec,
            note=note,
        )
        ms = round((time.perf_counter() - t0) * 1000, 1)
        res = {
            "ok": True,
            "auth_mode": "strict_4tier" if self.config.safety.strict_mode else "one_time",
            **grant.to_public_dict(),
            "approved": True,
            "status": "approved" if self.config.safety.require_local_session_approval else "approved_by_config",
            "duration_ms": ms,
            **consent_diag,
        }
        await self._sync_hud_state()
        self.audit.record(
            event_type="session",
            tool="session_open",
            client_name=grant.client_name,
            session_id=grant.session_id,
            auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            verdict=verdict_label,
            ok=True,
            duration_ms=ms,
            details={
                "allowed_apps": res["allowed_apps"],
                "allow_login": allow_login,
                "ttl_sec": ttl_sec,
                **consent_diag,
            },
        )
        return res

    async def tool_session_status(self, *, include_history: bool = False) -> dict[str, Any]:
        estop = self._current_emergency_stop()
        active_sessions = self.auth.list_active_sessions()
        hist_sessions = self.auth.list_historical_sessions(masked=True, limit=50)
        ota_state = self.auth.one_time_state()
        out: dict[str, Any] = {
            "ok": True,
            "server_version": self.server_version,
            "dry_run": not self.core_live,
            "auth_mode": "strict_4tier" if self.config.safety.strict_mode else "one_time",
            "strict_mode": bool(self.config.safety.strict_mode),
            "one_time_auth": ota_state,
            "one_time_prompt_count": self._one_time_prompt_count,
            "danger_prompt_count": self._danger_prompt_count,
            "remote_one_time_extend_allowed": False,
            "reversible_actions_count": len(self._reversible_actions),
            "emergency_stop": estop,
            "emergency_stop_updated_at_ms": self._emergency_stop_updated_at_ms,
            "operable": (estop is False),
            "require_local_session_approval": self.config.safety.require_local_session_approval,
            "remote_safety_reset_allowed": False,
            "windows_session_id": get_current_windows_session_id(),
            "local_reset_hud": self._hud.status_dict(),
            "pending_approvals_count": len(self._pending_approvals),
            "pending_approvals": list(self._pending_approvals.values()),
            "guarded_apps": sorted(self.auth.guarded_apps),
            "active_sessions_count": len(active_sessions),
            "active_sessions": active_sessions,
            "sessions": active_sessions,  # Default active-only (Item #27 minimal disclosure)
            "revoked_or_expired_count": len(hist_sessions),
            "memory_stats": self.memory.stats(),
        }
        if include_history:
            out["historical_sessions"] = hist_sessions
        return out

    async def tool_session_revoke(self, *, session_id: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        ok = self.auth.revoke_session(session_id)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        await self._sync_hud_state()
        self.audit.record(
            event_type="session",
            tool="session_revoke",
            session_id=session_id,
            auth_tier=AuthTier.TIER_1_SESSION_GRANT.value,
            verdict="revoked" if ok else "not_found",
            ok=ok,
            duration_ms=ms,
        )
        return {
            "ok": ok,
            "status": "revoked" if ok else "not_found",
            "revoked": ok,
            "session_id": session_id,
            "duration_ms": ms,
        }

    async def _list_open_windows(self, monitor: Any, *, max_windows: int = 30) -> list[WindowEntry]:
        if self._window_lister is not None:
            return list(self._window_lister())
        return await asyncio.to_thread(
            list_desktop_windows,
            monitor,
            gatekeeper=self.gatekeeper,
            auth_manager=self.auth,
            max_windows=max_windows,
        )

    async def _query_monitors_detailed(self, fallback_monitor: Any = None) -> list[dict[str, Any]]:
        if self._monitor_lister is not None:
            return list(self._monitor_lister())

        def _query() -> list[dict[str, Any]]:
            try:
                from veripane_core_py.dpi import query_monitors_detailed

                return list(query_monitors_detailed())
            except Exception:
                if fallback_monitor is not None:
                    d = fallback_monitor.model_dump() if hasattr(fallback_monitor, "model_dump") else dict(fallback_monitor)
                    return [
                        {
                            "index": int(d.get("index", 0)),
                            "left": int(d.get("left", 0)),
                            "top": int(d.get("top", 0)),
                            "width": int(d.get("width", 1920)),
                            "height": int(d.get("height", 1080)),
                            "work_area": [
                                int(d.get("left", 0)),
                                int(d.get("top", 0)),
                                int(d.get("width", 1920)),
                                int(d.get("height", 1080)),
                            ],
                            "dpi_x": int(d.get("dpi_x", 96)),
                            "dpi_y": int(d.get("dpi_y", 96)),
                            "is_primary": bool(d.get("is_primary", True)),
                        }
                    ]
                return []

        return await asyncio.to_thread(_query)

    async def _capture_monitor_once(self, mon_dict: dict[str, Any]) -> Any:
        """Captures a single fresh frame from a specific monitor index (for multi-monitor screen_observe)."""
        if self._monitor_capturer is not None:
            return self._monitor_capturer(mon_dict)

        def _cap() -> Any:
            import base64
            from types import SimpleNamespace

            from veripane_core_py.capture import ScreenCapturer
            from veripane_core_py.protocol import MonitorInfo

            mi = MonitorInfo(
                index=int(mon_dict.get("index", 0)),
                left=int(mon_dict.get("left", 0)),
                top=int(mon_dict.get("top", 0)),
                width=int(mon_dict.get("width", 1920)),
                height=int(mon_dict.get("height", 1080)),
                dpi_x=int(mon_dict.get("dpi_x", 96)),
                dpi_y=int(mon_dict.get("dpi_y", 96)),
                is_primary=bool(mon_dict.get("is_primary", False)),
            )
            capturer = ScreenCapturer(mi, scale_width=1280, jpeg_quality=78, min_dirty_ratio=0.0)
            try:
                pkt = capturer.capture_next(force=True)
                if pkt is None:
                    return None
                return SimpleNamespace(
                    frame_id=int(pkt.frame_id),
                    timestamp_ms=int(pkt.timestamp_ms),
                    physical_width=int(pkt.physical_width),
                    physical_height=int(pkt.physical_height),
                    encoded_width=int(pkt.encoded_width),
                    encoded_height=int(pkt.encoded_height),
                    capture_latency_ms=float(pkt.capture_latency_ms),
                    mime_type=str(pkt.mime_type),
                    image_base64=str(pkt.image_base64),
                )
            finally:
                capturer.close()

        return await asyncio.to_thread(_cap)

    async def tool_screen_observe(
        self,
        *,
        include_image: bool = False,
        max_uia: int = 80,
        require_fresh: bool = True,
        annotate_som: bool = False,
        include_ocr: str = "auto",
        include_windows: bool = False,
        monitor_index: int | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not isinstance(max_uia, int) or isinstance(max_uia, bool) or max_uia < 0 or max_uia > 200:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "invalid_max_uia",
                "field": "max_uia",
                "allowed_range": [0, 200],
                "reason": f"max_uia must be an integer between 0 and 200, got {max_uia!r}",
                "duration_ms": ms,
            }
        if include_ocr not in ("auto", "always", "never"):
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "invalid_include_ocr",
                "field": "include_ocr",
                "allowed_values": ["auto", "always", "never"],
                "reason": f"include_ocr must be one of ['auto', 'always', 'never'], got {include_ocr!r}",
                "duration_ms": ms,
            }
        if monitor_index is not None and (
            not isinstance(monitor_index, int) or isinstance(monitor_index, bool) or monitor_index < 0 or monitor_index > 16
        ):
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "invalid_monitor_index",
                "field": "monitor_index",
                "allowed_range": [0, 16],
                "reason": f"monitor_index must be an integer in [0, 16] or null, got {monitor_index!r}",
                "duration_ms": ms,
            }

        ipc = await self.ensure_connected()
        primary_idx = int(ipc.hello.monitor.index) if ipc.hello else 0
        target_mon_dict: dict[str, Any] | None = None
        prefetched_monitors: list[dict[str, Any]] | None = None
        if monitor_index is not None:
            prefetched_monitors = await self._query_monitors_detailed(ipc.hello.monitor if ipc.hello else None)
            if monitor_index >= len(prefetched_monitors):
                ms = round((time.perf_counter() - t0) * 1000, 1)
                return {
                    "ok": False,
                    "status": "invalid_input",
                    "error_code": "monitor_index_out_of_range",
                    "field": "monitor_index",
                    "available_monitors": len(prefetched_monitors),
                    "reason": f"monitor_index={monitor_index} out of range (only {len(prefetched_monitors)} monitor(s) connected)",
                    "duration_ms": ms,
                }
            target_mon_dict = prefetched_monitors[monitor_index]

        prev_f = ipc.frames.peek()
        prev_fid = prev_f.frame_id if prev_f is not None else 0

        async def _fetch_frame() -> tuple[Any, bool]:
            if target_mon_dict is not None and (monitor_index != primary_idx or self._monitor_capturer is not None):
                f_alt = await self._capture_monitor_once(target_mon_dict)
                return f_alt, (f_alt is not None)
            await ipc.request_frame()
            f = await ipc.frames.wait_next(
                timeout=2.0, min_frame_id=prev_fid if require_fresh else 0
            )
            newer = f is not None and (f.frame_id > prev_fid or prev_fid == 0)
            if f is None and require_fresh:
                await ipc.request_frame()
                f = await ipc.frames.wait_next(timeout=1.5, min_frame_id=prev_fid)
                newer = f is not None and (f.frame_id > prev_fid or prev_fid == 0)
            if f is None:
                f = ipc.frames.peek()
                newer = False
            return f, newer

        async def _fetch_windows() -> list[WindowEntry]:
            if not include_windows:
                return []
            mon_info_w = ipc.hello.monitor if ipc.hello else None
            return await self._list_open_windows(mon_info_w, max_windows=30)

        async def _fetch_monitors() -> list[dict[str, Any]]:
            if prefetched_monitors is not None:
                return prefetched_monitors
            if not include_windows:
                return []
            mon_info_w = ipc.hello.monitor if ipc.hello else None
            return await self._query_monitors_detailed(mon_info_w)

        # Run GPU screen capture, COM UIA snapshot, window inventory, and multi-monitor layout concurrently!
        (frame, got_newer), uia, open_wins, monitors_detailed = await asyncio.gather(
            _fetch_frame(),
            ipc.request_uia(max_elements=max_uia),
            _fetch_windows(),
            _fetch_monitors(),
        )
        uia_sampled_at_ms = int(time.time() * 1000)
        elements = list(uia.elements[:max_uia]) if max_uia > 0 else []

        observed_at_ms = int(time.time() * 1000)
        estop = self._current_emergency_stop()
        if estop is None:
            estop = bool(ipc.emergency_stop)

        frame_meta: dict[str, Any] | None = None
        if frame is not None:
            captured_at_ms = int(frame.timestamp_ms or 0)
            frame_age_ms = max(0, observed_at_ms - captured_at_ms) if captured_at_ms > 0 else None
            is_fresh = bool(got_newer and (frame_age_ms is None or frame_age_ms <= 3000))
            stale_warning = ""
            if not is_fresh:
                stale_warning = (
                    "Returned cached frame (no newer frame captured within timeout); "
                    "do not rely on this frame alone for time-sensitive clicks."
                )
            frame_meta = {
                "frame_id": frame.frame_id,
                "captured_at_ms": captured_at_ms,
                "observed_at_ms": observed_at_ms,
                "frame_age_ms": frame_age_ms,
                "uia_sampled_at_ms": uia_sampled_at_ms,
                "is_fresh": is_fresh,
                "stale_warning": stale_warning,
                "physical_size": [frame.physical_width, frame.physical_height],
                "encoded_size": [frame.encoded_width, frame.encoded_height],
                "capture_latency_ms": frame.capture_latency_ms,
            }

        interactive_count = sum(
            1
            for e in elements
            if e.is_enabled and e.control_type in _INTERACTIVE_UIA_TYPES and bool(e.name.strip())
        )
        content_interactive_count = sum(
            1
            for e in elements
            if e.is_enabled
            and e.control_type in _INTERACTIVE_UIA_TYPES
            and bool(e.name.strip())
            and e.name.strip().lower() not in _WINDOW_CHROME_NAMES
            and e.automation_id not in _WINDOW_CHROME_AUTO_IDS
        )
        named_count = sum(1 for e in elements if bool(e.name.strip()))
        uia_truncated = bool(max_uia > 0 and len(elements) >= max_uia)
        locatability = (
            "high"
            if content_interactive_count >= 5
            else ("medium" if content_interactive_count >= 2 else "low")
        )

        fg_hwnd = int(uia.foreground.hwnd) if uia.foreground else 0

        # Hybrid Windows.Media.Ocr fallback: runs automatically on sparse/zero-UIA content areas
        # (ignoring standard Win32 title-bar chrome buttons) when annotate_som=True, or when include_ocr='always'.
        should_run_ocr = (
            frame is not None
            and bool(frame.image_base64)
            and (
                include_ocr == "always"
                or (include_ocr == "auto" and annotate_som and content_interactive_count < 3)
            )
        )
        ocr_used = False
        ocr_ms = 0.0
        ocr_lang = ""
        ocr_boxes: list[Any] = []
        ocr_uia_els: list[Any] = []
        if should_run_ocr and frame is not None:
            try:
                mon_info = ipc.hello.monitor if ipc.hello else None
                if hasattr(self._win_ocr, "recognize_window_or_frame"):
                    ocr_res = await asyncio.to_thread(
                        self._win_ocr.recognize_window_or_frame,
                        frame.image_base64,
                        hwnd=fg_hwnd,
                        monitor=mon_info,
                    )
                else:
                    ocr_res = await asyncio.to_thread(self._win_ocr.recognize_base64, frame.image_base64)
                ocr_ms = float(getattr(ocr_res, "elapsed_ms", 0.0))
                ocr_lang = str(getattr(ocr_res, "active_language", "") or "")
                if getattr(ocr_res, "ok", False):
                    ocr_used = True
                    ocr_boxes = list(getattr(ocr_res, "boxes", []) or [])
                    ocr_uia_els = ocr_boxes_to_uia_elements(ocr_boxes)
            except Exception as exc:
                logger.warning("Windows OCR fallback failed cleanly: %s", exc)

        som_marks = (
            build_som_elements(
                elements,
                ocr_elements=ocr_uia_els if ocr_uia_els else None,
                foreground_hwnd=fg_hwnd,
                max_marks=min(60, max(1, max_uia if max_uia > 0 else 60)),
            )
            if (elements or ocr_uia_els)
            else []
        )
        if som_marks:
            self._last_som_map = {m.element_id: m for m in som_marks}
            self._last_som_hwnd = fg_hwnd
            self._last_som_at_ms = uia_sampled_at_ms

        out: dict[str, Any] = {
            "ok": True,
            "status": "ok",
            "emergency_stop": estop,
            "dry_run": ipc.hello.dry_run if ipc.hello else True,
            "observed_monitor_index": int(monitor_index) if monitor_index is not None else primary_idx,
            "monitor": target_mon_dict if target_mon_dict is not None else (ipc.hello.monitor.model_dump() if ipc.hello else None),
            "foreground": uia.foreground.model_dump() if uia.foreground else None,
            "uia_sampled_at_ms": uia_sampled_at_ms,
            "uia_element_count": len(elements),
            "uia_elements": [e.model_dump() for e in elements],
            "uia_diagnostics": {
                "source": "com_uia+win_ocr" if ocr_used else "com_uia",
                "max_uia": max_uia,
                "truncated": uia_truncated,
                "named_count": named_count,
                "interactive_count": interactive_count,
                "content_interactive_count": content_interactive_count,
                "locatability": locatability,
                "ocr_fallback_used": ocr_used,
                "ocr_element_count": len(ocr_boxes),
                "visual_grounding_recommended": (
                    max_uia > 0 and content_interactive_count < 3 and len(ocr_boxes) == 0
                ),
            },
            "frame_meta": frame_meta,
            "duration_ms": 0.0,
        }
        if ocr_used or include_ocr == "always":
            out["ocr_used"] = ocr_used
            out["ocr_ms"] = ocr_ms
            out["ocr_language"] = ocr_lang
            out["ocr_element_count"] = len(ocr_boxes)
            out["ocr_elements"] = [b.to_dict() for b in ocr_boxes]

        if include_windows:
            out["open_window_count"] = len(open_wins)
            out["open_windows"] = [w.to_public_dict() for w in open_wins]
            out["monitor_count"] = len(monitors_detailed)
            out["monitors"] = monitors_detailed
        if annotate_som:
            out["som_annotated"] = True
            out["som_element_count"] = len(som_marks)
            out["som_elements"] = [m.to_dict() for m in som_marks]

        if include_image and frame is not None:
            if annotate_som and som_marks:
                try:
                    som_b64, som_ms = await asyncio.to_thread(
                        render_som_jpeg_base64, frame.image_base64, som_marks
                    )
                    out["image_base64"] = som_b64
                    out["mime_type"] = "image/jpeg"
                    out["som_render_ms"] = som_ms
                except Exception as exc:
                    logger.warning("Set-of-Mark JPEG render failed (returning raw frame): %s", exc)
                    out["image_base64"] = frame.image_base64
                    out["mime_type"] = frame.mime_type
                    out["som_annotated"] = False
            else:
                out["image_base64"] = frame.image_base64
                out["mime_type"] = frame.mime_type

        ms = round((time.perf_counter() - t0) * 1000, 1)
        out["duration_ms"] = ms

        self.audit.record(
            event_type="observe",
            tool="screen_observe",
            auth_tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
            verdict="allow",
            ok=True,
            duration_ms=ms,
            details={
                "foreground": uia.foreground.process_name if uia.foreground else "",
                "uia_count": len(elements),
                "frame_id": frame.frame_id if frame else None,
                "is_fresh": frame_meta["is_fresh"] if frame_meta else False,
            },
        )
        return out

    async def tool_desktop_execute_goal(
        self,
        *,
        goal: str,
        session_id: str = "",
        mode: str = "control",
        allow_fast_path: bool = True,
        allow_memory_replay: bool = True,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not goal or not goal.strip():
            ms = round((time.perf_counter() - t0) * 1000, 1)
            self.audit.record(
                event_type="execute_goal",
                tool="desktop_execute_goal",
                session_id=session_id,
                auth_tier="mixed",
                verdict="invalid_input",
                ok=False,
                duration_ms=ms,
                details={"reason": "Empty goal", "mode": mode},
            )
            return {
                "ok": False,
                "goal": goal,
                "mode": mode,
                "status": "invalid_input",
                "error_code": "empty_goal",
                "field": "goal",
                "reason": "goal must be a non-empty instruction string",
                "all_passed": False,
                "planned_count": 0,
                "completed_count": 0,
                "failed_count": 0,
                "skipped_count": 0,
                "total_latency_ms": ms,
                "subtasks": [],
                "readback_summary": "Invalid input: goal must be a non-empty instruction string.",
            }

        if mode not in ("control", "guide"):
            ms = round((time.perf_counter() - t0) * 1000, 1)
            self.audit.record(
                event_type="execute_goal",
                tool="desktop_execute_goal",
                session_id=session_id,
                auth_tier="mixed",
                verdict="invalid_input",
                ok=False,
                duration_ms=ms,
                details={"reason": f"Unsupported mode: {mode!r}", "goal": goal[:80]},
            )
            return {
                "ok": False,
                "goal": goal,
                "mode": mode,
                "status": "invalid_input",
                "error_code": "invalid_mode",
                "field": "mode",
                "allowed_values": ["control", "guide"],
                "reason": f"Unsupported mode {mode!r}; allowed values: ['control', 'guide']",
                "all_passed": False,
                "planned_count": 0,
                "completed_count": 0,
                "failed_count": 0,
                "skipped_count": 0,
                "total_latency_ms": ms,
                "subtasks": [],
                "readback_summary": f"Invalid mode {mode!r}; allowed values are 'control' or 'guide'.",
            }

        ota_block = await self._ensure_one_time_auth_if_needed(
            client_name="external-ai",
            session_id=session_id,
            is_write=(mode == "control"),
        )
        if ota_block is not None:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "goal": goal,
                "mode": mode,
                "status": ota_block["status"],
                "error_code": ota_block["error_code"],
                "reason": ota_block["reason"],
                "one_time_auth": ota_block.get("one_time_auth"),
                "all_passed": False,
                "planned_count": 0,
                "completed_count": 0,
                "failed_count": 1,
                "skipped_count": 0,
                "total_latency_ms": ms,
                "subtasks": [],
                "readback_summary": ota_block["reason"],
            }

        await self.ensure_connected()
        assert self._orchestrator is not None
        res = await self._orchestrator.execute_goal(
            goal,
            session_id=session_id,
            mode=mode,
            allow_fast_path=allow_fast_path,
            allow_memory_replay=allow_memory_replay,
        )
        ms = round((time.perf_counter() - t0) * 1000, 1)
        payload = asdict(res)
        payload["ok"] = bool(res.all_passed)
        if not res.all_passed and not payload.get("reason"):
            first_fail = next((s for s in res.subtasks if not s.passed), None)
            if first_fail is not None:
                payload["reason"] = first_fail.blocked_reason or first_fail.readback or first_fail.status
                payload["failed_subtask"] = first_fail.kind
                payload["failed_status"] = first_fail.status
        grant = self.auth.get_session(session_id) if session_id else None
        self.audit.record(
            event_type="execute_goal",
            tool="desktop_execute_goal",
            client_name=grant.client_name if grant else "",
            session_id=session_id,
            auth_tier="mixed",
            verdict=res.status if not res.all_passed else "completed",
            ok=res.all_passed,
            duration_ms=ms,
            details={
                "goal": goal,
                "mode": mode,
                "status": res.status,
                "readback_summary": res.readback_summary,
                "planned_count": res.planned_count,
                "completed_count": res.completed_count,
                "failed_count": res.failed_count,
                "skipped_count": res.skipped_count,
                "subtask_count": len(res.subtasks),
            },
        )
        return payload

    async def tool_desktop_perform_actions(
        self,
        *,
        actions: list[dict[str, Any]],
        session_id: str = "",
        target_text: str = "",
        verify_after: bool = True,
        expect: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        grant = self.auth.get_session(session_id) if session_id else None

        # Item #24: Empty actions array is invalid input, never fake success!
        if not isinstance(actions, list) or len(actions) == 0:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            reason = "actions must be a non-empty list containing at least 1 action"
            self.audit.record(
                event_type="perform_actions",
                tool="desktop_perform_actions",
                client_name=grant.client_name if grant else "",
                session_id=session_id,
                verdict="invalid_input",
                ok=False,
                duration_ms=ms,
                details={
                    "error_code": "empty_actions",
                    "reason": reason,
                    "requested_count": 0,
                    "checked_count": 0,
                    "dispatched_count": 0,
                    "executed_count": 0,
                    "blocked_count": 0,
                    "verified_passed_count": 0,
                    "skipped_count": 0,
                },
            )
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "empty_actions",
                "field": "actions",
                "failed_phase": "pre_validation",
                "failed_step": 0,
                "reason": reason,
                "aborted_on_deviation": False,
                "deviation_kind": "",
                "metrics": {},
                "requested_count": 0,
                "checked_count": 0,
                "dispatched_count": 0,
                "executed_count": 0,
                "blocked_count": 0,
                "verified_passed_count": 0,
                "skipped_count": 0,
                "duration_ms": ms,
                "results": [],
            }

        # Item #15 & #29: Pre-validate `expect` and ALL actions BEFORE executing step 0!
        try:
            expectation = parse_expectation(expect)
        except ValueError as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            reason = str(exc)
            self.audit.record(
                event_type="perform_actions",
                tool="desktop_perform_actions",
                client_name=grant.client_name if grant else "",
                session_id=session_id,
                verdict="invalid_input",
                ok=False,
                duration_ms=ms,
                details={
                    "error_code": "invalid_expect",
                    "field": "expect",
                    "reason": reason,
                    "requested_count": len(actions),
                    "executed_count": 0,
                },
            )
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "invalid_expect",
                "field": "expect",
                "failed_phase": "pre_validation",
                "failed_step": 0,
                "reason": reason,
                "aborted_on_deviation": False,
                "deviation_kind": "",
                "metrics": {},
                "requested_count": len(actions),
                "checked_count": 0,
                "dispatched_count": 0,
                "executed_count": 0,
                "blocked_count": 0,
                "verified_passed_count": 0,
                "skipped_count": len(actions),
                "duration_ms": ms,
                "results": [],
            }

        parsed_actions: list[Any] = []
        resolved_som_meta: list[SomElement | None] = []
        _parsers = _MCP_SEMANTIC_PARSERS
        for idx, raw in enumerate(actions):
            parser_fn = _parsers.get(raw.get("kind")) if isinstance(raw, dict) else None
            if parser_fn is not None:
                try:
                    parsed_actions.append(parser_fn(raw, index=idx))
                    resolved_som_meta.append(None)
                except ValueError as exc:
                    reason = str(exc)
                    ms = round((time.perf_counter() - t0) * 1000, 1)
                    self.audit.record(
                        event_type="perform_actions",
                        tool="desktop_perform_actions",
                        client_name=grant.client_name if grant else "",
                        session_id=session_id,
                        verdict="invalid_input",
                        ok=False,
                        duration_ms=ms,
                        details={
                            "error_code": "validation_error",
                            "invalid_index": idx,
                            "field": f"actions[{idx}]",
                            "reason": reason,
                            "requested_count": len(actions),
                            "checked_count": idx,
                            "dispatched_count": 0,
                            "executed_count": 0,
                            "blocked_count": 0,
                            "verified_passed_count": 0,
                            "skipped_count": len(actions),
                        },
                    )
                    return {
                        "ok": False,
                        "status": "invalid_input",
                        "error_code": "validation_error",
                        "field": f"actions[{idx}]",
                        "invalid_index": idx,
                        "failed_phase": "pre_validation",
                        "failed_step": idx + 1,
                        "reason": reason,
                        "aborted_on_deviation": False,
                        "deviation_kind": "",
                        "metrics": {},
                        "requested_count": len(actions),
                        "checked_count": idx,
                        "dispatched_count": 0,
                        "executed_count": 0,
                        "blocked_count": 0,
                        "verified_passed_count": 0,
                        "skipped_count": len(actions),
                        "duration_ms": ms,
                        "results": [],
                    }
                continue

            raw_for_parse = raw
            som_match: SomElement | None = None
            if (
                isinstance(raw, dict)
                and "element_id" in raw
                and raw.get("kind") in ("click", "move", "scroll")
            ):
                eid = raw.get("element_id")
                if not isinstance(eid, int) or isinstance(eid, bool) or eid < 1:
                    ms = round((time.perf_counter() - t0) * 1000, 1)
                    reason = f"Validation failed at 'actions[{idx}].element_id': must be a positive integer"
                    return {
                        "ok": False,
                        "status": "invalid_input",
                        "error_code": "validation_error",
                        "field": f"actions[{idx}].element_id",
                        "invalid_index": idx,
                        "failed_phase": "pre_validation",
                        "failed_step": idx + 1,
                        "reason": reason,
                        "aborted_on_deviation": False,
                        "deviation_kind": "",
                        "metrics": {},
                        "requested_count": len(actions),
                        "checked_count": idx,
                        "dispatched_count": 0,
                        "executed_count": 0,
                        "blocked_count": 0,
                        "verified_passed_count": 0,
                        "skipped_count": len(actions),
                        "duration_ms": ms,
                        "results": [],
                    }
                som_match = self._last_som_map.get(eid)
                if som_match is None:
                    ms = round((time.perf_counter() - t0) * 1000, 1)
                    reason = (
                        f"Unknown Set-of-Mark element_id={eid} at actions[{idx}]: "
                        "call screen_observe(annotate_som=True) first to refresh element IDs."
                    )
                    return {
                        "ok": False,
                        "status": "invalid_input",
                        "error_code": "unknown_element_id",
                        "field": f"actions[{idx}].element_id",
                        "invalid_index": idx,
                        "failed_phase": "pre_validation",
                        "failed_step": idx + 1,
                        "reason": reason,
                        "aborted_on_deviation": False,
                        "deviation_kind": "",
                        "metrics": {},
                        "requested_count": len(actions),
                        "checked_count": idx,
                        "dispatched_count": 0,
                        "executed_count": 0,
                        "blocked_count": 0,
                        "verified_passed_count": 0,
                        "skipped_count": len(actions),
                        "duration_ms": ms,
                        "results": [],
                    }
                raw_for_parse = {k: v for k, v in raw.items() if k != "element_id"}
                raw_for_parse["x"] = som_match.center_norm[0]
                raw_for_parse["y"] = som_match.center_norm[1]

            try:
                parsed_actions.append(ACTION_ADAPTER.validate_python(raw_for_parse))
                resolved_som_meta.append(som_match)
            except ValidationError as exc:
                field_path, reason = _format_pydantic_validation_error(exc, index=idx)
                ms = round((time.perf_counter() - t0) * 1000, 1)
                self.audit.record(
                    event_type="perform_actions",
                    tool="desktop_perform_actions",
                    client_name=grant.client_name if grant else "",
                    session_id=session_id,
                    verdict="invalid_input",
                    ok=False,
                    duration_ms=ms,
                    details={
                        "error_code": "validation_error",
                        "invalid_index": idx,
                        "field": field_path,
                        "reason": reason,
                        "requested_count": len(actions),
                        "checked_count": idx,
                        "dispatched_count": 0,
                        "executed_count": 0,
                        "blocked_count": 0,
                        "verified_passed_count": 0,
                        "skipped_count": len(actions),
                    },
                )
                return {
                    "ok": False,
                    "status": "invalid_input",
                    "error_code": "validation_error",
                    "field": field_path,
                    "invalid_index": idx,
                    "failed_phase": "pre_validation",
                    "failed_step": idx + 1,
                    "reason": reason,
                    "aborted_on_deviation": False,
                    "deviation_kind": "",
                    "metrics": {},
                    "requested_count": len(actions),
                    "checked_count": idx,
                    "dispatched_count": 0,
                    "executed_count": 0,
                    "blocked_count": 0,
                    "verified_passed_count": 0,
                    "skipped_count": len(actions),
                    "duration_ms": ms,
                    "results": [],
                }

        batch_has_writes = any(
            not (
                isinstance(a, _READ_ONLY_SPEC_TYPES)
                or (isinstance(a, ClipboardOpsSpec) and a.op == "read")
            )
            for a in parsed_actions
        )
        ota_block = await self._ensure_one_time_auth_if_needed(
            client_name=grant.client_name if grant else "external-ai",
            session_id=session_id,
            is_write=batch_has_writes,
        )
        if ota_block is not None:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            return {
                "ok": False,
                "status": ota_block["status"],
                "error_code": ota_block["error_code"],
                "failed_phase": "one_time_auth",
                "failed_step": 1,
                "tier": ota_block.get("tier", AuthTier.TIER_1_SESSION_GRANT.value),
                "reason": ota_block["reason"],
                "one_time_auth": ota_block.get("one_time_auth"),
                "aborted_on_deviation": False,
                "deviation_kind": "",
                "metrics": {},
                "requested_count": len(actions),
                "checked_count": 0,
                "dispatched_count": 0,
                "executed_count": 0,
                "blocked_count": 1,
                "verified_passed_count": 0,
                "skipped_count": len(actions),
                "duration_ms": ms,
                "results": [],
            }

        ipc = await self.ensure_connected()
        # Optimization: defer initial COM UIA snapshot when step 1 is a self-grounding action
        # (focus_window / click_text / type_into) and no Set-of-Mark element_id needs HWND validation!
        first_act = parsed_actions[0]
        need_initial_uia = any(m is not None for m in resolved_som_meta) or not isinstance(
            first_act, _SELF_GROUNDING_SPEC_TYPES
        )
        uia: Any = await ipc.request_uia(max_elements=60) if need_initial_uia else None
        # Guard: if any action used a Set-of-Mark element_id, ensure foreground window hasn't switched!
        if any(m is not None for m in resolved_som_meta) and self._last_som_hwnd and uia is not None:
            cur_hwnd = int(uia.foreground.hwnd) if uia.foreground else 0
            if cur_hwnd and cur_hwnd != self._last_som_hwnd:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                reason = (
                    f"Foreground window changed since screen_observe (expected hwnd={self._last_som_hwnd}, "
                    f"current hwnd={cur_hwnd}); re-run screen_observe(annotate_som=True) before clicking by element_id."
                )
                return {
                    "ok": False,
                    "status": "stale_target",
                    "error_code": "stale_som_element",
                    "failed_phase": "pre_validation",
                    "failed_step": 1,
                    "reason": reason,
                    "aborted_on_deviation": False,
                    "deviation_kind": "window_changed",
                    "metrics": {"expected_hwnd": self._last_som_hwnd, "current_hwnd": cur_hwnd},
                    "requested_count": len(actions),
                    "checked_count": 0,
                    "dispatched_count": 0,
                    "executed_count": 0,
                    "blocked_count": 1,
                    "verified_passed_count": 0,
                    "skipped_count": len(actions),
                    "duration_ms": ms,
                    "results": [],
                }
        results: list[dict[str, Any]] = []
        all_ok = True
        aborted_on_deviation = False
        deviation_kind = ""
        deviation_reason = ""
        deviation_metrics: dict[str, Any] = {}

        # Hoisted failure diagnostics (Items #20, #22, #30)
        top_status = "completed"
        top_error_code = ""
        failed_step: int | None = None
        failed_phase = ""
        failed_tier = ""
        failed_rule_id = ""
        top_reason = ""
        confirmation_required = False
        confirmation_status = ""
        confirmation_id = ""
        confirmation_countdown_ms = 0

        # Accurate counters (Item #16)
        requested_count = len(parsed_actions)
        checked_count = 0
        dispatched_count = 0
        executed_count = 0
        blocked_count = 0
        verified_passed_count = 0

        verifier = PostActionVerifier(expectation)
        is_live = bool(ipc.hello and not ipc.hello.dry_run)

        for idx, (raw, act, som_el) in enumerate(zip(actions, parsed_actions, resolved_som_meta)):
            checked_count += 1
            if isinstance(act, WaitUntilSpec):
                dispatched_count += 1
                if uia is None and act.condition == "ocr_text":
                    uia = await ipc.request_uia(max_elements=0)
                fg_hwnd_wait = int(uia.foreground.hwnd) if (uia is not None and uia.foreground) else 0
                mon_wait = ipc.hello.monitor if ipc.hello else None

                def _run_wait_ocr(b64: str) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(
                            b64, hwnd=fg_hwnd_wait, monitor=mon_wait
                        )
                    return self._win_ocr.recognize_base64(b64)

                wait_outcome = await execute_wait_until(
                    act,
                    ipc=ipc,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_run_wait_ocr,
                )
                step_record_w: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": wait_outcome.matched,
                    "executed": wait_outcome.matched,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": wait_outcome.blocked_by_emergency_stop,
                    "tier": AuthTier.TIER_0_DEFAULT_OPEN.value,
                    "message": wait_outcome.reason,
                    "wait_result": wait_outcome.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "wait_until_condition_checked",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_record_w)
                if not wait_outcome.matched:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "wait_until"
                    failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                    top_reason = wait_outcome.reason
                    if wait_outcome.blocked_by_emergency_stop:
                        blocked_count += 1
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    else:
                        top_status = "wait_timeout"
                        top_error_code = "wait_until_timeout"
                    break
                executed_count += 1
                # Refresh UIA so any subsequent action in the batch is gated against the latest window!
                next_act = parsed_actions[idx + 1] if idx + 1 < len(parsed_actions) else None
                if wait_outcome.last_uia is not None and act.condition == "uia_text":
                    uia = wait_outcome.last_uia
                elif next_act is not None and not isinstance(
                    next_act, (FocusWindowSpec, ClickTextSpec, TypeIntoSpec)
                ):
                    uia = await ipc.request_uia(max_elements=60)
                continue

            if isinstance(act, AssertScreenSpec):
                dispatched_count += 1
                mon_info_a = ipc.hello.monitor if ipc.hello else None

                async def _list_wins_for_assert() -> list[WindowEntry]:
                    return await self._list_open_windows(mon_info_a, max_windows=50)

                def _assert_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                as_out = await execute_assert_screen(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_assert_ocr,
                    list_windows_fn=_list_wins_for_assert,
                )
                if as_out.last_uia is not None:
                    uia = as_out.last_uia
                step_rec_a: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": as_out.passed,
                    "executed": as_out.passed,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": as_out.blocked_by_emergency_stop,
                    "tier": AuthTier.TIER_3_NEVER_TOUCH.value
                    if as_out.denied_by_tier3
                    else AuthTier.TIER_0_DEFAULT_OPEN.value,
                    "rule_id": as_out.rule_id,
                    "message": as_out.reason,
                    "assert_result": as_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "assert_screen_evaluated",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_a)
                if not as_out.passed:
                    all_ok = False
                    failed_step = idx + 1
                    top_reason = as_out.reason
                    if as_out.blocked_by_emergency_stop:
                        blocked_count += 1
                        failed_phase = "assert_screen"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    elif as_out.denied_by_tier3:
                        blocked_count += 1
                        failed_phase = "gatekeeper"
                        failed_tier = AuthTier.TIER_3_NEVER_TOUCH.value
                        failed_rule_id = as_out.rule_id
                        top_status = "denied"
                        top_error_code = as_out.rule_id or "tier3_blocked"
                    else:
                        failed_phase = "assert_screen"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "assertion_failed"
                        top_error_code = "assertion_failed"
                    break
                executed_count += 1
                continue

            if isinstance(act, LaunchAppSpec):
                dispatched_count += 1
                mon_info_l = ipc.hello.monitor if ipc.hello else None

                async def _list_wins_for_launch() -> list[WindowEntry]:
                    return await self._list_open_windows(mon_info_l, max_windows=50)

                launch_out = await execute_launch_app(
                    act,
                    list_windows_fn=_list_wins_for_launch,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    spawn_fn=self._app_spawner,
                    focus_fn=self._window_focuser,
                )
                step_rec_l: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": launch_out.ok,
                    "executed": launch_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": launch_out.blocked_by_emergency_stop,
                    "tier": launch_out.tier,
                    "rule_id": launch_out.rule_id,
                    "message": launch_out.reason,
                    "launch_result": launch_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "launch_app_window_verified" if launch_out.ok else launch_out.status,
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if launch_out.status == "confirmation_required":
                    approved_l, l_meta = await self._maybe_confirm_danger_action(
                        danger_category=launch_out.danger_category or "system_security",
                        reason=launch_out.reason,
                        action_summary=f"launch_app({act.app!r}, args={list(act.args)!r})",
                        foreground_app=act.app,
                    )
                    confirmation_required = True
                    confirmation_status = str(
                        l_meta.get("confirmation_status") or "confirmation_required_not_prompted"
                    )
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = launch_out.countdown_ms
                    step_rec_l["danger_category"] = launch_out.danger_category
                    step_rec_l["confirmation_required"] = True
                    step_rec_l["confirmation_status"] = confirmation_status
                    step_rec_l["confirmation_id"] = confirmation_id
                    step_rec_l["countdown_ms"] = confirmation_countdown_ms
                    if "dialog_shown" in l_meta:
                        step_rec_l["dialog_shown"] = l_meta["dialog_shown"]
                    if not approved_l and l_meta.get("reason"):
                        step_rec_l["message"] = l_meta["reason"]
                        launch_out.reason = l_meta["reason"]
                results.append(step_rec_l)
                if not launch_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if launch_out.status in ("denied", "confirmation_required")
                        else "launch_app"
                    )
                    failed_tier = launch_out.tier
                    failed_rule_id = launch_out.rule_id
                    top_status = launch_out.status
                    top_error_code = launch_out.error_code
                    top_reason = launch_out.reason
                    if launch_out.blocked_by_emergency_stop or launch_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                next_act = parsed_actions[idx + 1] if idx + 1 < len(parsed_actions) else None
                if next_act is not None and not isinstance(next_act, _SELF_GROUNDING_SPEC_TYPES):
                    uia = await ipc.request_uia(max_elements=60)
                else:
                    uia = None
                continue

            if isinstance(act, CloseWindowSpec):
                dispatched_count += 1
                mon_info_c = ipc.hello.monitor if ipc.hello else None
                wins_close = await self._list_open_windows(mon_info_c, max_windows=50)
                close_out = await execute_close_window(
                    act,
                    windows=wins_close,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    close_fn=self._window_closer,
                    is_alive_fn=self._window_alive_fn,
                )
                step_rec_c: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": close_out.ok,
                    "executed": close_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": close_out.blocked_by_emergency_stop,
                    "tier": close_out.tier,
                    "rule_id": close_out.rule_id,
                    "message": close_out.reason,
                    "close_result": close_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "close_window_verified_gone" if close_out.ok else close_out.status,
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if close_out.status == "confirmation_required":
                    confirmation_required = True
                    confirmation_status = "confirmation_required_not_prompted"
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = close_out.countdown_ms
                    step_rec_c["confirmation_required"] = True
                    step_rec_c["confirmation_status"] = confirmation_status
                    step_rec_c["confirmation_id"] = confirmation_id
                    step_rec_c["countdown_ms"] = confirmation_countdown_ms
                results.append(step_rec_c)
                if not close_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if close_out.status in ("denied", "confirmation_required")
                        else "close_window"
                    )
                    failed_tier = close_out.tier
                    failed_rule_id = close_out.rule_id
                    top_status = close_out.status
                    top_error_code = close_out.error_code
                    top_reason = close_out.reason
                    if close_out.blocked_by_emergency_stop or close_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                next_act = parsed_actions[idx + 1] if idx + 1 < len(parsed_actions) else None
                if next_act is not None and not isinstance(next_act, _SELF_GROUNDING_SPEC_TYPES):
                    uia = await ipc.request_uia(max_elements=60)
                else:
                    uia = None
                continue

            if isinstance(act, FocusWindowSpec):
                dispatched_count += 1
                mon_info_f = ipc.hello.monitor if ipc.hello else None
                wins_now = await self._list_open_windows(mon_info_f, max_windows=50)
                focus_outcome = await execute_focus_window(
                    act,
                    windows=wins_now,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    focus_fn=self._window_focuser,
                )
                step_record_f: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": focus_outcome.ok,
                    "executed": focus_outcome.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": focus_outcome.blocked_by_emergency_stop,
                    "tier": focus_outcome.tier,
                    "rule_id": focus_outcome.rule_id,
                    "message": focus_outcome.reason,
                    "focus_result": {
                        "status": focus_outcome.status,
                        "elapsed_ms": focus_outcome.elapsed_ms,
                        "target": focus_outcome.target,
                    },
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "focus_window_verified_foreground",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_record_f)
                if not focus_outcome.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if focus_outcome.status == "denied" else "focus_window"
                    failed_tier = focus_outcome.tier
                    failed_rule_id = focus_outcome.rule_id
                    top_status = focus_outcome.status
                    top_error_code = focus_outcome.error_code
                    top_reason = focus_outcome.reason
                    if focus_outcome.blocked_by_emergency_stop or focus_outcome.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                next_act = parsed_actions[idx + 1] if idx + 1 < len(parsed_actions) else None
                if next_act is not None and not isinstance(
                    next_act, _SELF_GROUNDING_SPEC_TYPES
                ):
                    uia = await ipc.request_uia(max_elements=60)
                else:
                    uia = None
                continue

            if isinstance(act, WindowArrangeSpec):
                dispatched_count += 1
                mon_info_wa = ipc.hello.monitor if ipc.hello else None
                wins_arr = await self._list_open_windows(mon_info_wa, max_windows=50)
                arr_out = await execute_window_arrange(
                    act,
                    windows=wins_arr,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    arrange_fn=self._window_arranger,
                )
                step_rec_wa: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": arr_out.ok,
                    "executed": arr_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": arr_out.blocked_by_emergency_stop,
                    "tier": arr_out.tier,
                    "rule_id": arr_out.rule_id,
                    "message": arr_out.reason,
                    "arrange_result": arr_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "window_arrange_applied" if arr_out.ok else arr_out.status,
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if arr_out.status == "confirmation_required":
                    approved_wa, wa_meta = await self._maybe_confirm_danger_action(
                        danger_category=arr_out.danger_category or "system_security",
                        reason=arr_out.reason,
                        action_summary=f"window_arrange(layout={act.layout!r}, process={act.process_name!r}, hwnd={act.hwnd!r})",
                        foreground_app=str((arr_out.target or {}).get("process_name", act.process_name)),
                    )
                    confirmation_required = True
                    confirmation_status = str(
                        wa_meta.get("confirmation_status") or "confirmation_required_not_prompted"
                    )
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = arr_out.countdown_ms
                    step_rec_wa["danger_category"] = arr_out.danger_category
                    step_rec_wa["confirmation_required"] = True
                    step_rec_wa["confirmation_status"] = confirmation_status
                    step_rec_wa["confirmation_id"] = confirmation_id
                    step_rec_wa["countdown_ms"] = confirmation_countdown_ms
                    if "dialog_shown" in wa_meta:
                        step_rec_wa["dialog_shown"] = wa_meta["dialog_shown"]
                    if not approved_wa and wa_meta.get("reason"):
                        step_rec_wa["message"] = wa_meta["reason"]
                        arr_out.reason = wa_meta["reason"]
                results.append(step_rec_wa)
                if not arr_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if arr_out.status in ("denied", "confirmation_required")
                        else "window_arrange"
                    )
                    failed_tier = arr_out.tier
                    failed_rule_id = arr_out.rule_id
                    top_status = arr_out.status
                    top_error_code = arr_out.error_code
                    top_reason = arr_out.reason
                    if arr_out.blocked_by_emergency_stop or arr_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                next_act = parsed_actions[idx + 1] if idx + 1 < len(parsed_actions) else None
                if next_act is not None and not isinstance(next_act, _SELF_GROUNDING_SPEC_TYPES):
                    uia = await ipc.request_uia(max_elements=60)
                else:
                    uia = None
                continue

            if isinstance(act, ClipboardOpsSpec):
                dispatched_count += 1
                fg_clip = uia.foreground if (uia is not None and uia.foreground is not None) else None
                clip_out = await execute_clipboard_ops(
                    act,
                    ipc=ipc,
                    foreground=fg_clip,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    read_fn=self._clipboard_reader,
                    write_fn=self._clipboard_writer,
                    clear_fn=self._clipboard_clearer,
                    seq_fn=self._clipboard_seq_fn,
                )
                step_rec_cl: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": clip_out.ok,
                    "executed": clip_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": clip_out.blocked_by_emergency_stop,
                    "tier": clip_out.tier,
                    "rule_id": clip_out.rule_id,
                    "message": clip_out.reason,
                    "clipboard_result": clip_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"clipboard_ops_{clip_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if clip_out.status == "confirmation_required":
                    approved_cl, cl_meta = await self._maybe_confirm_danger_action(
                        danger_category=clip_out.danger_category or "system_security",
                        reason=clip_out.reason,
                        action_summary=f"clipboard_ops(op={act.op!r})",
                        foreground_app=fg_clip.process_name if fg_clip else "",
                    )
                    confirmation_required = True
                    confirmation_status = str(
                        cl_meta.get("confirmation_status") or "confirmation_required_not_prompted"
                    )
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = clip_out.countdown_ms
                    step_rec_cl["danger_category"] = clip_out.danger_category
                    step_rec_cl["confirmation_required"] = True
                    step_rec_cl["confirmation_status"] = confirmation_status
                    step_rec_cl["confirmation_id"] = confirmation_id
                    step_rec_cl["countdown_ms"] = confirmation_countdown_ms
                    if "dialog_shown" in cl_meta:
                        step_rec_cl["dialog_shown"] = cl_meta["dialog_shown"]
                    if not approved_cl and cl_meta.get("reason"):
                        step_rec_cl["message"] = cl_meta["reason"]
                        clip_out.reason = cl_meta["reason"]
                results.append(step_rec_cl)
                if not clip_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if clip_out.status in ("denied", "confirmation_required")
                        else "clipboard_ops"
                    )
                    failed_tier = clip_out.tier
                    failed_rule_id = clip_out.rule_id
                    top_status = clip_out.status
                    top_error_code = clip_out.error_code
                    top_reason = clip_out.reason
                    if clip_out.blocked_by_emergency_stop or clip_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, FileDialogSpec):
                dispatched_count += 1
                fd_out = await execute_file_dialog(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_fd: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": fd_out.ok,
                    "executed": fd_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": fd_out.blocked_by_emergency_stop,
                    "tier": fd_out.tier,
                    "rule_id": fd_out.rule_id,
                    "message": fd_out.reason,
                    "file_dialog_result": fd_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"file_dialog_{fd_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if fd_out.status == "confirmation_required":
                    approved_fd, fd_meta = await self._maybe_confirm_danger_action(
                        danger_category=fd_out.danger_category or "delete_format",
                        reason=fd_out.reason,
                        action_summary=f"file_dialog(mode={act.mode!r}, path={fd_out.resolved_path!r})",
                        foreground_app="file_dialog",
                    )
                    confirmation_required = True
                    confirmation_status = str(
                        fd_meta.get("confirmation_status") or "confirmation_required_not_prompted"
                    )
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = fd_out.countdown_ms
                    step_rec_fd["danger_category"] = fd_out.danger_category
                    step_rec_fd["confirmation_required"] = True
                    step_rec_fd["confirmation_status"] = confirmation_status
                    step_rec_fd["confirmation_id"] = confirmation_id
                    step_rec_fd["countdown_ms"] = confirmation_countdown_ms
                    if "dialog_shown" in fd_meta:
                        step_rec_fd["dialog_shown"] = fd_meta["dialog_shown"]
                    if not approved_fd and fd_meta.get("reason"):
                        step_rec_fd["message"] = fd_meta["reason"]
                        fd_out.reason = fd_meta["reason"]
                results.append(step_rec_fd)
                if not fd_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if fd_out.status in ("denied", "confirmation_required")
                        else "file_dialog"
                    )
                    failed_tier = fd_out.tier
                    failed_rule_id = fd_out.rule_id
                    top_status = fd_out.status
                    top_error_code = fd_out.error_code
                    top_reason = fd_out.reason
                    if fd_out.blocked_by_emergency_stop or fd_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, ReadTableSpec):
                dispatched_count += 1

                def _tbl_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                tbl_out = await execute_read_table(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_tbl_ocr,
                )
                if tbl_out.last_uia is not None:
                    uia = tbl_out.last_uia
                step_rec_tb: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": tbl_out.ok,
                    "executed": tbl_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": tbl_out.blocked_by_emergency_stop,
                    "tier": tbl_out.tier,
                    "rule_id": tbl_out.rule_id,
                    "message": tbl_out.reason,
                    "table_result": tbl_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_table_{tbl_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_tb)
                if not tbl_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if tbl_out.status == "denied" else "read_table"
                    failed_tier = tbl_out.tier
                    failed_rule_id = tbl_out.rule_id
                    top_status = tbl_out.status
                    top_error_code = tbl_out.error_code
                    top_reason = tbl_out.reason
                    if tbl_out.blocked_by_emergency_stop or tbl_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ContextMenuSpec):
                dispatched_count += 1

                def _cm_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                cm_out = await execute_context_menu(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_cm_ocr,
                )
                if cm_out.last_uia is not None:
                    uia = cm_out.last_uia
                step_rec_cm: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cm_out.ok,
                    "executed": cm_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cm_out.blocked_by_emergency_stop,
                    "tier": cm_out.tier,
                    "rule_id": cm_out.rule_id,
                    "message": cm_out.reason,
                    "context_menu_result": cm_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"context_menu_{cm_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cm)
                if not cm_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if cm_out.status in ("denied", "confirmation_required")
                        else "context_menu"
                    )
                    failed_tier = cm_out.tier
                    failed_rule_id = cm_out.rule_id
                    top_status = cm_out.status
                    top_error_code = cm_out.error_code
                    top_reason = cm_out.reason
                    if cm_out.blocked_by_emergency_stop or cm_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, SetSliderSpec):
                dispatched_count += 1
                sl_out = await execute_set_slider(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if sl_out.last_uia is not None:
                    uia = sl_out.last_uia
                step_rec_sl: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sl_out.ok,
                    "executed": sl_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sl_out.blocked_by_emergency_stop,
                    "tier": sl_out.tier,
                    "rule_id": sl_out.rule_id,
                    "message": sl_out.reason,
                    "slider_result": sl_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"set_slider_{sl_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sl)
                if not sl_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sl_out.status in ("denied", "confirmation_required")
                        else "set_slider"
                    )
                    failed_tier = sl_out.tier
                    failed_rule_id = sl_out.rule_id
                    top_status = sl_out.status
                    top_error_code = sl_out.error_code
                    top_reason = sl_out.reason
                    if sl_out.blocked_by_emergency_stop or sl_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, SelectTabSpec):
                dispatched_count += 1
                tb_out = await execute_select_tab(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if tb_out.last_uia is not None:
                    uia = tb_out.last_uia
                step_rec_tab: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": tb_out.ok,
                    "executed": tb_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": tb_out.blocked_by_emergency_stop,
                    "tier": tb_out.tier,
                    "rule_id": tb_out.rule_id,
                    "message": tb_out.reason,
                    "tab_result": tb_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"select_tab_{tb_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_tab)
                if not tb_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if tb_out.status in ("denied", "confirmation_required")
                        else "select_tab"
                    )
                    failed_tier = tb_out.tier
                    failed_rule_id = tb_out.rule_id
                    top_status = tb_out.status
                    top_error_code = tb_out.error_code
                    top_reason = tb_out.reason
                    if tb_out.blocked_by_emergency_stop or tb_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, ExpandTreeSpec):
                dispatched_count += 1
                tr_out = await execute_expand_tree(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if tr_out.last_uia is not None:
                    uia = tr_out.last_uia
                step_rec_tr: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": tr_out.ok,
                    "executed": tr_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": tr_out.blocked_by_emergency_stop,
                    "tier": tr_out.tier,
                    "rule_id": tr_out.rule_id,
                    "message": tr_out.reason,
                    "tree_result": tr_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"expand_tree_{tr_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_tr)
                if not tr_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if tr_out.status in ("denied", "confirmation_required")
                        else "expand_tree"
                    )
                    failed_tier = tr_out.tier
                    failed_rule_id = tr_out.rule_id
                    top_status = tr_out.status
                    top_error_code = tr_out.error_code
                    top_reason = tr_out.reason
                    if tr_out.blocked_by_emergency_stop or tr_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, MenuBarSpec):
                dispatched_count += 1

                def _mb_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                mb_out = await execute_invoke_menu_bar(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_mb_ocr,
                )
                if mb_out.last_uia is not None:
                    uia = mb_out.last_uia
                step_rec_mb: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": mb_out.ok,
                    "executed": mb_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": mb_out.blocked_by_emergency_stop,
                    "tier": mb_out.tier,
                    "rule_id": mb_out.rule_id,
                    "message": mb_out.reason,
                    "menu_bar_result": mb_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"invoke_menu_bar_{mb_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_mb)
                if not mb_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if mb_out.status in ("denied", "confirmation_required")
                        else "invoke_menu_bar"
                    )
                    failed_tier = mb_out.tier
                    failed_rule_id = mb_out.rule_id
                    top_status = mb_out.status
                    top_error_code = mb_out.error_code
                    top_reason = mb_out.reason
                    if mb_out.blocked_by_emergency_stop or mb_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, ReadControlStateSpec):
                dispatched_count += 1
                cs_out = await execute_read_control_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if cs_out.last_uia is not None:
                    uia = cs_out.last_uia
                step_rec_cs: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cs_out.ok,
                    "executed": cs_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cs_out.blocked_by_emergency_stop,
                    "tier": cs_out.tier,
                    "rule_id": cs_out.rule_id,
                    "message": cs_out.reason,
                    "control_state_result": cs_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_control_state_{cs_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cs)
                if not cs_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if cs_out.status == "denied" else "read_control_state"
                    failed_tier = cs_out.tier
                    failed_rule_id = cs_out.rule_id
                    top_status = cs_out.status
                    top_error_code = cs_out.error_code
                    top_reason = cs_out.reason
                    if cs_out.blocked_by_emergency_stop or cs_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadFocusedControlSpec):
                dispatched_count += 1
                fc_out = await execute_read_focused_control(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_fc: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": fc_out.ok,
                    "executed": fc_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": fc_out.blocked_by_emergency_stop,
                    "tier": fc_out.tier,
                    "rule_id": fc_out.rule_id,
                    "message": fc_out.reason,
                    "focused_control_result": fc_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_focused_control_{fc_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_fc)
                if not fc_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if fc_out.status == "denied" else "read_focused_control"
                    failed_tier = fc_out.tier
                    failed_rule_id = fc_out.rule_id
                    top_status = fc_out.status
                    top_error_code = fc_out.error_code
                    top_reason = fc_out.reason
                    if fc_out.blocked_by_emergency_stop or fc_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadTextSelectionSpec):
                dispatched_count += 1
                ts_out = await execute_read_text_selection(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ts: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ts_out.ok,
                    "executed": ts_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ts_out.blocked_by_emergency_stop,
                    "tier": ts_out.tier,
                    "rule_id": ts_out.rule_id,
                    "message": ts_out.reason,
                    "text_selection_result": ts_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_text_selection_{ts_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ts)
                if not ts_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ts_out.status == "denied" else "read_text_selection"
                    failed_tier = ts_out.tier
                    failed_rule_id = ts_out.rule_id
                    top_status = ts_out.status
                    top_error_code = ts_out.error_code
                    top_reason = ts_out.reason
                    if ts_out.blocked_by_emergency_stop or ts_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadControlTreeSpec):
                dispatched_count += 1
                ct_out = await execute_read_control_tree(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ct: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ct_out.ok,
                    "executed": ct_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ct_out.blocked_by_emergency_stop,
                    "tier": ct_out.tier,
                    "rule_id": ct_out.rule_id,
                    "message": ct_out.reason,
                    "control_tree_result": ct_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_control_tree_{ct_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ct)
                if not ct_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ct_out.status == "denied" else "read_control_tree"
                    failed_tier = ct_out.tier
                    failed_rule_id = ct_out.rule_id
                    top_status = ct_out.status
                    top_error_code = ct_out.error_code
                    top_reason = ct_out.reason
                    if ct_out.blocked_by_emergency_stop or ct_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadActiveDialogSpec):
                dispatched_count += 1
                dlg_out = await execute_read_active_dialog(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_dlg: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": dlg_out.ok,
                    "executed": dlg_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": dlg_out.blocked_by_emergency_stop,
                    "tier": dlg_out.tier,
                    "rule_id": dlg_out.rule_id,
                    "message": dlg_out.reason,
                    "active_dialog_result": dlg_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_active_dialog_{dlg_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_dlg)
                if not dlg_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if dlg_out.status == "denied" else "read_active_dialog"
                    failed_tier = dlg_out.tier
                    failed_rule_id = dlg_out.rule_id
                    top_status = dlg_out.status
                    top_error_code = dlg_out.error_code
                    top_reason = dlg_out.reason
                    if dlg_out.blocked_by_emergency_stop or dlg_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadCaretPositionSpec):
                dispatched_count += 1
                cp_out = await execute_read_caret_position(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_cp: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cp_out.ok,
                    "executed": cp_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cp_out.blocked_by_emergency_stop,
                    "tier": cp_out.tier,
                    "rule_id": cp_out.rule_id,
                    "message": cp_out.reason,
                    "caret_position_result": cp_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_caret_position_{cp_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cp)
                if not cp_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if cp_out.status == "denied" else "read_caret_position"
                    failed_tier = cp_out.tier
                    failed_rule_id = cp_out.rule_id
                    top_status = cp_out.status
                    top_error_code = cp_out.error_code
                    top_reason = cp_out.reason
                    if cp_out.blocked_by_emergency_stop or cp_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadStatusBarSpec):
                dispatched_count += 1
                sb_out = await execute_read_status_bar(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_sb: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sb_out.ok,
                    "executed": sb_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sb_out.blocked_by_emergency_stop,
                    "tier": sb_out.tier,
                    "rule_id": sb_out.rule_id,
                    "message": sb_out.reason,
                    "status_bar_result": sb_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_status_bar_{sb_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sb)
                if not sb_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if sb_out.status == "denied" else "read_status_bar"
                    failed_tier = sb_out.tier
                    failed_rule_id = sb_out.rule_id
                    top_status = sb_out.status
                    top_error_code = sb_out.error_code
                    top_reason = sb_out.reason
                    if sb_out.blocked_by_emergency_stop or sb_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadPixelColorSpec):
                dispatched_count += 1
                px_out = await execute_read_pixel_color(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_px: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": px_out.ok,
                    "executed": px_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": px_out.blocked_by_emergency_stop,
                    "tier": px_out.tier,
                    "rule_id": px_out.rule_id,
                    "message": px_out.reason,
                    "pixel_color_result": px_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_pixel_color_{px_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_px)
                if not px_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if px_out.status == "denied" else "read_pixel_color"
                    failed_tier = px_out.tier
                    failed_rule_id = px_out.rule_id
                    top_status = px_out.status
                    top_error_code = px_out.error_code
                    top_reason = px_out.reason
                    if px_out.blocked_by_emergency_stop or px_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadProgressBarSpec):
                dispatched_count += 1
                pb_out = await execute_read_progress_bar(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_pb: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": pb_out.ok,
                    "executed": pb_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": pb_out.blocked_by_emergency_stop,
                    "tier": pb_out.tier,
                    "rule_id": pb_out.rule_id,
                    "message": pb_out.reason,
                    "progress_bar_result": pb_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_progress_bar_{pb_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_pb)
                if not pb_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if pb_out.status == "denied" else "read_progress_bar"
                    failed_tier = pb_out.tier
                    failed_rule_id = pb_out.rule_id
                    top_status = pb_out.status
                    top_error_code = pb_out.error_code
                    top_reason = pb_out.reason
                    if pb_out.blocked_by_emergency_stop or pb_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadTooltipSpec):
                dispatched_count += 1
                tt_out = await execute_read_tooltip(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_tt: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": tt_out.ok,
                    "executed": tt_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": tt_out.blocked_by_emergency_stop,
                    "tier": tt_out.tier,
                    "rule_id": tt_out.rule_id,
                    "message": tt_out.reason,
                    "tooltip_result": tt_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_tooltip_{tt_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_tt)
                if not tt_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if tt_out.status == "denied" else "read_tooltip"
                    failed_tier = tt_out.tier
                    failed_rule_id = tt_out.rule_id
                    top_status = tt_out.status
                    top_error_code = tt_out.error_code
                    top_reason = tt_out.reason
                    if tt_out.blocked_by_emergency_stop or tt_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadScrollPositionSpec):
                dispatched_count += 1
                sp_out = await execute_read_scroll_position(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_sp: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sp_out.ok,
                    "executed": sp_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sp_out.blocked_by_emergency_stop,
                    "tier": sp_out.tier,
                    "rule_id": sp_out.rule_id,
                    "message": sp_out.reason,
                    "scroll_position_result": sp_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_scroll_position_{sp_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sp)
                if not sp_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if sp_out.status == "denied" else "read_scroll_position"
                    failed_tier = sp_out.tier
                    failed_rule_id = sp_out.rule_id
                    top_status = sp_out.status
                    top_error_code = sp_out.error_code
                    top_reason = sp_out.reason
                    if sp_out.blocked_by_emergency_stop or sp_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadCursorStateSpec):
                dispatched_count += 1
                cs_out = await execute_read_cursor_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_cs: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cs_out.ok,
                    "executed": cs_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cs_out.blocked_by_emergency_stop,
                    "tier": cs_out.tier,
                    "rule_id": cs_out.rule_id,
                    "message": cs_out.reason,
                    "cursor_state_result": cs_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_cursor_state_{cs_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cs)
                if not cs_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if cs_out.status == "denied" else "read_cursor_state"
                    failed_tier = cs_out.tier
                    failed_rule_id = cs_out.rule_id
                    top_status = cs_out.status
                    top_error_code = cs_out.error_code
                    top_reason = cs_out.reason
                    if cs_out.blocked_by_emergency_stop or cs_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadKeyboardStateSpec):
                dispatched_count += 1
                ks_out = await execute_read_keyboard_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ks: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ks_out.ok,
                    "executed": ks_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ks_out.blocked_by_emergency_stop,
                    "tier": ks_out.tier,
                    "rule_id": ks_out.rule_id,
                    "message": ks_out.reason,
                    "keyboard_state_result": ks_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_keyboard_state_{ks_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ks)
                if not ks_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ks_out.status == "denied" else "read_keyboard_state"
                    failed_tier = ks_out.tier
                    failed_rule_id = ks_out.rule_id
                    top_status = ks_out.status
                    top_error_code = ks_out.error_code
                    top_reason = ks_out.reason
                    if ks_out.blocked_by_emergency_stop or ks_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadSystemMetricsSpec):
                dispatched_count += 1
                sm_out = await execute_read_system_metrics(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_sm: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sm_out.ok,
                    "executed": sm_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sm_out.blocked_by_emergency_stop,
                    "tier": sm_out.tier,
                    "rule_id": sm_out.rule_id,
                    "message": sm_out.reason,
                    "system_metrics_result": sm_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_system_metrics_{sm_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sm)
                if not sm_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if sm_out.status == "denied" else "read_system_metrics"
                    failed_tier = sm_out.tier
                    failed_rule_id = sm_out.rule_id
                    top_status = sm_out.status
                    top_error_code = sm_out.error_code
                    top_reason = sm_out.reason
                    if sm_out.blocked_by_emergency_stop or sm_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadActiveMenuSpec):
                dispatched_count += 1
                am_out = await execute_read_active_menu(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_am: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": am_out.ok,
                    "executed": am_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": am_out.blocked_by_emergency_stop,
                    "tier": am_out.tier,
                    "rule_id": am_out.rule_id,
                    "message": am_out.reason,
                    "active_menu_result": am_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_active_menu_{am_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_am)
                if not am_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if am_out.status == "denied" else "read_active_menu"
                    failed_tier = am_out.tier
                    failed_rule_id = am_out.rule_id
                    top_status = am_out.status
                    top_error_code = am_out.error_code
                    top_reason = am_out.reason
                    if am_out.blocked_by_emergency_stop or am_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowStateSpec):
                dispatched_count += 1
                ws_out = await execute_read_window_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ws: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ws_out.ok,
                    "executed": ws_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ws_out.blocked_by_emergency_stop,
                    "tier": ws_out.tier,
                    "rule_id": ws_out.rule_id,
                    "message": ws_out.reason,
                    "window_state_result": ws_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_window_state_{ws_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ws)
                if not ws_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ws_out.status == "denied" else "read_window_state"
                    failed_tier = ws_out.tier
                    failed_rule_id = ws_out.rule_id
                    top_status = ws_out.status
                    top_error_code = ws_out.error_code
                    top_reason = ws_out.reason
                    if ws_out.blocked_by_emergency_stop or ws_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadClipboardMetaSpec):
                dispatched_count += 1
                cm_out = await execute_read_clipboard_meta(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_cm: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cm_out.ok,
                    "executed": cm_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cm_out.blocked_by_emergency_stop,
                    "tier": cm_out.tier,
                    "rule_id": cm_out.rule_id,
                    "message": cm_out.reason,
                    "clipboard_meta_result": cm_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_clipboard_meta_{cm_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cm)
                if not cm_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if cm_out.status == "denied" else "read_clipboard_meta"
                    failed_tier = cm_out.tier
                    failed_rule_id = cm_out.rule_id
                    top_status = cm_out.status
                    top_error_code = cm_out.error_code
                    top_reason = cm_out.reason
                    if cm_out.blocked_by_emergency_stop or cm_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadAudioStateSpec):
                dispatched_count += 1
                au_out = await execute_read_audio_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_au: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": au_out.ok,
                    "executed": au_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": au_out.blocked_by_emergency_stop,
                    "tier": au_out.tier,
                    "rule_id": au_out.rule_id,
                    "message": au_out.reason,
                    "audio_state_result": au_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_audio_state_{au_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_au)
                if not au_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if au_out.status == "denied" else "read_audio_state"
                    failed_tier = au_out.tier
                    failed_rule_id = au_out.rule_id
                    top_status = au_out.status
                    top_error_code = au_out.error_code
                    top_reason = au_out.reason
                    if au_out.blocked_by_emergency_stop or au_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadTrayIconsSpec):
                dispatched_count += 1
                ti_out = await execute_read_tray_icons(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ti: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ti_out.ok,
                    "executed": ti_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ti_out.blocked_by_emergency_stop,
                    "tier": ti_out.tier,
                    "rule_id": ti_out.rule_id,
                    "message": ti_out.reason,
                    "tray_icons_result": ti_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_tray_icons_{ti_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ti)
                if not ti_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ti_out.status == "denied" else "read_tray_icons"
                    failed_tier = ti_out.tier
                    failed_rule_id = ti_out.rule_id
                    top_status = ti_out.status
                    top_error_code = ti_out.error_code
                    top_reason = ti_out.reason
                    if ti_out.blocked_by_emergency_stop or ti_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadNetworkStateSpec):
                dispatched_count += 1
                ns_out = await execute_read_network_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ns: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ns_out.ok,
                    "executed": ns_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ns_out.blocked_by_emergency_stop,
                    "tier": ns_out.tier,
                    "rule_id": ns_out.rule_id,
                    "message": ns_out.reason,
                    "network_state_result": ns_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_network_state_{ns_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ns)
                if not ns_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ns_out.status == "denied" else "read_network_state"
                    failed_tier = ns_out.tier
                    failed_rule_id = ns_out.rule_id
                    top_status = ns_out.status
                    top_error_code = ns_out.error_code
                    top_reason = ns_out.reason
                    if ns_out.blocked_by_emergency_stop or ns_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadProcessListSpec):
                dispatched_count += 1
                pl_out = await execute_read_process_list(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_pl: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": pl_out.ok,
                    "executed": pl_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": pl_out.blocked_by_emergency_stop,
                    "tier": pl_out.tier,
                    "rule_id": pl_out.rule_id,
                    "message": pl_out.reason,
                    "process_list_result": pl_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_process_list_{pl_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_pl)
                if not pl_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if pl_out.status == "denied" else "read_process_list"
                    failed_tier = pl_out.tier
                    failed_rule_id = pl_out.rule_id
                    top_status = pl_out.status
                    top_error_code = pl_out.error_code
                    top_reason = pl_out.reason
                    if pl_out.blocked_by_emergency_stop or pl_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadDiskSpaceSpec):
                dispatched_count += 1
                ds_out = await execute_read_disk_space(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ds: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ds_out.ok,
                    "executed": ds_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ds_out.blocked_by_emergency_stop,
                    "tier": ds_out.tier,
                    "rule_id": ds_out.rule_id,
                    "message": ds_out.reason,
                    "disk_space_result": ds_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_disk_space_{ds_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ds)
                if not ds_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ds_out.status == "denied" else "read_disk_space"
                    failed_tier = ds_out.tier
                    failed_rule_id = ds_out.rule_id
                    top_status = ds_out.status
                    top_error_code = ds_out.error_code
                    top_reason = ds_out.reason
                    if ds_out.blocked_by_emergency_stop or ds_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadDisplayThemeSpec):
                dispatched_count += 1
                dt_out = await execute_read_display_theme(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_dt: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": dt_out.ok,
                    "executed": dt_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": dt_out.blocked_by_emergency_stop,
                    "tier": dt_out.tier,
                    "rule_id": dt_out.rule_id,
                    "message": dt_out.reason,
                    "display_theme_result": dt_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_display_theme_{dt_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_dt)
                if not dt_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if dt_out.status == "denied" else "read_display_theme"
                    failed_tier = dt_out.tier
                    failed_rule_id = dt_out.rule_id
                    top_status = dt_out.status
                    top_error_code = dt_out.error_code
                    top_reason = dt_out.reason
                    if dt_out.blocked_by_emergency_stop or dt_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadSystemLocaleSpec):
                dispatched_count += 1
                sl_out = await execute_read_system_locale(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_sl: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sl_out.ok,
                    "executed": sl_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sl_out.blocked_by_emergency_stop,
                    "tier": sl_out.tier,
                    "rule_id": sl_out.rule_id,
                    "message": sl_out.reason,
                    "system_locale_result": sl_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_system_locale_{sl_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sl)
                if not sl_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if sl_out.status == "denied" else "read_system_locale"
                    failed_tier = sl_out.tier
                    failed_rule_id = sl_out.rule_id
                    top_status = sl_out.status
                    top_error_code = sl_out.error_code
                    top_reason = sl_out.reason
                    if sl_out.blocked_by_emergency_stop or sl_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadInputDevicesSpec):
                dispatched_count += 1
                id_out = await execute_read_input_devices(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_id: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": id_out.ok,
                    "executed": id_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": id_out.blocked_by_emergency_stop,
                    "tier": id_out.tier,
                    "rule_id": id_out.rule_id,
                    "message": id_out.reason,
                    "input_devices_result": id_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_input_devices_{id_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_id)
                if not id_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if id_out.status == "denied" else "read_input_devices"
                    failed_tier = id_out.tier
                    failed_rule_id = id_out.rule_id
                    top_status = id_out.status
                    top_error_code = id_out.error_code
                    top_reason = id_out.reason
                    if id_out.blocked_by_emergency_stop or id_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadScreenOrientationSpec):
                dispatched_count += 1
                so_out = await execute_read_screen_orientation(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_so: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": so_out.ok,
                    "executed": so_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": so_out.blocked_by_emergency_stop,
                    "tier": so_out.tier,
                    "rule_id": so_out.rule_id,
                    "message": so_out.reason,
                    "screen_orientation_result": so_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_screen_orientation_{so_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_so)
                if not so_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if so_out.status == "denied" else "read_screen_orientation"
                    failed_tier = so_out.tier
                    failed_rule_id = so_out.rule_id
                    top_status = so_out.status
                    top_error_code = so_out.error_code
                    top_reason = so_out.reason
                    if so_out.blocked_by_emergency_stop or so_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowZOrderSpec):
                dispatched_count += 1
                zo_out = await execute_read_window_zorder(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_zo: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": zo_out.ok,
                    "executed": zo_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": zo_out.blocked_by_emergency_stop,
                    "tier": zo_out.tier,
                    "rule_id": zo_out.rule_id,
                    "message": zo_out.reason,
                    "window_zorder_result": zo_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_window_zorder_{zo_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_zo)
                if not zo_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if zo_out.status == "denied" else "read_window_zorder"
                    failed_tier = zo_out.tier
                    failed_rule_id = zo_out.rule_id
                    top_status = zo_out.status
                    top_error_code = zo_out.error_code
                    top_reason = zo_out.reason
                    if zo_out.blocked_by_emergency_stop or zo_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadPowerProfileSpec):
                dispatched_count += 1
                pp_out = await execute_read_power_profile(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_pp: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": pp_out.ok,
                    "executed": pp_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": pp_out.blocked_by_emergency_stop,
                    "tier": pp_out.tier,
                    "rule_id": pp_out.rule_id,
                    "message": pp_out.reason,
                    "power_profile_result": pp_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_power_profile_{pp_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_pp)
                if not pp_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if pp_out.status == "denied" else "read_power_profile"
                    failed_tier = pp_out.tier
                    failed_rule_id = pp_out.rule_id
                    top_status = pp_out.status
                    top_error_code = pp_out.error_code
                    top_reason = pp_out.reason
                    if pp_out.blocked_by_emergency_stop or pp_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadVirtualDesktopSpec):
                dispatched_count += 1
                vd_out = await execute_read_virtual_desktop(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_vd: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": vd_out.ok,
                    "executed": vd_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": vd_out.blocked_by_emergency_stop,
                    "tier": vd_out.tier,
                    "rule_id": vd_out.rule_id,
                    "message": vd_out.reason,
                    "virtual_desktop_result": vd_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_virtual_desktop_{vd_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_vd)
                if not vd_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if vd_out.status == "denied" else "read_virtual_desktop"
                    failed_tier = vd_out.tier
                    failed_rule_id = vd_out.rule_id
                    top_status = vd_out.status
                    top_error_code = vd_out.error_code
                    top_reason = vd_out.reason
                    if vd_out.blocked_by_emergency_stop or vd_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadNotificationDndSpec):
                dispatched_count += 1
                nd_out = await execute_read_notification_dnd(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_nd: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": nd_out.ok,
                    "executed": nd_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": nd_out.blocked_by_emergency_stop,
                    "tier": nd_out.tier,
                    "rule_id": nd_out.rule_id,
                    "message": nd_out.reason,
                    "notification_dnd_result": nd_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_notification_dnd_{nd_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_nd)
                if not nd_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if nd_out.status == "denied" else "read_notification_dnd"
                    failed_tier = nd_out.tier
                    failed_rule_id = nd_out.rule_id
                    top_status = nd_out.status
                    top_error_code = nd_out.error_code
                    top_reason = nd_out.reason
                    if nd_out.blocked_by_emergency_stop or nd_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadPrinterStatusSpec):
                dispatched_count += 1
                ps_out = await execute_read_printer_status(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ps: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ps_out.ok,
                    "executed": ps_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ps_out.blocked_by_emergency_stop,
                    "tier": ps_out.tier,
                    "rule_id": ps_out.rule_id,
                    "message": ps_out.reason,
                    "printer_status_result": ps_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_printer_status_{ps_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ps)
                if not ps_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ps_out.status == "denied" else "read_printer_status"
                    failed_tier = ps_out.tier
                    failed_rule_id = ps_out.rule_id
                    top_status = ps_out.status
                    top_error_code = ps_out.error_code
                    top_reason = ps_out.reason
                    if ps_out.blocked_by_emergency_stop or ps_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadAccessibilitySettingsSpec):
                dispatched_count += 1
                ac_out = await execute_read_accessibility_settings(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ac: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ac_out.ok,
                    "executed": ac_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ac_out.blocked_by_emergency_stop,
                    "tier": ac_out.tier,
                    "rule_id": ac_out.rule_id,
                    "message": ac_out.reason,
                    "accessibility_settings_result": ac_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_accessibility_settings_{ac_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ac)
                if not ac_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "gatekeeper" if ac_out.status == "denied" else "read_accessibility_settings"
                    failed_tier = ac_out.tier
                    failed_rule_id = ac_out.rule_id
                    top_status = ac_out.status
                    top_error_code = ac_out.error_code
                    top_reason = ac_out.reason
                    if ac_out.blocked_by_emergency_stop or ac_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadDisplayHdrAndNightlightSpec):
                dispatched_count += 1
                hdr_out = await execute_read_display_hdr_and_nightlight(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_hdr: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": hdr_out.ok,
                    "executed": hdr_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": hdr_out.blocked_by_emergency_stop,
                    "tier": hdr_out.tier,
                    "rule_id": hdr_out.rule_id,
                    "message": hdr_out.reason,
                    "display_hdr_nightlight_result": hdr_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_display_hdr_and_nightlight_{hdr_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_hdr)
                if not hdr_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper" if hdr_out.status == "denied" else "read_display_hdr_and_nightlight"
                    )
                    failed_tier = hdr_out.tier
                    failed_rule_id = hdr_out.rule_id
                    top_status = hdr_out.status
                    top_error_code = hdr_out.error_code
                    top_reason = hdr_out.reason
                    if hdr_out.blocked_by_emergency_stop or hdr_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowsServicesSpec):
                dispatched_count += 1
                svc_out = await execute_read_windows_services(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_svc: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": svc_out.ok,
                    "executed": svc_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": svc_out.blocked_by_emergency_stop,
                    "tier": svc_out.tier,
                    "rule_id": svc_out.rule_id,
                    "message": svc_out.reason,
                    "windows_services_result": svc_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_windows_services_{svc_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_svc)
                if not svc_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper" if svc_out.status == "denied" else "read_windows_services"
                    )
                    failed_tier = svc_out.tier
                    failed_rule_id = svc_out.rule_id
                    top_status = svc_out.status
                    top_error_code = svc_out.error_code
                    top_reason = svc_out.reason
                    if svc_out.blocked_by_emergency_stop or svc_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadOsAndHardwareProfileSpec):
                dispatched_count += 1
                oshw_out = await execute_read_os_and_hardware_profile(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_oshw: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": oshw_out.ok,
                    "executed": oshw_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": oshw_out.blocked_by_emergency_stop,
                    "tier": oshw_out.tier,
                    "rule_id": oshw_out.rule_id,
                    "message": oshw_out.reason,
                    "os_hardware_profile_result": oshw_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_os_and_hardware_profile_{oshw_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_oshw)
                if not oshw_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper" if oshw_out.status == "denied" else "read_os_and_hardware_profile"
                    )
                    failed_tier = oshw_out.tier
                    failed_rule_id = oshw_out.rule_id
                    top_status = oshw_out.status
                    top_error_code = oshw_out.error_code
                    top_reason = oshw_out.reason
                    if oshw_out.blocked_by_emergency_stop or oshw_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadDefaultAppsSpec):
                dispatched_count += 1
                da_out = await execute_read_default_apps(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_da: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": da_out.ok,
                    "executed": da_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": da_out.blocked_by_emergency_stop,
                    "tier": da_out.tier,
                    "rule_id": da_out.rule_id,
                    "message": da_out.reason,
                    "default_apps_result": da_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_default_apps_{da_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_da)
                if not da_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper" if da_out.status == "denied" else "read_default_apps"
                    )
                    failed_tier = da_out.tier
                    failed_rule_id = da_out.rule_id
                    top_status = da_out.status
                    top_error_code = da_out.error_code
                    top_reason = da_out.reason
                    if da_out.blocked_by_emergency_stop or da_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadMediaAndCameraPrivacySpec):
                dispatched_count += 1
                mp_out = await execute_read_media_and_camera_privacy(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_mp: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": mp_out.ok,
                    "executed": mp_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": mp_out.blocked_by_emergency_stop,
                    "tier": mp_out.tier,
                    "rule_id": mp_out.rule_id,
                    "message": mp_out.reason,
                    "media_camera_privacy_result": mp_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_media_and_camera_privacy_{mp_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_mp)
                if not mp_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper" if mp_out.status == "denied" else "read_media_and_camera_privacy"
                    )
                    failed_tier = mp_out.tier
                    failed_rule_id = mp_out.rule_id
                    top_status = mp_out.status
                    top_error_code = mp_out.error_code
                    top_reason = mp_out.reason
                    if mp_out.blocked_by_emergency_stop or mp_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadSleepAndDisplayTimeoutsSpec):
                dispatched_count += 1
                st_out = await execute_read_sleep_and_display_timeouts(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_st: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": st_out.ok,
                    "executed": st_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": st_out.blocked_by_emergency_stop,
                    "tier": st_out.tier,
                    "rule_id": st_out.rule_id,
                    "message": st_out.reason,
                    "sleep_display_timeouts_result": st_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_sleep_and_display_timeouts_{st_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_st)
                if not st_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if st_out.status == "denied"
                        else "read_sleep_and_display_timeouts"
                    )
                    failed_tier = st_out.tier
                    failed_rule_id = st_out.rule_id
                    top_status = st_out.status
                    top_error_code = st_out.error_code
                    top_reason = st_out.reason
                    if st_out.blocked_by_emergency_stop or st_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadGpuAndGraphicsAdaptersSpec):
                dispatched_count += 1
                gpu_out = await execute_read_gpu_and_graphics_adapters(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_gpu: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": gpu_out.ok,
                    "executed": gpu_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": gpu_out.blocked_by_emergency_stop,
                    "tier": gpu_out.tier,
                    "rule_id": gpu_out.rule_id,
                    "message": gpu_out.reason,
                    "gpu_adapters_result": gpu_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_gpu_and_graphics_adapters_{gpu_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_gpu)
                if not gpu_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if gpu_out.status == "denied"
                        else "read_gpu_and_graphics_adapters"
                    )
                    failed_tier = gpu_out.tier
                    failed_rule_id = gpu_out.rule_id
                    top_status = gpu_out.status
                    top_error_code = gpu_out.error_code
                    top_reason = gpu_out.reason
                    if gpu_out.blocked_by_emergency_stop or gpu_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadSecurityAndDefenderPostureSpec):
                dispatched_count += 1
                sec_out = await execute_read_security_and_defender_posture(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_sec: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sec_out.ok,
                    "executed": sec_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sec_out.blocked_by_emergency_stop,
                    "tier": sec_out.tier,
                    "rule_id": sec_out.rule_id,
                    "message": sec_out.reason,
                    "security_posture_result": sec_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_security_and_defender_posture_{sec_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sec)
                if not sec_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sec_out.status == "denied"
                        else "read_security_and_defender_posture"
                    )
                    failed_tier = sec_out.tier
                    failed_rule_id = sec_out.rule_id
                    top_status = sec_out.status
                    top_error_code = sec_out.error_code
                    top_reason = sec_out.reason
                    if sec_out.blocked_by_emergency_stop or sec_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowsSessionInfoSpec):
                dispatched_count += 1
                ws_out = await execute_read_windows_session_info(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ws: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ws_out.ok,
                    "executed": ws_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ws_out.blocked_by_emergency_stop,
                    "tier": ws_out.tier,
                    "rule_id": ws_out.rule_id,
                    "message": ws_out.reason,
                    "windows_session_info_result": ws_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_windows_session_info_{ws_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ws)
                if not ws_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if ws_out.status == "denied"
                        else "read_windows_session_info"
                    )
                    failed_tier = ws_out.tier
                    failed_rule_id = ws_out.rule_id
                    top_status = ws_out.status
                    top_error_code = ws_out.error_code
                    top_reason = ws_out.reason
                    if ws_out.blocked_by_emergency_stop or ws_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWirelessAndBluetoothRadiosSpec):
                dispatched_count += 1
                wr_out = await execute_read_wireless_and_bluetooth_radios(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_wr: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": wr_out.ok,
                    "executed": wr_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": wr_out.blocked_by_emergency_stop,
                    "tier": wr_out.tier,
                    "rule_id": wr_out.rule_id,
                    "message": wr_out.reason,
                    "wireless_radios_result": wr_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_wireless_and_bluetooth_radios_{wr_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_wr)
                if not wr_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if wr_out.status == "denied"
                        else "read_wireless_and_bluetooth_radios"
                    )
                    failed_tier = wr_out.tier
                    failed_rule_id = wr_out.rule_id
                    top_status = wr_out.status
                    top_error_code = wr_out.error_code
                    top_reason = wr_out.reason
                    if wr_out.blocked_by_emergency_stop or wr_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadFontAndClearTypeSettingsSpec):
                dispatched_count += 1
                fc_out = await execute_read_font_and_cleartype_settings(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_fc: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": fc_out.ok,
                    "executed": fc_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": fc_out.blocked_by_emergency_stop,
                    "tier": fc_out.tier,
                    "rule_id": fc_out.rule_id,
                    "message": fc_out.reason,
                    "font_cleartype_result": fc_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_font_and_cleartype_settings_{fc_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_fc)
                if not fc_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if fc_out.status == "denied"
                        else "read_font_and_cleartype_settings"
                    )
                    failed_tier = fc_out.tier
                    failed_rule_id = fc_out.rule_id
                    top_status = fc_out.status
                    top_error_code = fc_out.error_code
                    top_reason = fc_out.reason
                    if fc_out.blocked_by_emergency_stop or fc_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadTaskbarAndShellSettingsSpec):
                dispatched_count += 1
                tb_out = await execute_read_taskbar_and_shell_settings(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_tb: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": tb_out.ok,
                    "executed": tb_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": tb_out.blocked_by_emergency_stop,
                    "tier": tb_out.tier,
                    "rule_id": tb_out.rule_id,
                    "message": tb_out.reason,
                    "taskbar_shell_result": tb_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_taskbar_and_shell_settings_{tb_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_tb)
                if not tb_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if tb_out.status == "denied"
                        else "read_taskbar_and_shell_settings"
                    )
                    failed_tier = tb_out.tier
                    failed_rule_id = tb_out.rule_id
                    top_status = tb_out.status
                    top_error_code = tb_out.error_code
                    top_reason = tb_out.reason
                    if tb_out.blocked_by_emergency_stop or tb_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadCpuAndMemoryLoadSpec):
                dispatched_count += 1
                cm_out = await execute_read_cpu_and_memory_load(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_cm: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cm_out.ok,
                    "executed": cm_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cm_out.blocked_by_emergency_stop,
                    "tier": cm_out.tier,
                    "rule_id": cm_out.rule_id,
                    "message": cm_out.reason,
                    "cpu_memory_load_result": cm_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_cpu_and_memory_load_{cm_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cm)
                if not cm_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if cm_out.status == "denied"
                        else "read_cpu_and_memory_load"
                    )
                    failed_tier = cm_out.tier
                    failed_rule_id = cm_out.rule_id
                    top_status = cm_out.status
                    top_error_code = cm_out.error_code
                    top_reason = cm_out.reason
                    if cm_out.blocked_by_emergency_stop or cm_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadStartupAndBootPerformanceSpec):
                dispatched_count += 1
                sb_out = await execute_read_startup_and_boot_performance(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_sb: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sb_out.ok,
                    "executed": sb_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sb_out.blocked_by_emergency_stop,
                    "tier": sb_out.tier,
                    "rule_id": sb_out.rule_id,
                    "message": sb_out.reason,
                    "startup_boot_result": sb_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_startup_and_boot_performance_{sb_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sb)
                if not sb_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sb_out.status == "denied"
                        else "read_startup_and_boot_performance"
                    )
                    failed_tier = sb_out.tier
                    failed_rule_id = sb_out.rule_id
                    top_status = sb_out.status
                    top_error_code = sb_out.error_code
                    top_reason = sb_out.reason
                    if sb_out.blocked_by_emergency_stop or sb_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadUsbAndStorageTopologySpec):
                dispatched_count += 1
                st_out = await execute_read_usb_and_storage_topology(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_st: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": st_out.ok,
                    "executed": st_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": st_out.blocked_by_emergency_stop,
                    "tier": st_out.tier,
                    "rule_id": st_out.rule_id,
                    "message": st_out.reason,
                    "storage_topology_result": st_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_usb_and_storage_topology_{st_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_st)
                if not st_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if st_out.status == "denied"
                        else "read_usb_and_storage_topology"
                    )
                    failed_tier = st_out.tier
                    failed_rule_id = st_out.rule_id
                    top_status = st_out.status
                    top_error_code = st_out.error_code
                    top_reason = st_out.reason
                    if st_out.blocked_by_emergency_stop or st_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadDisplayDpiAndScalingProfileSpec):
                dispatched_count += 1
                dp_out = await execute_read_display_dpi_and_scaling_profile(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_dp: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": dp_out.ok,
                    "executed": dp_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": dp_out.blocked_by_emergency_stop,
                    "tier": dp_out.tier,
                    "rule_id": dp_out.rule_id,
                    "message": dp_out.reason,
                    "dpi_scaling_result": dp_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_display_dpi_and_scaling_profile_{dp_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_dp)
                if not dp_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if dp_out.status == "denied"
                        else "read_display_dpi_and_scaling_profile"
                    )
                    failed_tier = dp_out.tier
                    failed_rule_id = dp_out.rule_id
                    top_status = dp_out.status
                    top_error_code = dp_out.error_code
                    top_reason = dp_out.reason
                    if dp_out.blocked_by_emergency_stop or dp_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadScheduledMaintenanceAndUpdateStateSpec):
                dispatched_count += 1
                mu_out = await execute_read_scheduled_maintenance_and_update_state(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_mu: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": mu_out.ok,
                    "executed": mu_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": mu_out.blocked_by_emergency_stop,
                    "tier": mu_out.tier,
                    "rule_id": mu_out.rule_id,
                    "message": mu_out.reason,
                    "maintenance_update_result": mu_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_scheduled_maintenance_and_update_state_{mu_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_mu)
                if not mu_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if mu_out.status == "denied"
                        else "read_scheduled_maintenance_and_update_state"
                    )
                    failed_tier = mu_out.tier
                    failed_rule_id = mu_out.rule_id
                    top_status = mu_out.status
                    top_error_code = mu_out.error_code
                    top_reason = mu_out.reason
                    if mu_out.blocked_by_emergency_stop or mu_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadVirtualizationAndSandboxPostureSpec):
                dispatched_count += 1
                vs_out = await execute_read_virtualization_and_sandbox_posture(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_vs: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": vs_out.ok,
                    "executed": vs_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": vs_out.blocked_by_emergency_stop,
                    "tier": vs_out.tier,
                    "rule_id": vs_out.rule_id,
                    "message": vs_out.reason,
                    "virtualization_posture_result": vs_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_virtualization_and_sandbox_posture_{vs_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_vs)
                if not vs_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if vs_out.status == "denied"
                        else "read_virtualization_and_sandbox_posture"
                    )
                    failed_tier = vs_out.tier
                    failed_rule_id = vs_out.rule_id
                    top_status = vs_out.status
                    top_error_code = vs_out.error_code
                    top_reason = vs_out.reason
                    if vs_out.blocked_by_emergency_stop or vs_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadDisplayColorAndIcmProfileSpec):
                dispatched_count += 1
                ci_out = await execute_read_display_color_and_icm_profile(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ci: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ci_out.ok,
                    "executed": ci_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ci_out.blocked_by_emergency_stop,
                    "tier": ci_out.tier,
                    "rule_id": ci_out.rule_id,
                    "message": ci_out.reason,
                    "display_color_icm_result": ci_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_display_color_and_icm_profile_{ci_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ci)
                if not ci_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if ci_out.status == "denied"
                        else "read_display_color_and_icm_profile"
                    )
                    failed_tier = ci_out.tier
                    failed_rule_id = ci_out.rule_id
                    top_status = ci_out.status
                    top_error_code = ci_out.error_code
                    top_reason = ci_out.reason
                    if ci_out.blocked_by_emergency_stop or ci_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowsTimeSyncAndClockHealthSpec):
                dispatched_count += 1
                ts_out = await execute_read_windows_time_sync_and_clock_health(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_ts: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ts_out.ok,
                    "executed": ts_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ts_out.blocked_by_emergency_stop,
                    "tier": ts_out.tier,
                    "rule_id": ts_out.rule_id,
                    "message": ts_out.reason,
                    "time_sync_clock_result": ts_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_windows_time_sync_and_clock_health_{ts_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ts)
                if not ts_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if ts_out.status == "denied"
                        else "read_windows_time_sync_and_clock_health"
                    )
                    failed_tier = ts_out.tier
                    failed_rule_id = ts_out.rule_id
                    top_status = ts_out.status
                    top_error_code = ts_out.error_code
                    top_reason = ts_out.reason
                    if ts_out.blocked_by_emergency_stop or ts_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowsClipboardAndShellHistoryPolicySpec):
                dispatched_count += 1
                cs_out = await execute_read_windows_clipboard_and_shell_history_policy(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_cs: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": cs_out.ok,
                    "executed": cs_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": cs_out.blocked_by_emergency_stop,
                    "tier": cs_out.tier,
                    "rule_id": cs_out.rule_id,
                    "message": cs_out.reason,
                    "clipboard_shell_policy_result": cs_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_windows_clipboard_and_shell_history_policy_{cs_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_cs)
                if not cs_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if cs_out.status == "denied"
                        else "read_windows_clipboard_and_shell_history_policy"
                    )
                    failed_tier = cs_out.tier
                    failed_rule_id = cs_out.rule_id
                    top_status = cs_out.status
                    top_error_code = cs_out.error_code
                    top_reason = cs_out.reason
                    if cs_out.blocked_by_emergency_stop or cs_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadWindowsFilesystemAndCodepagePostureSpec):
                dispatched_count += 1
                fc_out = await execute_read_windows_filesystem_and_codepage_posture(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_fc: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": fc_out.ok,
                    "executed": fc_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": fc_out.blocked_by_emergency_stop,
                    "tier": fc_out.tier,
                    "rule_id": fc_out.rule_id,
                    "message": fc_out.reason,
                    "filesystem_codepage_result": fc_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_windows_filesystem_and_codepage_posture_{fc_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_fc)
                if not fc_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if fc_out.status == "denied"
                        else "read_windows_filesystem_and_codepage_posture"
                    )
                    failed_tier = fc_out.tier
                    failed_rule_id = fc_out.rule_id
                    top_status = fc_out.status
                    top_error_code = fc_out.error_code
                    top_reason = fc_out.reason
                    if fc_out.blocked_by_emergency_stop or fc_out.status == "denied":
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, FillFormSpec):
                dispatched_count += 1

                def _ff_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                ff_out = await execute_fill_form(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_ff_ocr,
                )
                if ff_out.last_uia is not None:
                    uia = ff_out.last_uia
                step_rec_ff: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ff_out.ok,
                    "executed": ff_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ff_out.blocked_by_emergency_stop,
                    "tier": ff_out.tier,
                    "rule_id": ff_out.rule_id,
                    "danger_category": ff_out.danger_category,
                    "message": ff_out.reason,
                    "form_result": ff_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"fill_form_{ff_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ff)
                if not ff_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if ff_out.status in ("denied", "confirmation_required")
                        else "fill_form"
                    )
                    failed_tier = ff_out.tier
                    failed_rule_id = ff_out.rule_id
                    top_status = ff_out.status
                    top_error_code = ff_out.error_code
                    top_reason = ff_out.reason
                    if ff_out.blocked_by_emergency_stop or ff_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, ReadWindowListSpec):
                dispatched_count += 1
                mon_i = ipc.hello.monitor if getattr(ipc, "hello", None) is not None else None
                wl_out = await execute_read_window_list(
                    act,
                    monitor=mon_i,
                    gatekeeper=self.gatekeeper,
                    auth_manager=self.auth,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_wl: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": wl_out.ok,
                    "executed": wl_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": wl_out.blocked_by_emergency_stop,
                    "tier": wl_out.tier,
                    "rule_id": "",
                    "message": wl_out.reason,
                    "window_list_result": wl_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_window_list_{wl_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_wl)
                if not wl_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "read_window_list"
                    failed_tier = wl_out.tier
                    top_status = wl_out.status
                    top_error_code = wl_out.error_code
                    top_reason = wl_out.reason
                    if wl_out.blocked_by_emergency_stop:
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadMonitorsSpec):
                dispatched_count += 1
                rm_out = await execute_read_monitors(
                    act,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                step_rec_rm: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": rm_out.ok,
                    "executed": rm_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": rm_out.blocked_by_emergency_stop,
                    "tier": rm_out.tier,
                    "rule_id": "",
                    "message": rm_out.reason,
                    "monitors_result": rm_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"read_monitors_{rm_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_rm)
                if not rm_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "read_monitors"
                    failed_tier = rm_out.tier
                    top_status = rm_out.status
                    top_error_code = rm_out.error_code
                    top_reason = rm_out.reason
                    if rm_out.blocked_by_emergency_stop:
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, InvokeControlSpec):
                dispatched_count += 1
                ic_out = await execute_invoke_control(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if ic_out.last_uia is not None:
                    uia = ic_out.last_uia
                step_rec_ic: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": ic_out.ok,
                    "executed": ic_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": ic_out.blocked_by_emergency_stop,
                    "tier": ic_out.tier,
                    "rule_id": ic_out.rule_id,
                    "danger_category": ic_out.danger_category,
                    "message": ic_out.reason,
                    "invoke_result": ic_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"invoke_control_{ic_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_ic)
                if not ic_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if ic_out.status in ("denied", "confirmation_required")
                        else "invoke_control"
                    )
                    failed_tier = ic_out.tier
                    failed_rule_id = ic_out.rule_id
                    top_status = ic_out.status
                    top_error_code = ic_out.error_code
                    top_reason = ic_out.reason
                    if ic_out.blocked_by_emergency_stop or ic_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, FocusControlSpec):
                dispatched_count += 1
                fc_out = await execute_focus_control(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if fc_out.last_uia is not None:
                    uia = fc_out.last_uia
                step_rec_fc: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": fc_out.ok,
                    "executed": fc_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": fc_out.blocked_by_emergency_stop,
                    "tier": fc_out.tier,
                    "rule_id": fc_out.rule_id,
                    "danger_category": fc_out.danger_category,
                    "message": fc_out.reason,
                    "focus_control_result": fc_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"focus_control_{fc_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_fc)
                if not fc_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if fc_out.status in ("denied", "confirmation_required")
                        else "focus_control"
                    )
                    failed_tier = fc_out.tier
                    failed_rule_id = fc_out.rule_id
                    top_status = fc_out.status
                    top_error_code = fc_out.error_code
                    top_reason = fc_out.reason
                    if fc_out.blocked_by_emergency_stop or fc_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, SetValueSpec):
                dispatched_count += 1
                sv_out = await execute_set_value(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if sv_out.last_uia is not None:
                    uia = sv_out.last_uia
                step_rec_sv: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sv_out.ok,
                    "executed": sv_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sv_out.blocked_by_emergency_stop,
                    "tier": sv_out.tier,
                    "rule_id": sv_out.rule_id,
                    "danger_category": sv_out.danger_category,
                    "message": sv_out.reason,
                    "set_value_result": sv_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"set_value_{sv_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sv)
                if not sv_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sv_out.status in ("denied", "confirmation_required")
                        else "set_value"
                    )
                    failed_tier = sv_out.tier
                    failed_rule_id = sv_out.rule_id
                    top_status = sv_out.status
                    top_error_code = sv_out.error_code
                    top_reason = sv_out.reason
                    if sv_out.blocked_by_emergency_stop or sv_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, ScrollControlSpec):
                dispatched_count += 1
                sc_out = await execute_scroll_control(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if sc_out.last_uia is not None:
                    uia = sc_out.last_uia
                step_rec_sc: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sc_out.ok,
                    "executed": sc_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sc_out.blocked_by_emergency_stop,
                    "tier": sc_out.tier,
                    "rule_id": sc_out.rule_id,
                    "danger_category": sc_out.danger_category,
                    "message": sc_out.reason,
                    "scroll_control_result": sc_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"scroll_control_{sc_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sc)
                if not sc_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sc_out.status in ("denied", "confirmation_required")
                        else "scroll_control"
                    )
                    failed_tier = sc_out.tier
                    failed_rule_id = sc_out.rule_id
                    top_status = sc_out.status
                    top_error_code = sc_out.error_code
                    top_reason = sc_out.reason
                    if sc_out.blocked_by_emergency_stop or sc_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, SelectListItemSpec):
                dispatched_count += 1
                sli_out = await execute_select_list_item(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if sli_out.last_uia is not None:
                    uia = sli_out.last_uia
                step_rec_sli: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sli_out.ok,
                    "executed": sli_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sli_out.blocked_by_emergency_stop,
                    "tier": sli_out.tier,
                    "rule_id": sli_out.rule_id,
                    "danger_category": sli_out.danger_category,
                    "message": sli_out.reason,
                    "select_list_item_result": sli_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"select_list_item_{sli_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_sli)
                if not sli_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sli_out.status in ("denied", "confirmation_required")
                        else "select_list_item"
                    )
                    failed_tier = sli_out.tier
                    failed_rule_id = sli_out.rule_id
                    top_status = sli_out.status
                    top_error_code = sli_out.error_code
                    top_reason = sli_out.reason
                    if sli_out.blocked_by_emergency_stop or sli_out.status in (
                        "denied",
                        "confirmation_required",
                    ):
                        blocked_count += 1
                    break
                executed_count += 1
                uia = None
                continue

            if isinstance(act, ScrollUntilSpec):
                dispatched_count += 1

                def _scroll_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                scr_out = await execute_scroll_until(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_scroll_ocr,
                )
                if scr_out.last_uia is not None:
                    uia = scr_out.last_uia
                step_rec_s: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": scr_out.matched,
                    "executed": scr_out.matched,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": scr_out.blocked_by_emergency_stop,
                    "tier": scr_out.gate_tier or AuthTier.TIER_0_DEFAULT_OPEN.value,
                    "rule_id": scr_out.gate_rule_id,
                    "message": scr_out.reason,
                    "scroll_result": scr_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "scroll_until_condition_checked",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_s)
                if not scr_out.matched:
                    all_ok = False
                    failed_step = idx + 1
                    top_reason = scr_out.reason
                    if scr_out.blocked_by_emergency_stop:
                        blocked_count += 1
                        failed_phase = "scroll_until"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    elif scr_out.denied_by_gatekeeper:
                        blocked_count += 1
                        failed_phase = "gatekeeper"
                        failed_tier = scr_out.gate_tier
                        failed_rule_id = scr_out.gate_rule_id
                        top_status = "denied"
                        top_error_code = scr_out.gate_rule_id or "gatekeeper_denied"
                    elif scr_out.reached_end:
                        failed_phase = "scroll_until"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "reached_scroll_end"
                        top_error_code = "scroll_until_reached_end"
                    else:
                        failed_phase = "scroll_until"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "target_text_not_found"
                        top_error_code = "scroll_until_not_found"
                    break
                executed_count += 1
                continue

            if isinstance(act, SetToggleSpec):
                dispatched_count += 1
                tog_out = await execute_set_toggle(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if tog_out.last_uia is not None:
                    uia = tog_out.last_uia
                step_rec_tog: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": tog_out.ok,
                    "executed": tog_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": tog_out.blocked_by_emergency_stop,
                    "tier": tog_out.tier or AuthTier.TIER_0_DEFAULT_OPEN.value,
                    "rule_id": tog_out.rule_id,
                    "message": tog_out.reason,
                    "toggle_result": tog_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"set_toggle_{tog_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if tog_out.status == "confirmation_required":
                    confirmation_required = True
                    confirmation_status = "confirmation_required_not_prompted"
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = tog_out.countdown_ms
                    step_rec_tog["confirmation_required"] = True
                    step_rec_tog["confirmation_status"] = confirmation_status
                    step_rec_tog["confirmation_id"] = confirmation_id
                    step_rec_tog["countdown_ms"] = confirmation_countdown_ms
                results.append(step_rec_tog)
                if not tog_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if tog_out.status in ("denied", "confirmation_required")
                        else "set_toggle"
                    )
                    failed_tier = tog_out.tier or AuthTier.TIER_0_DEFAULT_OPEN.value
                    failed_rule_id = tog_out.rule_id
                    top_status = tog_out.status
                    top_error_code = tog_out.error_code
                    top_reason = tog_out.reason
                    if tog_out.blocked_by_emergency_stop or tog_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, SelectOptionSpec):
                dispatched_count += 1
                sel_out = await execute_select_option(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    session_id=session_id,
                    is_live=is_live,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                )
                if sel_out.last_uia is not None:
                    uia = sel_out.last_uia
                step_rec_sel: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": sel_out.ok,
                    "executed": sel_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": sel_out.blocked_by_emergency_stop,
                    "tier": sel_out.tier or AuthTier.TIER_0_DEFAULT_OPEN.value,
                    "rule_id": sel_out.rule_id,
                    "danger_category": sel_out.danger_category,
                    "message": sel_out.reason,
                    "select_result": sel_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"select_option_{sel_out.status}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if sel_out.status == "confirmation_required":
                    _, s_meta = await self._maybe_confirm_danger_action(
                        danger_category=sel_out.danger_category or "system_security",
                        reason=sel_out.reason,
                        action_summary=f"select_option({act.target!r} -> {act.option!r})",
                        foreground_app=uia.foreground.process_name if (uia and uia.foreground) else "",
                    )
                    confirmation_required = True
                    confirmation_status = str(
                        s_meta.get("confirmation_status") or "confirmation_required_not_prompted"
                    )
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = sel_out.countdown_ms
                    step_rec_sel["confirmation_required"] = True
                    step_rec_sel["confirmation_status"] = confirmation_status
                    step_rec_sel["confirmation_id"] = confirmation_id
                    step_rec_sel["countdown_ms"] = confirmation_countdown_ms
                results.append(step_rec_sel)
                if not sel_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = (
                        "gatekeeper"
                        if sel_out.status in ("denied", "confirmation_required")
                        else "select_option"
                    )
                    failed_tier = sel_out.tier or AuthTier.TIER_0_DEFAULT_OPEN.value
                    failed_rule_id = sel_out.rule_id
                    top_status = sel_out.status
                    top_error_code = sel_out.error_code
                    top_reason = sel_out.reason
                    if sel_out.blocked_by_emergency_stop or sel_out.status in ("denied", "confirmation_required"):
                        blocked_count += 1
                    break
                executed_count += 1
                continue

            if isinstance(act, ReadTextSpec):
                dispatched_count += 1

                def _read_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                rd_out = await execute_read_text(
                    act,
                    ipc=ipc,
                    gatekeeper=self.gatekeeper,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_read_ocr,
                )
                if rd_out.last_uia is not None:
                    uia = rd_out.last_uia
                step_rec_r: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": rd_out.ok,
                    "executed": rd_out.ok,
                    "dry_run": not is_live,
                    "blocked_by_emergency_stop": rd_out.blocked_by_emergency_stop,
                    "tier": AuthTier.TIER_3_NEVER_TOUCH.value
                    if rd_out.denied_by_tier3
                    else AuthTier.TIER_0_DEFAULT_OPEN.value,
                    "rule_id": rd_out.rule_id,
                    "message": rd_out.reason,
                    "read_result": rd_out.to_public_dict(),
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "read_text_readonly_capture",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_r)
                if not rd_out.ok:
                    all_ok = False
                    failed_step = idx + 1
                    top_reason = rd_out.reason
                    if rd_out.blocked_by_emergency_stop:
                        blocked_count += 1
                        failed_phase = "read_text"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    elif rd_out.denied_by_tier3:
                        blocked_count += 1
                        failed_phase = "gatekeeper"
                        failed_tier = AuthTier.TIER_3_NEVER_TOUCH.value
                        failed_rule_id = rd_out.rule_id
                        top_status = "denied"
                        top_error_code = rd_out.rule_id or "tier3_redacted"
                    else:
                        failed_phase = "read_text"
                        failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                        top_status = "read_text_no_match"
                        top_error_code = "read_text_no_match"
                    break
                executed_count += 1
                continue

            if isinstance(act, TypeIntoSpec):
                def _type_into_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                ground_t = await resolve_type_into_target(
                    act,
                    ipc=ipc,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_type_into_ocr,
                )
                if ground_t.last_uia is not None:
                    uia = ground_t.last_uia
                if not ground_t.matched:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "text_grounding"
                    failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                    top_reason = ground_t.reason
                    if ground_t.blocked_by_emergency_stop:
                        blocked_count += 1
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    else:
                        top_status = "target_text_not_found"
                        top_error_code = "type_into_target_not_found"
                    results.append(
                        {
                            "step": idx + 1,
                            "action": raw,
                            "ok": False,
                            "executed": False,
                            "blocked_by_emergency_stop": ground_t.blocked_by_emergency_stop,
                            "tier": AuthTier.TIER_0_DEFAULT_OPEN.value,
                            "message": ground_t.reason,
                            "grounding": {
                                "matched": False,
                                "elapsed_ms": ground_t.elapsed_ms,
                                "polls": ground_t.polls,
                                "match_count": ground_t.match_count,
                            },
                            "verification": {
                                "applicable": False,
                                "ok": None,
                                "status": "skipped",
                                "skip_reason": top_error_code,
                                "deviation_kind": "",
                                "metrics": {},
                            },
                        }
                    )
                    break

                click_sub = ClickAction(
                    x=ground_t.center_norm[0],
                    y=ground_t.center_norm[1],
                    button="left",
                    clicks=1,
                )
                type_sub = TypeTextAction(text=act.text)
                eff_target_t = " ".join(
                    part for part in (target_text, act.target, ground_t.label_text, ground_t.name) if part
                )
                fg_now = uia.foreground if uia is not None else None
                els_now = uia.elements if uia is not None else []

                # Audit BOTH focus click and text payload through 4-tier Gatekeeper BEFORE any OS event!
                dec_click = self.gatekeeper.evaluate(
                    action=click_sub,
                    foreground=fg_now,
                    target_text=eff_target_t,
                    session_id=session_id,
                    screen_uia=els_now,
                )
                dec_type = (
                    self.gatekeeper.evaluate(
                        action=type_sub,
                        foreground=fg_now,
                        target_text=eff_target_t,
                        session_id=session_id,
                        screen_uia=els_now,
                    )
                    if dec_click.verdict == GateVerdict.ALLOW
                    else dec_click
                )
                decision_t = dec_click if dec_click.verdict != GateVerdict.ALLOW else dec_type
                if decision_t.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                    approved_d, d_meta = await self._maybe_confirm_danger_action(
                        danger_category=decision_t.danger_category,
                        reason=decision_t.reason,
                        action_summary=f"type_into({act.target!r}, {act.text[:60]!r})",
                        foreground_app=fg_now.process_name if fg_now else "",
                    )
                    if approved_d:
                        decision_t = type(decision_t)(
                            verdict=GateVerdict.ALLOW,
                            reason=f"Danger action approved by local user ({d_meta.get('danger_category', '')})",
                            rule_id=decision_t.rule_id,
                            tier=decision_t.tier,
                            danger_category=decision_t.danger_category,
                        )
                if decision_t.verdict != GateVerdict.ALLOW:
                    all_ok = False
                    blocked_count += 1
                    failed_step = idx + 1
                    failed_phase = "gatekeeper"
                    failed_tier = decision_t.tier.value
                    failed_rule_id = decision_t.rule_id
                    top_reason = decision_t.reason
                    step_entry_t: dict[str, Any] = {
                        "step": idx + 1,
                        "action": raw,
                        "ok": False,
                        "executed": False,
                        "verdict": decision_t.verdict.value,
                        "tier": decision_t.tier.value,
                        "rule_id": decision_t.rule_id,
                        "danger_category": decision_t.danger_category,
                        "message": decision_t.reason,
                        "verification": {
                            "applicable": False,
                            "ok": None,
                            "status": "skipped",
                            "skip_reason": f"gatekeeper_{decision_t.verdict.value}",
                            "deviation_kind": "",
                            "metrics": {},
                        },
                    }
                    if decision_t.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                        top_status = "confirmation_required"
                        top_error_code = "tier2_confirmation_required"
                        confirmation_required = True
                        confirmation_status = "confirmation_required_not_prompted"
                        confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                        confirmation_countdown_ms = decision_t.countdown_ms
                        step_entry_t["confirmation_required"] = True
                        step_entry_t["confirmation_status"] = confirmation_status
                        step_entry_t["confirmation_id"] = confirmation_id
                        step_entry_t["countdown_ms"] = confirmation_countdown_ms
                    else:
                        top_status = "denied"
                        top_error_code = decision_t.rule_id or "gatekeeper_denied"
                    results.append(step_entry_t)
                    break

                dispatched_count += 1
                exec_sub = await ipc.execute_action(click_sub)
                if exec_sub.ok and not exec_sub.blocked_by_emergency_stop and act.clear_first and is_live:
                    await asyncio.sleep(0.04)
                    if self._current_emergency_stop() or ipc.emergency_stop:
                        exec_sub = type(exec_sub)(
                            ok=False,
                            dry_run=not is_live,
                            blocked_by_emergency_stop=True,
                            message="Aborted type_into before clear: EMERGENCY_STOP active",
                        )
                    else:
                        exec_sub = await ipc.execute_action(HotkeyAction(keys=["ctrl", "a"]))
                        if exec_sub.ok and not exec_sub.blocked_by_emergency_stop:
                            exec_sub = await ipc.execute_action(HotkeyAction(keys=["backspace"]))
                if exec_sub.ok and not exec_sub.blocked_by_emergency_stop and act.text:
                    if is_live:
                        await asyncio.sleep(0.03)
                    exec_sub = await ipc.execute_action(type_sub)
                if exec_sub.ok and not exec_sub.blocked_by_emergency_stop and act.submit:
                    if is_live:
                        await asyncio.sleep(0.02)
                    if self._current_emergency_stop() or ipc.emergency_stop:
                        exec_sub = type(exec_sub)(
                            ok=False,
                            dry_run=not is_live,
                            blocked_by_emergency_stop=True,
                            message="Aborted type_into before submit: EMERGENCY_STOP active",
                        )
                    else:
                        exec_sub = await ipc.execute_action(HotkeyAction(keys=["enter"]))

                actually_exec_t = bool(exec_sub.ok and not exec_sub.blocked_by_emergency_stop)
                if actually_exec_t:
                    executed_count += 1
                    if is_live and act.text:
                        self._record_reversible_action(
                            kind="type_into",
                            foreground=fg_now,
                            detail=f"{act.target}: {act.text[:60]}",
                        )
                elif exec_sub.blocked_by_emergency_stop:
                    blocked_count += 1

                step_rec_t: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": exec_sub.ok,
                    "executed": actually_exec_t,
                    "dry_run": exec_sub.dry_run,
                    "blocked_by_emergency_stop": exec_sub.blocked_by_emergency_stop,
                    "tier": decision_t.tier.value,
                    "message": exec_sub.message,
                    "resolved_target": {
                        "source": ground_t.source,
                        "strategy": ground_t.strategy,
                        "name": ground_t.name,
                        "label_text": ground_t.label_text,
                        "control_type": ground_t.control_type,
                        "bbox_norm": list(ground_t.bbox_norm),
                        "center_norm": list(ground_t.center_norm),
                        "grounding_ms": ground_t.elapsed_ms,
                        "polls": ground_t.polls,
                        "clear_first": act.clear_first,
                        "submit": act.submit,
                    },
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": "type_into_input_completed" if exec_sub.ok else "execution_failed",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                results.append(step_rec_t)
                if not exec_sub.ok:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "execution"
                    failed_tier = decision_t.tier.value
                    top_reason = exec_sub.message
                    if exec_sub.blocked_by_emergency_stop:
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    else:
                        top_status = "execution_failed"
                        top_error_code = "core_execution_failed"
                    break
                next_act = parsed_actions[idx + 1] if idx + 1 < len(parsed_actions) else None
                if next_act is not None and not isinstance(
                    next_act, (FocusWindowSpec, ClickTextSpec, TypeIntoSpec)
                ):
                    uia = await ipc.request_uia(max_elements=60)
                continue

            resolved_text_meta: dict[str, Any] | None = None
            hover_dwell_ms = 0
            if isinstance(act, HoverTextSpec):
                def _hover_text_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                ground_h = await resolve_hover_text_target(
                    act,
                    ipc=ipc,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_hover_text_ocr,
                )
                if ground_h.last_uia is not None:
                    uia = ground_h.last_uia
                if not ground_h.matched:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "text_grounding"
                    failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                    top_reason = ground_h.reason
                    if ground_h.blocked_by_emergency_stop:
                        blocked_count += 1
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    else:
                        top_status = "target_text_not_found"
                        top_error_code = "hover_text_not_found"
                    results.append(
                        {
                            "step": idx + 1,
                            "action": raw,
                            "ok": False,
                            "executed": False,
                            "blocked_by_emergency_stop": ground_h.blocked_by_emergency_stop,
                            "tier": AuthTier.TIER_0_DEFAULT_OPEN.value,
                            "message": ground_h.reason,
                            "grounding": {
                                "matched": False,
                                "elapsed_ms": ground_h.elapsed_ms,
                                "polls": ground_h.polls,
                                "match_count": ground_h.match_count,
                            },
                            "verification": {
                                "applicable": False,
                                "ok": None,
                                "status": "skipped",
                                "skip_reason": top_error_code,
                                "deviation_kind": "",
                                "metrics": {},
                            },
                        }
                    )
                    break

                resolved_text_meta = {
                    "source": ground_h.source,
                    "name": ground_h.name,
                    "control_type": ground_h.control_type,
                    "bbox_norm": list(ground_h.bbox_norm),
                    "center_norm": list(ground_h.center_norm),
                    "grounding_ms": ground_h.elapsed_ms,
                    "polls": ground_h.polls,
                }
                hover_dwell_ms = int(act.dwell_ms)
                act = MoveAction(
                    x=ground_h.center_norm[0],
                    y=ground_h.center_norm[1],
                )

            if isinstance(act, DragTextSpec):
                def _drag_text_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                ground_d = await resolve_drag_text_targets(
                    act,
                    ipc=ipc,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_drag_text_ocr,
                )
                if ground_d.last_uia is not None:
                    uia = ground_d.last_uia
                if not ground_d.matched:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "text_grounding"
                    failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                    top_reason = ground_d.reason
                    if ground_d.blocked_by_emergency_stop:
                        blocked_count += 1
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    else:
                        top_status = "target_text_not_found"
                        top_error_code = "drag_text_not_found"
                    results.append(
                        {
                            "step": idx + 1,
                            "action": raw,
                            "ok": False,
                            "executed": False,
                            "blocked_by_emergency_stop": ground_d.blocked_by_emergency_stop,
                            "tier": AuthTier.TIER_0_DEFAULT_OPEN.value,
                            "message": ground_d.reason,
                            "grounding": {
                                "matched": False,
                                "elapsed_ms": ground_d.elapsed_ms,
                            },
                            "verification": {
                                "applicable": False,
                                "ok": None,
                                "status": "skipped",
                                "skip_reason": top_error_code,
                                "deviation_kind": "",
                                "metrics": {},
                            },
                        }
                    )
                    break

                resolved_text_meta = {
                    "source": ground_d.from_source,
                    "name": f"{ground_d.from_name} -> {ground_d.to_name}",
                    "from_source": ground_d.from_source,
                    "from_name": ground_d.from_name,
                    "from_norm": list(ground_d.from_norm),
                    "to_source": ground_d.to_source,
                    "to_name": ground_d.to_name,
                    "to_norm": list(ground_d.to_norm),
                    "grounding_ms": ground_d.elapsed_ms,
                }
                act = DragAction(
                    from_x=ground_d.from_norm[0],
                    from_y=ground_d.from_norm[1],
                    to_x=ground_d.to_norm[0],
                    to_y=ground_d.to_norm[1],
                    button=act.button,  # type: ignore[arg-type]
                    duration_ms=act.duration_ms,
                )

            if isinstance(act, ClickTextSpec):
                def _click_text_ocr(b64: str, fg_h: int, mon_i: Any) -> Any:
                    if hasattr(self._win_ocr, "recognize_window_or_frame"):
                        return self._win_ocr.recognize_window_or_frame(b64, hwnd=fg_h, monitor=mon_i)
                    return self._win_ocr.recognize_base64(b64)

                ground = await resolve_click_text_target(
                    act,
                    ipc=ipc,
                    is_emergency_stopped=lambda: bool(
                        self._current_emergency_stop() or ipc.emergency_stop
                    ),
                    ocr_fn=_click_text_ocr,
                )
                if ground.last_uia is not None:
                    uia = ground.last_uia
                if not ground.matched:
                    all_ok = False
                    failed_step = idx + 1
                    failed_phase = "text_grounding"
                    failed_tier = AuthTier.TIER_0_DEFAULT_OPEN.value
                    top_reason = ground.reason
                    if ground.blocked_by_emergency_stop:
                        blocked_count += 1
                        top_status = "blocked_by_emergency_stop"
                        top_error_code = "emergency_stop_active"
                    else:
                        top_status = "target_text_not_found"
                        top_error_code = "click_text_not_found"
                    results.append(
                        {
                            "step": idx + 1,
                            "action": raw,
                            "ok": False,
                            "executed": False,
                            "blocked_by_emergency_stop": ground.blocked_by_emergency_stop,
                            "tier": AuthTier.TIER_0_DEFAULT_OPEN.value,
                            "message": ground.reason,
                            "grounding": {
                                "matched": False,
                                "elapsed_ms": ground.elapsed_ms,
                                "polls": ground.polls,
                                "match_count": ground.match_count,
                            },
                            "verification": {
                                "applicable": False,
                                "ok": None,
                                "status": "skipped",
                                "skip_reason": top_error_code,
                                "deviation_kind": "",
                                "metrics": {},
                            },
                        }
                    )
                    break

                # Grounded! Convert to concrete ClickAction and route through full Gatekeeper + Verifier!
                resolved_text_meta = {
                    "source": ground.source,
                    "name": ground.name,
                    "control_type": ground.control_type,
                    "bbox_norm": list(ground.bbox_norm),
                    "center_norm": list(ground.center_norm),
                    "grounding_ms": ground.elapsed_ms,
                    "polls": ground.polls,
                }
                act = ClickAction(
                    x=ground.center_norm[0],
                    y=ground.center_norm[1],
                    button=act.button,  # type: ignore[arg-type]
                    clicks=act.clicks,
                )

            if uia is None:
                uia = await ipc.request_uia(max_elements=60)
            effective_target_text = (
                target_text
                or (resolved_text_meta["name"] if resolved_text_meta is not None else "")
                or (som_el.name if som_el is not None else "")
            )
            decision = self.gatekeeper.evaluate(
                action=act,
                foreground=uia.foreground,
                target_text=effective_target_text,
                session_id=session_id,
                screen_uia=uia.elements,
            )
            danger_confirm_meta: dict[str, Any] = {}
            if decision.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                approved_d, danger_confirm_meta = await self._maybe_confirm_danger_action(
                    danger_category=decision.danger_category,
                    reason=decision.reason,
                    action_summary=json.dumps(raw, ensure_ascii=False)[:120],
                    foreground_app=uia.foreground.process_name if uia.foreground else "",
                )
                if approved_d:
                    decision = type(decision)(
                        verdict=GateVerdict.ALLOW,
                        reason=f"Danger action approved by local user ({danger_confirm_meta.get('danger_category', '')})",
                        rule_id=decision.rule_id,
                        tier=decision.tier,
                        danger_category=decision.danger_category,
                    )
            if decision.verdict != GateVerdict.ALLOW:
                all_ok = False
                blocked_count += 1
                failed_step = idx + 1
                failed_phase = "gatekeeper"
                failed_tier = decision.tier.value
                failed_rule_id = decision.rule_id
                top_reason = danger_confirm_meta.get("reason") or decision.reason
                step_entry: dict[str, Any] = {
                    "step": idx + 1,
                    "action": raw,
                    "ok": False,
                    "executed": False,
                    "verdict": decision.verdict.value,
                    "tier": decision.tier.value,
                    "rule_id": decision.rule_id,
                    "danger_category": decision.danger_category,
                    "message": top_reason,
                    "verification": {
                        "applicable": False,
                        "ok": None,
                        "status": "skipped",
                        "skip_reason": f"gatekeeper_{decision.verdict.value}",
                        "deviation_kind": "",
                        "metrics": {},
                    },
                }
                if decision.verdict == GateVerdict.REQUIRE_CONFIRMATION:
                    top_status = "confirmation_required"
                    top_error_code = "tier2_confirmation_required"
                    confirmation_required = True
                    confirmation_status = str(
                        danger_confirm_meta.get("confirmation_status") or "confirmation_required_not_prompted"
                    )
                    confirmation_id = f"cfm-{uuid.uuid4().hex[:10]}"
                    confirmation_countdown_ms = decision.countdown_ms
                    step_entry["confirmation_required"] = True
                    step_entry["confirmation_status"] = confirmation_status
                    step_entry["confirmation_id"] = confirmation_id
                    step_entry["countdown_ms"] = confirmation_countdown_ms
                    if "dialog_shown" in danger_confirm_meta:
                        step_entry["dialog_shown"] = danger_confirm_meta["dialog_shown"]
                else:
                    top_status = "denied"
                    top_error_code = decision.rule_id or "gatekeeper_denied"
                results.append(step_entry)
                break

            should_verify = verify_after and is_live and isinstance(act, (ClickAction, DragAction))
            before_b64: str | None = None
            before_fid = 0
            before_fg = uia.foreground
            if should_verify:
                prev_f = ipc.frames.peek()
                prev_fid = prev_f.frame_id if prev_f is not None else 0
                await ipc.request_frame()
                bf = await ipc.frames.wait_next(timeout=1.5, min_frame_id=prev_fid)
                if bf is None:
                    # Item #13: Retry capture once; NEVER fall back to stale cached frame!
                    await ipc.request_frame()
                    bf = await ipc.frames.wait_next(timeout=1.5, min_frame_id=prev_fid)
                if bf is not None:
                    before_b64 = bf.image_base64
                    before_fid = bf.frame_id

                # Pre-action flood-fill leak prevention (P0 Paint fix): simulate connected fill BEFORE clicking!
                if expectation.prevent_flood_leak and isinstance(act, ClickAction) and before_b64:
                    sim = predict_flood_fill_coverage(
                        before_b64,
                        (act.x, act.y),
                        max_safe_ratio=expectation.max_white_canvas_loss_ratio,
                    )
                    if sim.get("valid") and not sim.get("is_enclosed"):
                        all_ok = False
                        blocked_count += 1
                        aborted_on_deviation = True
                        deviation_kind = "predicted_flood_leak"
                        deviation_reason = (
                            f"Pre-action flood-fill simulation aborted click ({act.x},{act.y}): "
                            f"region is NOT enclosed (predicted_fill_ratio={sim['predicted_fill_ratio']:.2f}, "
                            f"touches_border={sim['touches_canvas_border']})"
                        )
                        deviation_metrics = sim
                        top_status = "aborted_before_action"
                        top_error_code = "predicted_flood_leak"
                        failed_step = idx + 1
                        failed_phase = "pre_action_verification"
                        failed_tier = decision.tier.value
                        top_reason = deviation_reason
                        results.append(
                            {
                                "step": idx + 1,
                                "action": raw,
                                "ok": False,
                                "executed": False,
                                "tier": decision.tier.value,
                                "message": deviation_reason,
                                "verification": {
                                    "applicable": True,
                                    "ok": False,
                                    "status": "aborted_before_action",
                                    "skip_reason": "",
                                    "deviation_kind": "predicted_flood_leak",
                                    "metrics": sim,
                                },
                            }
                        )
                        break

            dispatched_count += 1
            exec_res = await ipc.execute_action(act)
            actually_executed = bool(exec_res.ok and not exec_res.blocked_by_emergency_stop)
            if actually_executed:
                executed_count += 1
                if is_live and isinstance(act, TypeTextAction) and act.text:
                    self._record_reversible_action(
                        kind="type_text",
                        foreground=uia.foreground if uia is not None else None,
                        detail=act.text[:60],
                    )
            elif exec_res.blocked_by_emergency_stop:
                blocked_count += 1

            step_record: dict[str, Any] = {
                "step": idx + 1,
                "action": raw,
                "ok": exec_res.ok,
                "executed": actually_executed,
                "dry_run": exec_res.dry_run,
                "blocked_by_emergency_stop": exec_res.blocked_by_emergency_stop,
                "tier": decision.tier.value,
                "message": exec_res.message,
            }
            if som_el is not None:
                step_record["resolved_element"] = {
                    "element_id": som_el.element_id,
                    "name": som_el.name,
                    "control_type": som_el.control_type,
                    "center_norm": list(som_el.center_norm),
                }
            if resolved_text_meta is not None:
                step_record["resolved_target"] = resolved_text_meta
            results.append(step_record)
            if not exec_res.ok:
                all_ok = False
                failed_step = idx + 1
                failed_phase = "execution"
                failed_tier = decision.tier.value
                top_reason = exec_res.message
                if exec_res.blocked_by_emergency_stop:
                    top_status = "blocked_by_emergency_stop"
                    top_error_code = "emergency_stop_active"
                else:
                    top_status = "execution_failed"
                    top_error_code = "core_execution_failed"
                step_record["verification"] = {
                    "applicable": False,
                    "ok": None,
                    "status": "skipped",
                    "skip_reason": top_error_code,
                    "deviation_kind": "",
                    "metrics": {},
                }
                break

            if hover_dwell_ms > 0 and is_live:
                dwell_end = time.perf_counter() + (hover_dwell_ms / 1000.0)
                while time.perf_counter() < dwell_end:
                    if self._current_emergency_stop() or ipc.emergency_stop:
                        break
                    await asyncio.sleep(min(0.05, max(0.0, dwell_end - time.perf_counter())))

            if should_verify:
                await asyncio.sleep(0.18)

                async def _fetch_after_frame():
                    await ipc.request_frame()
                    f = await ipc.frames.wait_next(timeout=1.5, min_frame_id=before_fid)
                    if f is None:
                        # Item #13: Retry capture once; NEVER silently pass with stale/missing frame!
                        await ipc.request_frame()
                        f = await ipc.frames.wait_next(timeout=1.5, min_frame_id=before_fid)
                    return f

                af, after_uia = await asyncio.gather(
                    _fetch_after_frame(),
                    ipc.request_uia(max_elements=40),
                )
                vrep = verifier.verify(
                    action=act,
                    before_fg=before_fg,
                    after_fg=after_uia.foreground,
                    before_frame_b64=before_b64,
                    after_frame_b64=af.image_base64 if af is not None else None,
                )
                step_record["verification"] = {
                    "applicable": True,
                    "ok": vrep.ok,
                    "status": vrep.status,
                    "skip_reason": "",
                    "deviation_kind": vrep.deviation_kind,
                    "metrics": vrep.metrics,
                }
                if not vrep.ok:
                    all_ok = False
                    aborted_on_deviation = True
                    deviation_kind = vrep.deviation_kind
                    deviation_reason = vrep.reason
                    deviation_metrics = vrep.metrics
                    top_status = vrep.status
                    top_error_code = vrep.deviation_kind or "post_action_deviation"
                    failed_step = idx + 1
                    failed_phase = "verification"
                    failed_tier = decision.tier.value
                    top_reason = vrep.reason
                    step_record["ok"] = False
                    step_record["message"] = vrep.reason
                    try:
                        await ipc.set_overlay(
                            OverlayState(
                                visible=True,
                                mode="paused",
                                status_text=f"Post-action deviation aborted: {vrep.deviation_kind}",
                            )
                        )
                    except Exception:
                        pass
                    break
                verified_passed_count += 1
                uia = after_uia
            else:
                # Item #25: Every step explicitly documents why visual verification did/didn't run.
                if not verify_after:
                    skip_reason = "verify_after_disabled"
                elif not is_live:
                    skip_reason = "dry_run_mode"
                elif isinstance(act, TypeTextAction):
                    skip_reason = "text_input_not_pixel_verified"
                else:
                    skip_reason = f"action_kind_{act.kind}_not_pixel_verified"
                step_record["verification"] = {
                    "applicable": False,
                    "ok": None,
                    "status": "skipped",
                    "skip_reason": skip_reason,
                    "deviation_kind": "",
                    "metrics": {},
                }

        skipped_count = max(0, requested_count - checked_count)
        ms = round((time.perf_counter() - t0) * 1000, 1)
        verdict = (
            f"aborted_{deviation_kind}"
            if aborted_on_deviation
            else ("allow" if all_ok else (top_status or "blocked_or_failed"))
        )
        self.audit.record(
            event_type="perform_actions",
            tool="desktop_perform_actions",
            client_name=grant.client_name if grant else "",
            session_id=session_id,
            auth_tier=failed_tier,
            verdict=verdict,
            ok=all_ok,
            duration_ms=ms,
            details={
                "requested_count": requested_count,
                "checked_count": checked_count,
                "dispatched_count": dispatched_count,
                "executed_count": executed_count,
                "blocked_count": blocked_count,
                "verified_passed_count": verified_passed_count,
                "skipped_count": skipped_count,
                "aborted_on_deviation": aborted_on_deviation,
                "deviation_kind": deviation_kind,
                "deviation_reason": deviation_reason,
                "deviation_metrics": deviation_metrics,
                "failed_step": failed_step,
                "failed_phase": failed_phase,
                "rule_id": failed_rule_id,
                "confirmation_id": confirmation_id,
                "results": results,
            },
        )
        out: dict[str, Any] = {
            "ok": all_ok,
            "status": top_status,
            "error_code": top_error_code,
            "failed_step": failed_step,
            "failed_phase": failed_phase,
            "tier": failed_tier,
            "rule_id": failed_rule_id,
            "aborted_on_deviation": aborted_on_deviation,
            "deviation_kind": deviation_kind,
            "reason": top_reason or deviation_reason,
            "metrics": deviation_metrics,
            "requested_count": requested_count,
            "checked_count": checked_count,
            "dispatched_count": dispatched_count,
            "executed_count": executed_count,
            "blocked_count": blocked_count,
            "verified_passed_count": verified_passed_count,
            "skipped_count": skipped_count,
            "duration_ms": ms,
            "results": results,
        }
        if confirmation_required:
            out["confirmation_required"] = True
            out["confirmation_status"] = confirmation_status
            out["confirmation_id"] = confirmation_id
            out["countdown_ms"] = confirmation_countdown_ms
        return out

    async def tool_desktop_read_result(self, *, app: str = "foreground") -> dict[str, Any]:
        t0 = time.perf_counter()
        ipc = await self.ensure_connected()
        uia = await ipc.request_uia(max_elements=80)
        sampled_at_ms = int(time.time() * 1000)
        fg = uia.foreground
        matched = _foreground_matches_requested_app(app, fg)
        ms = round((time.perf_counter() - t0) * 1000, 1)

        if not matched:
            fg_proc = fg.process_name if fg else "<none>"
            reason = (
                f"Target app mismatch: requested '{app}', but foreground window is '{fg_proc}' "
                f"(title='{fg.window_title if fg else ''}')"
            )
            # Item #26: Audit read_result metadata (redacted: no screen body)
            self.audit.record(
                event_type="read_result",
                tool="desktop_read_result",
                auth_tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
                verdict="target_mismatch",
                ok=False,
                duration_ms=ms,
                details={
                    "requested_app": app,
                    "foreground_process": fg_proc,
                    "foreground_hwnd": fg.hwnd if fg else None,
                    "foreground_pid": fg.pid if fg else None,
                    "sampled_at_ms": sampled_at_ms,
                },
            )
            return {
                "ok": False,
                "status": "target_mismatch",
                "error_code": "target_mismatch",
                "reason": reason,
                "app": app,
                "foreground": fg.model_dump() if fg else None,
                "sampled_at_ms": sampled_at_ms,
                "calculator_result": "",
                "visible_texts": [],
                "duration_ms": ms,
            }

        calc_num = parse_calculator_display_number(uia.elements)
        texts = [e.name for e in uia.elements if e.name.strip()][:20]
        self.audit.record(
            event_type="read_result",
            tool="desktop_read_result",
            auth_tier=AuthTier.TIER_0_DEFAULT_OPEN.value,
            verdict="allow",
            ok=True,
            duration_ms=ms,
            details={
                "requested_app": app,
                "foreground_process": fg.process_name if fg else "",
                "foreground_hwnd": fg.hwnd if fg else None,
                "foreground_pid": fg.pid if fg else None,
                "sampled_at_ms": sampled_at_ms,
                "text_count": len(texts),
                "has_calculator_result": bool(calc_num),
            },
        )
        return {
            "ok": True,
            "status": "ok",
            "app": app,
            "foreground": fg.model_dump() if fg else None,
            "sampled_at_ms": sampled_at_ms,
            "calculator_result": calc_num,
            "visible_texts": texts,
            "duration_ms": ms,
        }

    async def tool_voice_command(
        self,
        *,
        audio_path: str = "",
        text_override: str = "",
        session_id: str = "",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not (audio_path and audio_path.strip()) and not (text_override and text_override.strip()):
            ms = round((time.perf_counter() - t0) * 1000, 1)
            reason = "Provide either non-empty 'text_override' or a valid local 'audio_path'"
            self.audit.record(
                event_type="voice_command",
                tool="voice_command",
                session_id=session_id,
                verdict="invalid_input",
                ok=False,
                duration_ms=ms,
                details={"error_code": "missing_input", "reason": reason},
            )
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "missing_input",
                "field": "audio_path|text_override",
                "reason": reason,
                "transcript": "",
                "language": "",
                "source": "",
                "execution": None,
                "duration_ms": ms,
            }

        try:
            transcript = self.voice.resolve_command(
                audio_path=audio_path.strip() or None,
                text_override=text_override.strip(),
            )
        except Exception as exc:
            ms = round((time.perf_counter() - t0) * 1000, 1)
            reason = f"Voice transcription failed: {exc}"
            self.audit.record(
                event_type="voice_command",
                tool="voice_command",
                session_id=session_id,
                verdict="transcription_failed",
                ok=False,
                duration_ms=ms,
                details={"reason": reason, "has_audio_path": bool(audio_path.strip())},
            )
            return {
                "ok": False,
                "status": "transcription_failed",
                "error_code": "transcription_failed",
                "reason": reason,
                "transcript": "",
                "language": "",
                "source": "",
                "execution": None,
                "duration_ms": ms,
            }

        if is_stop_phrase(transcript.text):
            stop_res = await self.tool_safety_emergency_stop()
            ms = round((time.perf_counter() - t0) * 1000, 1)
            self.audit.record(
                event_type="voice_command",
                tool="voice_command",
                session_id=session_id,
                verdict="voice_emergency_stop",
                ok=bool(stop_res.get("ok")),
                duration_ms=ms,
                details={"transcript": transcript.text, "source": transcript.source, "emergency_stop": True},
            )
            return {
                "ok": bool(stop_res.get("ok")),
                "status": "voice_emergency_stop",
                "emergency_stop": True,
                "transcript": transcript.text,
                "language": transcript.language,
                "source": transcript.source,
                "execution": stop_res,
                "duration_ms": ms,
            }

        goal_res = await self.tool_desktop_execute_goal(
            goal=transcript.text, session_id=session_id
        )
        ms = round((time.perf_counter() - t0) * 1000, 1)
        all_passed = bool(goal_res.get("all_passed"))
        verdict = "completed" if all_passed else str(goal_res.get("status") or "failed")
        self.audit.record(
            event_type="voice_command",
            tool="voice_command",
            session_id=session_id,
            verdict=verdict,
            ok=all_passed,
            duration_ms=ms,
            details={"transcript": transcript.text, "source": transcript.source},
        )
        return {
            "ok": all_passed,
            "status": verdict,
            "transcript": transcript.text,
            "language": transcript.language,
            "source": transcript.source,
            "execution": goal_res,
            "duration_ms": ms,
        }

    async def tool_safety_emergency_stop(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        ipc = await self.ensure_connected()
        ack = await ipc.trigger_emergency_stop()
        self._last_observed_estop = True
        self._emergency_stop_updated_at_ms = int(time.time() * 1000)
        await self._sync_hud_state()
        ms = round((time.perf_counter() - t0) * 1000, 2)
        self.audit.record(
            event_type="safety",
            tool="safety_emergency_stop",
            verdict="stopped",
            ok=ack.ok,
            duration_ms=ms,
            details={"message": ack.message},
        )
        return {
            "ok": ack.ok,
            "status": "stopped",
            "emergency_stop": True,
            "message": ack.message,
            "duration_ms": ms,
        }

    async def tool_safety_reset(self) -> dict[str, Any]:
        """Remote MCP callers are strictly forbidden from resetting EMERGENCY_STOP."""
        t0 = time.perf_counter()
        reason = (
            "Remote safety_reset is denied for security: EMERGENCY_STOP can only be reset "
            "by the local host user via local desktop HUD button, local desktop confirmation, "
            "or local operator console."
        )
        current_stop = self._current_emergency_stop()
        if current_stop is None:
            current_stop = False
        ms = round((time.perf_counter() - t0) * 1000, 2)
        self.audit.record(
            event_type="safety",
            tool="safety_reset",
            auth_tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            verdict="denied_remote_reset",
            ok=False,
            duration_ms=ms,
            details={"reason": reason, "emergency_stop": current_stop},
        )
        return {
            "ok": False,
            "denied": True,
            "status": "denied_remote_reset",
            "error_code": "remote_reset_forbidden",
            "verdict": "denied_remote_reset",
            "emergency_stop": current_stop,
            "message": reason,
            "duration_ms": ms,
        }

    async def local_safety_reset(
        self, *, require_confirm: bool = True, reason: str = ""
    ) -> dict[str, Any]:
        """Local-only host operator reset (NOT callable remotely by MCP AI clients)."""
        t0 = time.perf_counter()
        consent_diag: dict[str, Any] = {
            "dialog_shown": False,
            "windows_session_id": get_current_windows_session_id(),
        }
        if require_confirm:
            req = build_reset_consent_request(reason=reason)
            approval_id = f"apr-{uuid.uuid4().hex[:8]}"
            now_ms = int(time.time() * 1000)
            self._pending_approvals[approval_id] = {
                "approval_id": approval_id,
                "kind": "safety_reset",
                "client_name": "local-user",
                "started_at_ms": now_ms,
                "expires_at_ms": now_ms + req.timeout_sec * 1000,
            }
            await self._sync_hud_state()
            try:
                consent = await self.consent_handler(req)
            finally:
                self._pending_approvals.pop(approval_id, None)
                await self._sync_hud_state()

            consent_diag = {
                "dialog_shown": consent.dialog_shown,
                "windows_session_id": consent.windows_session_id,
                "consent_elapsed_ms": consent.elapsed_ms,
            }
            if not consent.approved:
                ms = round((time.perf_counter() - t0) * 1000, 1)
                self.audit.record(
                    event_type="safety",
                    tool="local_safety_reset",
                    verdict=f"local_reset_{consent.status}",
                    ok=False,
                    duration_ms=ms,
                    details={"reason": consent.reason, **consent_diag},
                )
                return {
                    "ok": False,
                    "status": consent.status,
                    "error_code": f"local_reset_{consent.status}",
                    "emergency_stop": self._current_emergency_stop() is not False,
                    "message": consent.reason,
                    "duration_ms": ms,
                    **consent_diag,
                }

        ipc = await self.ensure_connected()
        ack = await ipc.reset_emergency_stop()
        self._last_observed_estop = False
        self._emergency_stop_updated_at_ms = int(time.time() * 1000)
        await self._sync_hud_state()
        ms = round((time.perf_counter() - t0) * 1000, 1)
        self.audit.record(
            event_type="safety",
            tool="local_safety_reset",
            verdict="local_user_reset",
            ok=ack.ok,
            duration_ms=ms,
            details={"message": ack.message, "reason": reason, **consent_diag},
        )
        return {
            "ok": ack.ok,
            "status": "local_user_reset",
            "emergency_stop": False,
            "verdict": "local_user_reset",
            "message": ack.message,
            "duration_ms": ms,
            **consent_diag,
        }

    async def tool_audit_recent(self, *, limit: int = 20) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1 or limit > 200:
            ms = round((time.perf_counter() - t0) * 1000, 2)
            return {
                "ok": False,
                "status": "invalid_input",
                "error_code": "invalid_limit",
                "field": "limit",
                "allowed_range": [1, 200],
                "reason": f"limit must be an integer between 1 and 200, got {limit!r}",
                "log_path": str(self.audit.log_path),
                "count": 0,
                "entries": [],
                "duration_ms": ms,
            }
        entries = self.audit.recent(limit=limit)
        ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "ok": True,
            "status": "ok",
            "log_path": str(self.audit.log_path),
            "limit": limit,
            "count": len(entries),
            "entries": entries,
            "duration_ms": ms,
        }


def create_mcp_server(runtime: VeriPanePluginRuntime):
    """Builds the MCP server instance registering all 11 computer-use tools."""
    ServerCls = _load_mcp_server_class()

    @asynccontextmanager
    async def _lifespan(_server: Any):
        if runtime.enable_hud or runtime.core_live:
            await runtime.start_background_services()
        try:
            yield
        finally:
            await runtime.shutdown()

    try:
        mcp = ServerCls(
            "veripane",
            version=runtime.server_version,
            lifespan=_lifespan,
        )
    except TypeError:
        # Backward compatibility for mcp 1.x FastMCP
        mcp = ServerCls("veripane")

    @mcp.tool()
    async def session_open(
        client_name: Annotated[
            str,
            Field(
                description="Caller AI name displayed to the local user on the consent dialog.",
                json_schema_extra={"minLength": 1, "examples": ["tiandou", "codex"]},
            ),
        ],
        allowed_apps: Annotated[
            list[str],
            Field(
                description="Process names to authorize in this Tier-1 session (e.g. ['msedge.exe']).",
                json_schema_extra={"examples": [["msedge.exe"]]},
            ),
        ],
        allow_login: Annotated[
            bool,
            Field(description="Whether login flows are permitted during this session (default: false)."),
        ] = False,
        ttl_sec: Annotated[
            int,
            Field(
                description="Session lifetime in seconds (clamped to 30..3600, default: 600).",
                json_schema_extra={"minimum": 30, "maximum": 3600},
            ),
        ] = 600,
        note: Annotated[
            str,
            Field(description="Short purpose explanation shown to the local user."),
        ] = "",
        scope: Annotated[
            str,
            Field(
                description="Optional One-Time Authorization scope: 'all' (recommended), 'allowlist', or 'read_only' (local user picks final value in desktop dialog).",
                json_schema_extra={"enum": ["", "all", "allowlist", "read_only"]},
            ),
        ] = "",
        duration_mode: Annotated[
            str,
            Field(
                description="Optional One-Time Authorization lifetime: 'session' (until exit/revoke/2h idle) or '24h'.",
                json_schema_extra={"enum": ["", "session", "24h"]},
            ),
        ] = "",
    ):
        """Request One-Time Authorization (default mode) or a Tier-1 session (strict mode) via local user consent.

        Note: Always check inner `approved` / `ok` / `status` fields (protocol HTTP 200 can carry
        business-level `denied` or `timeout`). Remote callers can never self-approve or silently extend.
        """
        res = await runtime.tool_session_open(
            client_name=client_name,
            allowed_apps=allowed_apps,
            allow_login=allow_login,
            ttl_sec=ttl_sec,
            note=note,
            scope=scope,
            duration_mode=duration_mode,
        )
        return _as_tool_result(res)

    @mcp.tool()
    async def session_status(
        include_history: Annotated[
            bool,
            Field(description="Include masked historical (revoked/expired) sessions (default: false)."),
        ] = False,
    ):
        """Return live emergency_stop state, pending local approvals, active sessions, server_version, and policy."""
        return _as_tool_result(await runtime.tool_session_status(include_history=include_history))

    @mcp.tool()
    async def session_revoke(
        session_id: Annotated[
            str,
            Field(description="Active session_id to revoke immediately.", json_schema_extra={"examples": ["sess-a1b2c3d4e5f6"]}),
        ],
    ):
        """Immediately revoke an active Tier-1 authorization session."""
        return _as_tool_result(await runtime.tool_session_revoke(session_id=session_id))

    @mcp.tool()
    async def screen_observe(
        include_image: Annotated[
            bool,
            Field(description="Attach live JPEG screenshot as a single MCP ImageContent block (no duplication)."),
        ] = False,
        max_uia: Annotated[
            int,
            Field(
                description="Max foreground UIA elements to return (0..200; 0 skips UIA element listing).",
                json_schema_extra={"minimum": 0, "maximum": 200},
            ),
        ] = 80,
        require_fresh: Annotated[
            bool,
            Field(description="Wait for a newly captured frame after request time (default: true)."),
        ] = True,
        annotate_som: Annotated[
            bool,
            Field(
                description=(
                    "Overlay Set-of-Mark numbered bounding boxes (1, 2, 3...) onto the returned screenshot "
                    "and return `som_elements` so subsequent actions can click directly by `element_id`."
                )
            ),
        ] = False,
        include_ocr: Annotated[
            str,
            Field(
                description=(
                    "Offline Windows.Media.Ocr hybrid fallback for zero-UIA Canvas/Game/PDF apps: "
                    "'auto' (run when annotate_som=True and UIA interactive_count < 3), 'always', or 'never'."
                ),
                json_schema_extra={"enum": ["auto", "always", "never"]},
            ),
        ] = "auto",
        include_windows: Annotated[
            bool,
            Field(
                description=(
                    "Return structured inventory of visible & minimized desktop windows (`open_windows`) "
                    "plus connected monitors with taskbar-free `work_area` (`monitors`) and Tier-3 privacy redaction "
                    "for deterministic `focus_window` / `window_arrange` orchestration."
                )
            ),
        ] = False,
        monitor_index: Annotated[
            int | None,
            Field(
                description=(
                    "Optional 0-based target monitor index to capture (from `screen_observe(include_windows=True).monitors`). "
                    "Omit or pass null to capture the primary monitor via the live DXGI stream."
                ),
                json_schema_extra={"minimum": 0, "maximum": 16},
            ),
        ] = None,
    ):
        """Observe the live Windows screen (foreground window, UIA tree, optional Set-of-Mark, OCR, open windows & per-monitor capture)."""
        res = await runtime.tool_screen_observe(
            include_image=include_image,
            max_uia=max_uia,
            require_fresh=require_fresh,
            annotate_som=annotate_som,
            include_ocr=include_ocr,
            include_windows=include_windows,
            monitor_index=monitor_index,
        )
        img_b64 = res.pop("image_base64", None)
        mime_type = res.pop("mime_type", None)
        if include_image:
            res["image_attached"] = bool(img_b64)
            res["image_mime_type"] = mime_type or ""
            res["image_base64_bytes"] = len(img_b64) if img_b64 else 0
        return _as_tool_result(res, image_base64=img_b64, mime_type=mime_type)

    @mcp.tool()
    async def desktop_execute_goal(
        goal: Annotated[
            str,
            Field(
                description="Non-empty natural-language desktop instruction.",
                json_schema_extra={"minLength": 1, "examples": ["用计算器算 37+58 并读回结果"]},
            ),
        ],
        session_id: Annotated[str, Field(description="Optional Tier-1 session_id for guarded apps.")] = "",
        mode: Annotated[
            str,
            Field(
                description="Execution mode: 'control' executes actions, 'guide' is strictly read-only.",
                json_schema_extra={"enum": ["control", "guide"]},
            ),
        ] = "control",
        allow_fast_path: Annotated[bool, Field(description="Allow deterministic preset fast-paths.")] = True,
        allow_memory_replay: Annotated[bool, Field(description="Allow cached action memory hints.")] = True,
    ):
        """Execute a natural-language single-app or cross-app Windows desktop goal with verified readback."""
        res = await runtime.tool_desktop_execute_goal(
            goal=goal,
            session_id=session_id,
            mode=mode,
            allow_fast_path=allow_fast_path,
            allow_memory_replay=allow_memory_replay,
        )
        return _as_tool_result(res)

    @mcp.tool()
    async def desktop_perform_actions(
        actions: Annotated[
            list[dict[str, Any]],
            Field(
                description=(
                    "Non-empty list of normalized [0,1000] actions (launch_app/focus_window/window_arrange/close_window/clipboard_ops/file_dialog/read_table/context_menu/set_slider/select_tab/expand_tree/invoke_menu_bar/read_control_state/read_focused_control/read_text_selection/read_control_tree/read_active_dialog/read_caret_position/read_status_bar/read_pixel_color/read_progress_bar/read_tooltip/read_scroll_position/read_cursor_state/read_keyboard_state/read_system_metrics/read_active_menu/read_window_state/read_clipboard_meta/read_audio_state/read_tray_icons/read_network_state/read_process_list/read_disk_space/read_display_theme/read_system_locale/read_input_devices/read_screen_orientation/read_window_zorder/read_power_profile/read_virtual_desktop/read_notification_dnd/read_printer_status/read_accessibility_settings/read_display_hdr_and_nightlight/read_windows_services/read_os_and_hardware_profile/read_default_apps/read_media_and_camera_privacy/read_sleep_and_display_timeouts/read_gpu_and_graphics_adapters/read_security_and_defender_posture/read_windows_session_info/read_wireless_and_bluetooth_radios/read_font_and_cleartype_settings/read_taskbar_and_shell_settings/read_cpu_and_memory_load/read_startup_and_boot_performance/read_usb_and_storage_topology/read_display_dpi_and_scaling_profile/read_scheduled_maintenance_and_update_state/read_virtualization_and_sandbox_posture/read_display_color_and_icm_profile/read_windows_time_sync_and_clock_health/read_windows_clipboard_and_shell_history_policy/read_windows_filesystem_and_codepage_posture/fill_form/read_window_list/read_monitors/invoke_control/focus_control/set_value/scroll_control/select_list_item/scroll_until/click_text/hover_text/drag_text/set_toggle/select_option/type_into/wait_until/assert_screen/read_text/click/drag/type_text/hotkey/scroll/wait). "
                    "Supports 84 zero-coordinate semantic primitives (`launch_app`, `focus_window`, `window_arrange`, `close_window`, `clipboard_ops`, `file_dialog`, `read_table`, `context_menu`, `set_slider`, `select_tab`, `expand_tree`, `invoke_menu_bar`, `read_control_state`, `read_focused_control`, `read_text_selection`, `read_control_tree`, `read_active_dialog`, `read_caret_position`, `read_status_bar`, `read_pixel_color`, `read_progress_bar`, `read_tooltip`, `read_scroll_position`, `read_cursor_state`, `read_keyboard_state`, `read_system_metrics`, `read_active_menu`, `read_window_state`, `read_clipboard_meta`, `read_audio_state`, `read_tray_icons`, `read_network_state`, `read_process_list`, `read_disk_space`, `read_display_theme`, `read_system_locale`, `read_input_devices`, `read_screen_orientation`, `read_window_zorder`, `read_power_profile`, `read_virtual_desktop`, `read_notification_dnd`, `read_printer_status`, `read_accessibility_settings`, `read_display_hdr_and_nightlight`, `read_windows_services`, `read_os_and_hardware_profile`, `read_default_apps`, `read_media_and_camera_privacy`, `read_sleep_and_display_timeouts`, `read_gpu_and_graphics_adapters`, `read_security_and_defender_posture`, `read_windows_session_info`, `read_wireless_and_bluetooth_radios`, `read_font_and_cleartype_settings`, `read_taskbar_and_shell_settings`, `read_cpu_and_memory_load`, `read_startup_and_boot_performance`, `read_usb_and_storage_topology`, `read_display_dpi_and_scaling_profile`, `read_scheduled_maintenance_and_update_state`, `read_virtualization_and_sandbox_posture`, `read_display_color_and_icm_profile`, `read_windows_time_sync_and_clock_health`, `read_windows_clipboard_and_shell_history_policy`, `read_windows_filesystem_and_codepage_posture`, `fill_form`, `read_window_list`, `read_monitors`, `invoke_control`, `focus_control`, `set_value`, `scroll_control`, `select_list_item`, `scroll_until`, `click_text`, `hover_text`, `drag_text`, `set_toggle`, `select_option`, `type_into`, `wait_until`, `assert_screen`, `read_text` via hybrid COM UIA + Windows OCR) "
                    "plus SoM `element_id` clicks. Entire batch is pre-validated before step 1 executes."
                ),
                json_schema_extra={
                    "minItems": 1,
                    "items": _ACTION_ITEM_JSON_SCHEMA,
                    "examples": [[{"kind": "click", "x": 500, "y": 500, "button": "left", "clicks": 1}]],
                },
            ),
        ],
        session_id: Annotated[str, Field(description="Optional Tier-1 session_id for guarded apps.")] = "",
        target_text: Annotated[str, Field(description="Target button/control text for Tier-2/Tier-3 safety checks.")] = "",
        verify_after: Annotated[bool, Field(description="Run post-action visual/window verification on live clicks/drags.")] = True,
        expect: Annotated[
            dict[str, Any] | None,
            Field(
                description="Optional post-action verification constraints.",
                json_schema_extra=_EXPECT_JSON_SCHEMA,
            ),
        ] = None,
    ):
        """Execute a batch of normalized [0,1000] actions with 4-tier gating and post-action visual verification."""
        res = await runtime.tool_desktop_perform_actions(
            actions=actions,
            session_id=session_id,
            target_text=target_text,
            verify_after=verify_after,
            expect=expect,
        )
        return _as_tool_result(res)

    @mcp.tool()
    async def desktop_read_result(
        app: Annotated[
            str,
            Field(
                description="Target app process name (e.g. 'CalculatorApp.exe') or 'foreground'. Returns target_mismatch if foreground differs.",
                json_schema_extra={"examples": ["foreground", "CalculatorApp.exe"]},
            ),
        ] = "foreground",
    ):
        """Read back live UIA display values and visible text from the foreground Windows app (bound to target app)."""
        return _as_tool_result(await runtime.tool_desktop_read_result(app=app))

    @mcp.tool()
    async def voice_command(
        audio_path: Annotated[
            str,
            Field(description="Local audio file path for offline faster-whisper transcription (mutually optional with text_override)."),
        ] = "",
        text_override: Annotated[
            str,
            Field(description="Direct transcript string (provide either audio_path or non-empty text_override)."),
        ] = "",
        session_id: Annotated[str, Field(description="Optional Tier-1 session_id.")] = "",
    ):
        """Transcribe local audio via offline faster-whisper (or accept text_override) and execute desktop goal."""
        res = await runtime.tool_voice_command(
            audio_path=audio_path, text_override=text_override, session_id=session_id
        )
        return _as_tool_result(res)

    @mcp.tool()
    async def safety_emergency_stop():
        """Trigger immediate EMERGENCY_STOP halting all desktop input injection."""
        return _as_tool_result(await runtime.tool_safety_emergency_stop())

    @mcp.tool()
    async def safety_reset():
        """Remote reset is disabled for safety; returns structured rejection and writes an audit record."""
        return _as_tool_result(await runtime.tool_safety_reset())

    @mcp.tool()
    async def audit_recent(
        limit: Annotated[
            int,
            Field(
                description="Number of recent JSONL audit entries to return (1..200).",
                json_schema_extra={"minimum": 1, "maximum": 200},
            ),
        ] = 20,
    ):
        """Return recent JSONL audit log entries for external AI desktop operations."""
        return _as_tool_result(await runtime.tool_audit_recent(limit=limit))

    return mcp


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="veripane-mcp",
        description="MCP Computer-Use Plugin Server for external AI tools (Claude / Codex / Cursor / Antigravity)",
    )
    p.add_argument("--config", default=None, help="Optional Brain TOML config path")
    p.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP transport protocol (default: stdio)",
    )
    p.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host for HTTP/SSE transports (strictly loopback-only, default: 127.0.0.1)",
    )
    p.add_argument(
        "--http-port",
        type=int,
        default=18766,
        help="HTTP/SSE MCP server port (default: 18766)",
    )
    p.add_argument(
        "--live",
        action="store_true",
        help="Enable LIVE Win32 SendInput (default is safe DRY-RUN mode)",
    )
    p.add_argument(
        "--external-core",
        action="store_true",
        help="Connect to an already-running veripane-core/veripane-core-py instead of embedding core_py",
    )
    p.add_argument("--port", type=int, default=0, help="IPC port (0 = ephemeral when embedded)")
    p.add_argument("--no-hooks", action="store_true")
    p.add_argument("--no-overlay", action="store_true")
    p.add_argument(
        "--no-hud",
        action="store_true",
        help="Disable interactive local desktop reset HUD pill (enabled by default in --live mode)",
    )
    p.add_argument(
        "--strict-auth",
        action="store_true",
        help="Enable legacy 4-tier per-app/per-action strict authorization mode (default: off -> One-Time Auth mode)",
    )
    p.add_argument(
        "--no-auto-prompt",
        action="store_true",
        help="Disable automatic local One-Time Auth popup on first command in --live mode",
    )
    p.add_argument("--audit-log", default=None, help="Override JSONL audit log path")
    p.add_argument("--memory-file", default=None, help="Override action memory JSON path")
    return p


def main(argv: list[str] | None = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    args = build_parser().parse_args(argv)
    # CRITICAL for MCP stdio transport: all logs MUST go to stderr so stdout stays pure JSON-RPC!
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.transport in ("streamable-http", "sse"):
        if args.host not in ("127.0.0.1", "localhost", "::1"):
            raise SystemExit(
                f"Refusing non-loopback bind host {args.host!r}; only 127.0.0.1 / localhost / ::1 is allowed."
            )

    cfg = BrainConfig.load(args.config)
    if args.port:
        cfg.ipc.port = args.port
    elif not args.external_core:
        cfg.ipc.port = 0  # Ephemeral loopback port for embedded core_py
    if args.live:
        cfg.agent.dry_run = False
    if args.strict_auth:
        cfg.safety.strict_mode = True
    if args.live and not cfg.safety.strict_mode and not args.no_auto_prompt:
        cfg.safety.auto_prompt_one_time_auth = True
    runtime = VeriPanePluginRuntime(
        config=cfg,
        embedded_core=not args.external_core,
        core_live=args.live,
        enable_hooks=not args.no_hooks,
        enable_overlay=not args.no_overlay,
        enable_hud=bool(args.live and not args.no_hud),
        audit_log_path=args.audit_log,
        memory_path=args.memory_file,
    )
    mcp = create_mcp_server(runtime)
    if args.transport in ("streamable-http", "sse"):
        logger.info(
            "Starting MCP server (%s, version=%s) on http://%s:%d/mcp (live=%s, hud=%s)",
            args.transport,
            runtime.server_version,
            args.host,
            args.http_port,
            args.live,
            runtime.enable_hud,
        )
        try:
            mcp.run(transport=args.transport, host=args.host, port=args.http_port)
        except TypeError:
            if hasattr(mcp, "settings"):
                mcp.settings.host = args.host
                mcp.settings.port = args.http_port
            mcp.run(transport=args.transport)
    else:
        mcp.run(transport=args.transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
