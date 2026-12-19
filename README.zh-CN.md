<div align="center">

<img src="assets/veripane-banner.svg" alt="VeriPane for Windows" width="840">

# VeriPane for Windows

**面向 Windows 10/11 的可验证开源控屏 MCP 插件与桌面智能体**（原名 Skydive）。  
**9.2 ms DXGI 截屏 · 3.9 ms SendInput 点击 · 0.92 s 热态三件套端到端（最快 0.69 s）· 128 ms 计算器 UIA 闭环 · 离线双极性 Windows OCR（33.6 ms）· 原生兼容智能应用控制。**

<p>
  <a href="README.md">English</a> | <strong>简体中文</strong>
</p>

<p>
  <a href="#快速开始一键接入-mcp">一键接入 MCP</a> ·
  <a href="#实测性能基准">性能基准</a> ·
  <a href="#任意软件定位与画图防漏填">任意软件实测</a> ·
  <a href="#任意模型接入byom">任意模型</a> ·
  <a href="#四级安全架构与隐私边界">安全架构</a> ·
  <a href="#免安装打包与智能应用控制">打包方案</a> ·
  <a href="#常见问题-faq">FAQ</a>
</p>

<p>
  <img alt="Platform: Windows 10/11" src="https://img.shields.io/badge/Windows-10%2F11%20x64-0078D6?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-111827?style=flat-square">
  <img alt="Capture: 9.2ms DXGI" src="https://img.shields.io/badge/DXGI%20截屏-9.2%20ms-0284C7?style=flat-square">
  <img alt="Stability: 20/20" src="https://img.shields.io/badge/三件套连跑-20%2F20%20(2.52s)-059669?style=flat-square">
  <img alt="MCP: 11 Tools" src="https://img.shields.io/badge/MCP-stdio%20%2B%20HTTP%20(11%20工具)-6D28D9?style=flat-square">
</p>

<img src="assets/veripane-demo.gif" alt="VeriPane 演示：UIA 矩形绘制、动作前防漏填校验、封闭区域精确填充与 4.1ms 硬件急停" width="680">

<sub>演示流程：UIA 原生矩形绘制 → 动作前连通域防漏填拦截 → 封闭图形内部精确填充 → 4.1 ms 硬件级急停与本机悬浮复位条（通过 <code>WDA_EXCLUDEFROMCAPTURE</code> 彻底排除出截屏画面）。</sub>

</div>

---

## 为什么做 VeriPane for Windows？

市面上很多桌面控屏 Agent 要么仅支持 macOS 且订阅高昂，要么靠慢速轮询盲点坐标、不核对动作后果，或者在开启 **Windows 11 智能应用控制（Smart App Control）** 的电脑上直接被拦截报错。

**VeriPane for Windows** 专为外部编码智能体（**Claude Code / Codex / Cursor / Antigravity / 甜豆**）与本机桌面自动化打造：

- **突破 10ms 的 Windows 底层引擎**：纯 `ctypes` 直调 DirectX 11 **DXGI Desktop Duplication**（`d3d11.dll` + `dxgi.dll`）配合单次 2D `uint32` 采样（3440×1440 带鱼屏严格 100% 脏帧截屏+JPEG 降至 **9.23–9.70 ms p50**，缩放 **提速 1.70×**）、**3.98 ms** `SendInput` 点击、**0.54 ms** 窗口检索（**提速 1.94×**）、**13.65 ms/步**（~73 步/秒）完整本地控制环；同时保留 `core/` 目录 ~1.2 MB 原生 Rust 引擎（GitHub Actions `windows-latest` CI 验证）与覆盖全链路 11 项指标的 **`veripane bench --json`** v2 基准套件。
- **SAC 免疫离线语音 + 任意自然语言规划（重采样提速 `4.63×` · 喊停预筛提速 `5.13×`）**：纯 `numpy` + `onnxruntime` 运行 **SenseVoiceSmall int8 ONNX** 离线语音识别（单句 **41–197 ms**，无未签名 `ctranslate2`；O(N) 均匀网格 `resample_linear` 提速 **4.63×**、零索引位等价 `_fbank80`+`_lfr` 提速 **1.17×**、精确 C 预筛 `is_stop_phrase` 提速 **5.13×**），配合通用自然语言与中文口语算术规划器（25 种口语/省略/倒装/填充词说法实测 **25/25 = 100.0%**）、离线语音三件套端到端 **2.94–4.21 秒**、执行中喊停 **42.5–45.2 ms** 触发急停。
- **87 大零坐标语义操控矩阵 — 亚毫秒 Windows TPM 2.0、UEFI 安全启动、VBS/HVCI 与 BitLocker/FVE 加密态势哨兵（`read_windows_device_encryption_and_tpm_posture`，`0.91–2.10 ms` / 原生 `0.14 ms`，`tbs.dll` `Tbsi_GetDeviceInfo` + 免提权 HKLM `winreg`，零 BitLocker 恢复密钥/EK/卷 GUID/序列号 PII）、零解码 Windows WinINet/WinHTTP 代理、Schannel TLS 1.2/1.3 与 FIPS 态势哨兵（`read_windows_tls_and_proxy_posture`，`1.68–4.76 ms` / 原生 `0.86 ms`，`winhttp.dll` `c_void_p` 零解码 + `GlobalFree` + `winreg`，绝不读取代理主机/IP/端口/PAC 地址/域绕过 PII）、亚毫秒 Windows DWM 合成帧率、HAGS 硬件 GPU 调度、MPO 与捕获健康哨兵（`read_windows_graphics_capture_and_dwm_composition`，`0.85–3.18 ms` / 原生 `0.14 ms`，`dwmapi.dll` `DwmGetCompositionTimingInfo` + `user32.dll` + `winreg`，零窗口/进程/LUID/序列号 PII）、亚毫秒 Windows 文件系统、ANSI/OEM 代码页、长路径与 PowerShell 策略哨兵（`read_windows_filesystem_and_codepage_posture`，`0.91–1.68 ms` / 原生 `0.14 ms`，`kernel32.dll` `GetACP`/`GetOEMCP` + 免提权 `winreg`，零 PATH/环境变量/GUID/用户名 PII）、亚毫秒 Windows 剪贴板历史、云同步、活动历史与 Recall DLP 隐私策略哨兵（`read_windows_clipboard_and_shell_history_policy`，`0.91–1.58 ms` / 原生 `0.19 ms`，免提权 HKCU/HKLM `winreg`，绝不打开剪贴板且零剪贴板内容/MRU/账号/路径 PII）、Windows 时间同步与时钟健康哨兵（`read_windows_time_sync_and_clock_health`，`1.06–1.95 ms` / 原生 `0.24 ms`，`kernel32.dll` + `advapi32.dll` + HKLM `winreg`，零 NTP 服务器主机名/IP/域 PII）、显示色深、ICM 色彩配置文件与 Windows 色彩滤镜哨兵（`read_display_color_and_icm_profile`，`1.22–3.04 ms` / 原生 `0.30 ms`，`user32.dll` + `gdi32.dll` + HKCU `winreg`，零配置文件路径/EDID/序列号 PII）、亚毫秒虚拟化、VBS/HVCI、Hyper-V、沙箱与 WSL 态势哨兵（`read_virtualization_and_sandbox_posture`，`0.91–1.67 ms` / 原生 `0.16 ms`，`kernel32.dll` `IsProcessorFeaturePresent` + HKLM `winreg`，零 BIOS 序列号/VM UUID/MAC/发行版路径 PII）、亚毫秒 Windows 更新活跃时间、待重启标志与防强制重启安全哨兵（`read_scheduled_maintenance_and_update_state`，`0.84–1.44 ms` / 原生 `0.094 ms`，免提权 HKLM `winreg`，零 WSUS/KB/路径/用户名 PII）、亚毫秒每屏 DPI、缩放比例、混合 DPI 与感知上下文哨兵（`read_display_dpi_and_scaling_profile`，`0.71–1.47 ms` / 原生 `0.018 ms`，`user32.dll` + `shcore.dll`，零 EDID/序列号/显示器名 PII）、亚毫秒存储总线、NVMe/SSD/HDD 与 USB 卷拓扑哨兵（`read_usb_and_storage_topology`，`0.93–1.56 ms` / 原生 `0.14 ms`，免提权 `kernel32.dll` `IOCTL_STORAGE_QUERY_PROPERTY`，零卷标/序列号/型号/UNC 路径 PII）、亚毫秒启动模式、UEFI/安全启动、快速启动、睡眠唤醒与运行时长哨兵（`read_startup_and_boot_performance`，`0.98–1.91 ms` / 原生 `0.24 ms`，`kernel32.dll` + `user32.dll` + `powrprof.dll` + `winreg`，零启动项/RunOnce/路径 PII）、亚毫秒热态聚合 CPU、内存、提交负荷与内核池压力哨兵（`read_cpu_and_memory_load`，热态 `0.85 ms` / 原生 `0.044 ms`，`kernel32.dll` `GetSystemTimes` + `GlobalMemoryStatusEx` + `K32GetPerformanceInfo`，零进程名/命令行/路径 PII）、亚 2ms 任务栏几何、对齐与资源管理器 Shell 哨兵（`read_taskbar_and_shell_settings`，`1.12–2.19 ms`，原生 `0.38 ms`，`shell32.dll` `SHAppBarMessage` + `winreg`，零固定应用/最近文件 PII）、亚毫秒字体平滑、ClearType 与系统 UI 字号哨兵（`read_font_and_cleartype_settings`，`0.71–1.77 ms`，原生 `0.029 ms`，`user32.dll` + `gdi32.dll`，零字体名/路径 PII）、亚毫秒飞行模式、Wi-Fi 与蓝牙无线电哨兵（`read_wireless_and_bluetooth_radios`，`1.01–4.70 ms`，原生 `0.12 ms`，`wlanapi.dll` + `bthprops.cpl` + `winreg`，零 SSID/BSSID/MAC/设备名 PII）、Windows 会话、控制台/RDP 与锁屏态哨兵（`read_windows_session_info`，`2.88–6.16 ms`，原生 `1.54 ms`，`wtsapi32.dll` + `kernel32.dll`，零用户名/域名/IP/站名 PII）、亚毫秒 Windows 安全态势、UAC、UIPI、防火墙、Defender 与智能应用控制哨兵（`read_security_and_defender_posture`，`0.88–1.75 ms`，原生 `0.15 ms`，`winreg` + `advapi32.dll`，零 SID/规则/排除路径 PII）、DXGI 显卡、显存 VRAM、WARP 软渲染检测与捕获就绪哨兵（`read_gpu_and_graphics_adapters`，`1.21–2.41 ms`，原生热态 `0.41 ms`，`dxgi.dll` `IDXGIFactory1`，零 LUID/PCI-ID/驱动路径 PII）、屏幕息屏、睡眠、休眠与屏保超时哨兵（`read_sleep_and_display_timeouts`，`2.34–3.34 ms`，原生 `1.35 ms`，`powrprof.dll` + `kernel32.dll` + `user32.dll`，零 GUID/序列号 PII）、亚毫秒摄像头、麦克风与定位隐私及占用哨兵（`read_media_and_camera_privacy`，`1.24–2.07 ms`，原生 `0.40 ms`，纯标准库 `winreg`，绝不点亮摄像头且零应用名/路径 PII）、精选标准协议与扩展名默认应用哨兵（`read_default_apps`，`3.70–30.27 ms`，`shlwapi.dll` `AssocQueryStringW`，零路径/用户目录 PII）、亚毫秒 Windows 真实内核版本、智能应用控制、待重启与硬件轮廓哨兵（`read_os_and_hardware_profile`，`0.72–1.58 ms`，`ntdll.dll` `RtlGetVersion` + `kernel32.dll` + `winreg`，零 PII）、精选 14 项 Windows 核心桌面服务白名单哨兵（`read_windows_services`，`1.05–2.93 ms`，`advapi32.dll` SCM，零第三方服务/路径/账号 PII）、亚毫秒显示器 HDR、广色域、SDR 白电平与夜间模式哨兵（`read_display_hdr_and_nightlight`，`0.79–1.43 ms`，`user32.dll` DisplayConfig + `winreg`，零 PII）、亚毫秒辅助功能、键盘辅助与独立文本缩放哨兵（`read_accessibility_settings`，`0.83–1.53 ms`，`user32.dll` + `winreg`，零 PII）、零 UNC/IP 打印机与队列状态哨兵（`read_printer_status`，`10.63–16.99 ms`，`winspool.drv`，自动脱敏 UNC/IP 且绝不读取作业文档标题）、亚毫秒专注助手、勿扰与全屏演示状态哨兵（`read_notification_dnd`，`0.86–1.68 ms`，`shell32.dll` + `ntdll.dll` WNF，绝不读取通知正文/应用内容）、零 GUID 虚拟桌面拓扑与窗口归属哨兵（`read_virtual_desktop`，`10.31–14.50 ms`，COM `IVirtualDesktopManager` + `winreg`，绝不暴露原始 GUID 或自定义桌面名）、亚毫秒电源计划、交直流/省电模式、平台形态与运行时长哨兵（`read_power_profile`，`0.91–1.59 ms`，零 GUID/序列号暴露）、~1ms 真实窗口 Z 序栈、精确遮挡比与坐标归属哨兵（`read_window_zorder`，`1.32–2.60 ms`，二维矩形并集精确遮挡 + Tier-3 标题自动脱敏）、亚毫秒多屏刷新率、屏幕旋转方向与远程桌面哨兵（`read_screen_orientation`，`0.75–1.43 ms`，零 EDID/序列号暴露）、亚毫秒输入硬件与鼠标左右键互换哨兵（`read_input_devices`，`0.75–1.60 ms`，零 VID/PID/序列号暴露）、亚毫秒界面语言、区域格式与时区哨兵（`read_system_locale`，`0.75–1.51 ms`，零 PII 暴露）、亚毫秒浅深色主题、高对比度与任务栏哨兵（`read_display_theme`，`0.86–1.52 ms`，绝不泄露壁纸/账号路径）、亚毫秒磁盘容量与空闲配额哨兵（`read_disk_space`，`0.76–1.37 ms`，绝不泄露卷标/序列号/UNC 路径）、零命令行进程与内存哨兵（`read_process_list`，`7.40–7.50 ms`，绝不泄露启动参数/文件路径）、零发包网络与网卡状态哨兵（`read_network_state`，`2.33–13.17 ms`，绝不泄露 IP/代理地址）、任务栏与系统托盘图标零截屏哨兵（`read_tray_icons`，`27.30–41.81 ms`）、Core Audio 扬声器/麦克风音量、静音与实时播放电平哨兵（`read_audio_state`，`3.57–7.50 ms`）、~1ms 零原文剪贴板元数据哨兵（`read_clipboard_meta`，`1.88–1.89 ms`，绝不读出剪贴板明文）、~1ms 窗口假死、UIPI 提权与 DWM 精确边界哨兵（`read_window_state`，`1.20–2.44 ms`）、不关菜单活动弹窗直读（`read_active_menu`，`15.40–22.43 ms`）、亚毫秒系统状态、空闲时长、锁屏、电源与内存哨兵（`read_system_metrics`，`0.96–1.25 ms`）、1ms 级键盘布局、锁定键、修饰键与跨进程输入法 IME 直测（`read_keyboard_state`，`1.08–1.21 ms`）、1ms 级光标形态与忙态转圈直测（`read_cursor_state`，`1.07–1.43 ms`）、滚动条位置与视口占比直读（`read_scroll_position`，`24.85–25.87 ms`）、悬浮提示直读（`read_tooltip`，`12.24–12.98 ms`）、进度条与跑马灯直读（`read_progress_bar`，`19.53–20.89 ms`）、像素与区域取色断言（`read_pixel_color`，`10.18–45.85 ms`）、底部状态栏直读（`read_status_bar`，`15.38–17.17 ms`）、亚 3ms 光标与编辑态直测（`read_caret_position`，`2.63–2.99 ms`）、模态弹窗与 WindowPattern 探测（`read_active_dialog`，`12.34–13.02 ms`）、嵌套 DOM 式层级控件树（`read_control_tree`，`30.87–32.73 ms`）、`3.10–3.65 ms` 零剪贴板选中/整文直读（`read_text_selection`）、零光标 COM UIA 五件套（`select_list_item` + `scroll_control` + `set_value` + `focus_control` + `invoke_control`）、`4.37–5.15 ms` 只读态焦点直查（`read_focused_control`）、多屏与 DPI 几何盘点（`read_monitors` + `veripane inspect`）、多屏窗口盘点（`read_window_list` + `veripane windows`，真机 `0.33 ms/次`）、原子表单填充（`fill_form`）、控件多模式直读（`read_control_state`）、提速 12.8×–13.3× 菜单栏调用（`invoke_menu_bar`）、树形导航（`expand_tree`）、多标签切换（`select_tab`）、滑杆精设（`set_slider`）、右键菜单（`context_menu`）、结构化表格（`read_table`，`_finalize_table` 提速 `1.82×–1.86×`）、文件对话框（`file_dialog`，提速 3.63×）、离线剧本预检（`veripane validate`）、提速 9.09× 语义录制器（`veripane record`）与 `veripane run --var` + `veripane audit-replay`（`launch_app` / `focus_window` / `window_arrange` / `close_window` / `clipboard_ops` / `file_dialog` / `read_table` / `context_menu` / `set_slider` / `select_tab` / `expand_tree` / `invoke_menu_bar` / `read_control_state` / `read_focused_control` / `read_text_selection` / `read_control_tree` / `read_active_dialog` / `read_caret_position` / `read_status_bar` / `read_pixel_color` / `read_progress_bar` / `read_tooltip` / `read_scroll_position` / `read_cursor_state` / `read_keyboard_state` / `read_system_metrics` / `read_active_menu` / `read_window_state` / `read_clipboard_meta` / `read_audio_state` / `read_tray_icons` / `read_network_state` / `read_process_list` / `read_disk_space` / `read_display_theme` / `read_system_locale` / `read_input_devices` / `read_screen_orientation` / `read_window_zorder` / `read_power_profile` / `read_virtual_desktop` / `read_notification_dnd` / `read_printer_status` / `read_accessibility_settings` / `read_display_hdr_and_nightlight` / `read_windows_services` / `read_os_and_hardware_profile` / `read_default_apps` / `read_media_and_camera_privacy` / `read_sleep_and_display_timeouts` / `read_gpu_and_graphics_adapters` / `read_security_and_defender_posture` / `read_windows_session_info` / `read_wireless_and_bluetooth_radios` / `read_font_and_cleartype_settings` / `read_taskbar_and_shell_settings` / `read_cpu_and_memory_load` / `read_startup_and_boot_performance` / `read_usb_and_storage_topology` / `read_display_dpi_and_scaling_profile` / `read_scheduled_maintenance_and_update_state` / `read_virtualization_and_sandbox_posture` / `read_display_color_and_icm_profile` / `read_windows_time_sync_and_clock_health` / `read_windows_clipboard_and_shell_history_policy` / `read_windows_filesystem_and_codepage_posture` / `read_windows_graphics_capture_and_dwm_composition` / `read_windows_tls_and_proxy_posture` / `read_windows_device_encryption_and_tpm_posture` / `fill_form` / `read_window_list` / `read_monitors` / `invoke_control` / `focus_control` / `set_value` / `scroll_control` / `select_list_item` / `scroll_until` / `click_text` / `hover_text` / `drag_text` / `set_toggle` / `select_option` / `type_into` / `wait_until` / `assert_screen` / `read_text`）**：`0.91–2.10 ms`（原生 `0.14 ms`）纯预绑定微软签名 `tbs.dll`（`Tbsi_GetDeviceInfo`）+ 免提权 HKLM `winreg` 只读直查本机 TPM 2.0/1.2 硬件芯片存在性与接口类型、UEFI 安全启动、VBS/HVCI 内存完整性、Credential Guard、内核 DMA 防护、BitLocker/FVE 与 Windows Hello 策略及 `hardware_root_of_trust_ready` 硬件信任根就绪度，**全程免管理员提权且绝不读取任何 BitLocker 恢复密钥、TPM EK 证书、卷 GUID、硬件序列号或用户名 PII**（`read_windows_device_encryption_and_tpm_posture`），`1.68–4.76 ms`（原生 `0.86 ms`）纯预绑定微软签名 `winhttp.dll`（`c_void_p` 零解码指针 + 即时 `GlobalFree`）+ 免提权 `winreg` 只读直查 WinINet/WinHTTP 代理模式、PAC 自动脚本与绕过表存在性、Schannel TLS 1.2/1.3 与遗留 TLS 1.0 策略、FIPS 算法模式、HTTP/2 TLS 及 `direct_internet_no_proxy`/`modern_tls_ready`，**全程从不将任何代理主机名、IP、端口、PAC URL 或绕过域名解码入 Python 内存**（`read_windows_tls_and_proxy_posture`），`0.85–3.18 ms`（原生 `0.14 ms`）纯预绑定微软签名 `dwmapi.dll`（`DwmIsCompositionEnabled`/`DwmGetCompositionTimingInfo`）+ `user32.dll` + 免提权 `winreg` 只读直查 DWM 合成开关、精确刷新与合成帧率（Hz）、帧间隔（ms）、丢帧/错帧/迟帧计数、硬件加速 GPU 调度（HAGS）、MPO 策略、GameDVR/GameMode 及 `wgc_and_dxgi_compositor_healthy` 捕获健康度，**严禁暴露窗口标题、进程名、GPU LUID、序列号或用户名 PII**（`read_windows_graphics_capture_and_dwm_composition`），`0.91–1.68 ms`（原生 `0.14 ms`）纯微软签名 `kernel32.dll`（`GetACP`/`GetOEMCP`）+ 免提权 `winreg` 只读直查系统 ANSI/OEM 代码页（如 GBK 936 vs UTF-8 65001）、Win32 长路径开关（`LongPathsEnabled`）、NTFS 8.3 短名与访问时间策略、L2L/L2R/R2L/R2R 符号链接安全矩阵、开发者模式、有效 PowerShell 执行策略与默认终端委托模式，**严禁暴露 PATH、环境变量、路径、原始 GUID 或用户名 PII**（`read_windows_filesystem_and_codepage_posture`），`0.91–1.58 ms`（原生 `0.19 ms`）纯免提权 HKCU/HKLM `winreg` 只读直查 Windows 剪贴板历史、跨设备云剪贴板同步与自动上传、活动历史时间线策略、Windows Recall / AI 数据分析禁用策略、资源管理器最近文档/程序追踪、`cbdhsvc` 启动类型以及 `clipboard_cloud_isolated`/`clipboard_local_ephemeral` DLP 隔离判定，**绝不打开剪贴板且严禁读取任何剪贴板条目、最近文件 MRU、账号 ID、路径或用户名 PII**（`read_windows_clipboard_and_shell_history_policy`），`1.06–1.95 ms`（原生 `0.24 ms`）纯微软签名 `kernel32.dll` + `advapi32.dll` + 免提权 HKLM `winreg` 只读直查 `W32Time` 时间服务与 NTP/NT5DS 同步模式、时钟步进与漂移 ppm（`GetSystemTimeAdjustment`）、自动夏令时、RTC UTC 模式、有符号 UTC 偏移与 `clock_healthy` 评估，**严禁读取 NTP 服务器主机名、IP 地址、域控或用户名 PII**（`read_windows_time_sync_and_clock_health`），`1.22–3.04 ms`（原生 `0.30 ms`）纯微软签名 `user32.dll` + `gdi32.dll` + HKCU `winreg` 只读直查桌面色深（`BITSPIXEL`/`COLORRES`）、ICM 色彩配置挂载与非 sRGB 标识、Windows 色彩滤镜（灰度/反色/红绿色盲/蓝黄色盲）、放大镜反色、WCAG 窗口对比度与 `pixel_colors_untransformed` 像素色彩一致性，**严禁暴露配置文件路径、文件名、EDID 或序列号 PII**（`read_display_color_and_icm_profile`），`0.91–1.67 ms`（原生 `0.16 ms`）纯微软签名 `kernel32.dll` + 免提权 HKLM `winreg` 只读直查 CPU 硬件虚拟化与 SLAT/DEP、VBS 与 HVCI 内存完整性、Hyper-V/Host Compute Service（Windows 沙箱）/WSL 就绪态及脱敏物理机/虚拟机分类，**严禁返回原始 BIOS 厂商型号、VM UUID、硬件序列号、MAC 地址或发行版/用户名路径 PII**（`read_virtualization_and_sandbox_posture`），`0.84–1.44 ms`（原生 `0.094 ms`）免提权 HKLM `winreg` 只读直查 Windows Update 活跃时间（Active Hours）、当前是否处于防重启窗口与剩余安全小时数、更新暂停态、WU/CBS/待重命名待重启标志、自动重启组策略及 `safe_from_imminent_update_reboot` 长跑免中断评估，**严禁读取 WSUS 地址、KB 补丁清单、重命名路径或用户名 PII**（`read_scheduled_maintenance_and_update_state`），`0.71–1.47 ms`（原生 `0.018 ms`）纯微软签名 `user32.dll` + `shcore.dll` 只读直查每台显示器的有效 DPI、面板原生物理 PPI、精确缩放比例（`100%/125%/150%/200%`）、小数/混合 DPI 多屏标志、虚拟桌面边界及当前进程 `Per-Monitor DPI Aware v2` 实效态，**严禁查询 EDID、序列号或显示器名称 PII**（`read_display_dpi_and_scaling_profile`），`0.93–1.56 ms`（原生 `0.14 ms`）纯微软签名免提权 `kernel32.dll`（`IOCTL_STORAGE_QUERY_PROPERTY`）只读直查全机逻辑卷类型、文件系统（`NTFS`/`FAT32`/`exFAT`/`ReFS`）、只读挂载态、SSD 与 HDD 寻道特征识别及存储总线类型（`nvme`/`sata`/`usb`/`virtual`），**严禁查询或解码任何卷标、硬盘序列号、厂商型号或 UNC 路径 PII**（`read_usb_and_storage_topology`），`0.98–1.91 ms`（原生 `0.24 ms`）纯微软签名 `kernel32.dll` + `user32.dll` + `powrprof.dll` + `winreg` 只读直查启动模式（`normal`/`safe_mode`/`safe_mode_with_network`）、UEFI/BIOS 固件与安全启动状态、真实运行时长与睡眠/活跃时长、快速启动（`HiberbootEnabled`）、休眠/现代待机能力与上次唤醒时间，**绝不枚举任何启动项、RunOnce、计划任务、路径或用户名 PII**（`read_startup_and_boot_performance`），热态 `0.85 ms`（原生 `0.044 ms`）纯微软签名 `kernel32.dll`（`GetSystemTimes` + `GlobalMemoryStatusEx` + `K32GetPerformanceInfo`）只读直查全机 CPU 占用率、物理内存负荷与可用 GiB、提交内存电荷、内核分页/非分页池、句柄/进程/线程总数与 `pressure_level` 负载分级，**绝不读取任何进程名、命令行、文件路径或用户名 PII**（`read_cpu_and_memory_load`），`1.12–2.19 ms`（原生 `0.38 ms`）纯微软签名 `shell32.dll`（`SHAppBarMessage`）+ `user32.dll` + `winreg` 只读直查任务栏停靠边、像素与 `[0, 1000]` 归一化矩形、自动隐藏、Windows 11 居中/居左对齐、搜索栏形态以及资源管理器扩展名与隐藏文件显示开关，**绝不读取固定应用列表、最近文件、跳转列表或用户名 PII**（`read_taskbar_and_shell_settings`），`0.71–1.77 ms`（原生 `0.029 ms`）纯微软签名 `user32.dll` + `gdi32.dll` 只读直查 Windows 字体平滑、ClearType 子像素渲染、对比度伽马、RGB/BGR 像素排列、系统 DPI 缩放、消息/菜单/标题栏字号（pt）及 `ocr_text_rendering_quality` OCR 文本清晰度评估，**绝不枚举用户已安装字体列表、字体家族名或字体路径 PII**（`read_font_and_cleartype_settings`），`1.01–4.70 ms`（原生 `0.12 ms`）纯微软签名 `wlanapi.dll` + `bthprops.cpl` + `winreg` 只读直查 Windows 飞行模式、Wi-Fi 服务/网卡/软硬件射频开关及本机蓝牙无线电接入/可连接/可发现状态，**绝不读取 Wi-Fi SSID/BSSID、MAC 地址、网卡 GUID 或蓝牙设备名 PII**（`read_wireless_and_bluetooth_radios`），`2.88–6.16 ms`（原生 `1.54 ms`）纯微软签名 `wtsapi32.dll` + `kernel32.dll` 只读直查 Windows 会话 ID、物理控制台/RDP 协议类型、连接态、跨架构 `WTSSessionInfoEx` 锁屏标志（`session_locked`）、活跃/断开会话计数与 `interactive_desktop_ready` 交互桌面就绪态，**绝不读取用户名、域名、客户端主机名、IP 地址或站路径 PII**（`read_windows_session_info`），`0.88–1.75 ms`（原生 `0.15 ms`）纯微软签名 `winreg` + `advapi32.dll` 只读直查 Windows UAC 与安全桌面弹窗策略、当前进程 UIPI 提权隔离态、域/专用/公用三档防火墙、Defender 实时保护与防篡改、Smart App Control 状态（`enforced`/`evaluation`/`off`）、RDP 服务暴露态与开发者模式，**严禁读取用户名、SID、防火墙规则、排除路径或威胁名 PII**（`read_security_and_defender_posture`），`1.21–2.41 ms`（原生热态 `0.41 ms`）纯微软签名 `dxgi.dll`（带 `IsCurrent()` 自刷新 TLS `IDXGIFactory1`）只读直查本机硬件 GPU 与 Microsoft Basic Render Driver（WARP 软渲染回退）数量、主显卡名称与厂商分类、独显/共享显存 GiB、挂载显示器输出数及 `dxgi_capture_ready` 硬件捕获就绪态，**绝不暴露 LUID、PCI DeviceId/SubSysId、序列号或驱动路径 PII**（`read_gpu_and_graphics_adapters`），`2.34–3.34 ms`（原生 `1.35 ms`）纯微软签名 `powrprof.dll` + `kernel32.dll` + `user32.dll` 只读直查当前电源方案交/直流屏幕息屏（`VIDEOIDLE`）、系统睡眠（`STANDBYIDLE`）、休眠（`HIBERNATEIDLE`）、唤醒定时器、合盖动作与屏保锁屏状态及 `safe_for_unattended_run` 长跑安全判定，**零原始方案 GUID、自定义方案名或序列号 PII**（`read_sleep_and_display_timeouts`），`1.24–2.07 ms`（原生 `0.40 ms`）纯标准库 `winreg` 直读 `CapabilityAccessManager\ConsentStore` 查询摄像头（`webcam`）、麦克风（`microphone`）与定位（`location`）的系统隐私策略（`allow`/`deny`）及实时 `*_in_use` / `in_active_call_or_recording` 占用状态，**全程不访问硬件驱动（绝不点亮摄像头指示灯）且绝不暴露任何应用名、路径或时间戳 PII**（`read_media_and_camera_privacy`），`3.70–30.27 ms` 纯微软签名 `shlwapi.dll`（`AssocQueryStringW`）只读直查 13 项精选标准桌面协议与扩展名白名单（`http`/`https`/`mailto`/`.txt`/`.pdf`/`.html`/`.png`/`.jpg`/`.csv`/`.json`/`.xlsx`/`.docx`/`.zip`）的默认应用友好名、脱敏 ProgID 与未关联弹窗标志，绝不暴露完整可执行路径或用户目录（`read_default_apps`），`0.72–1.58 ms` 纯微软签名 `ntdll.dll`（`RtlGetVersion`）+ `kernel32.dll` + `user32.dll` + `winreg` 零截屏、零主机名/用户名/序列号/产品密钥/MAC 暴露直查真实 Windows 11/10 内核版本与版本号（`26H2`）、CPU 架构与逻辑核数、物理内存 GiB、UEFI/BIOS 固件、安全模式、**Windows 智能应用控制状态（`smart_app_control_state`: `enforced`/`evaluation`/`off`）**与 **Windows Update / CBS 待重启标志（`reboot_pending`）**（`read_os_and_hardware_profile`），`1.05–2.93 ms` 纯微软签名 `advapi32.dll`（`OpenSCManagerW` + `QueryServiceStatusEx`）只读直查 14 项精选桌面关键 Windows 核心服务白名单（打印后台、音频、主题、搜索、Defender、防火墙、网络、更新与远程桌面），绝不探测任意第三方服务且绝不读取二进制路径、服务账号或启动参数（`read_windows_services`），`0.79–1.43 ms` 纯微软签名 `user32.dll`（`QueryDisplayConfig` / `DisplayConfigGetDeviceInfo`）+ `winreg` 零截屏、零显示器序列号/EDID/GUID 暴露直查多屏 HDR 支持与激活态、广色域、SDR 白电平（nits）、每通道色深（bpc）、接口类型、Windows 夜间模式（Night Light 蓝光滤镜）及聚合色彩偏移标志 `color_shift_active`（`read_display_hdr_and_nightlight`），`0.83–1.53 ms` 纯微软签名 `user32.dll`（`SystemParametersInfoW`）+ `winreg` 零截屏、零 PII 读取屏幕阅读器、高对比度、粘滞键/筛选键/切换键/鼠标键、独立于 DPI 的文本缩放百分比（`TextScaleFactor` 100–225%）、光标尺寸、减弱动态效果与放大镜状态（`read_accessibility_settings`），`10.63–16.99 ms` 纯微软签名 `winspool.drv`（`EnumPrintersW` + `GetDefaultPrinterW`）零截屏检查默认打印机、就绪/离线/卡纸/缺纸/错误状态、虚拟 PDF/XPS 识别与打印队列任务数，自动脱敏 UNC 路径与 IPv4 且绝不读取端口、位置或打印文档标题（`read_printer_status`），`0.86–1.68 ms` 纯微软签名 `shell32.dll`（`SHQueryUserNotificationState`）+ `ntdll.dll`（`NtQueryWnfStateData` 专注助手）+ `user32.dll` 零截屏、零通知内容暴露直查 Windows 勿扰/专注助手档位（`off`/`priority_only`/`alarms_only`）、全屏演示/D3D 全屏状态、屏保与全局弹窗设置（`read_notification_dnd`），`10.31–14.50 ms` 纯微软签名 `ole32.dll`（官方 COM `IVirtualDesktopManager`）+ `winreg` 零截屏、零原始 GUID/自定义桌面名暴露直查 Windows 虚拟桌面总数、当前桌面索引、多桌面状态、当前/其他桌面可见窗口数以及指定进程/标题窗口是否位于当前虚拟桌面（自动排除 Tier-3 隐私窗口，`read_virtual_desktop`），`0.91–1.59 ms` 纯 `powrprof.dll` + `kernel32.dll` 零截屏、零原始 GUID/自定义方案名/电池序列号暴露直查 Windows 电源计划档位、交流电/省电模式、电池状态、平台形态（`PowerDeterminePlatformRoleEx`）与精确系统运行时长（`read_power_profile`），`1.32–2.60 ms` 纯 `user32.dll` + `dwmapi.dll` 遍历真实顶到底窗口 Z 序栈、以二维矩形并集精确计算置顶/高层窗口遮挡比例并零鼠标移动判定任意 `(at_x, at_y)` 归属窗口、自动脱敏后台 Tier-3 标题（`read_window_zorder`），`0.75–1.43 ms` 纯 `user32.dll` 零截屏、零 EDID/序列号/设备路径暴露直查各显示器刷新率（Hz）、屏幕旋转角度（`0`/`90`/`180`/`270°` 横竖屏）、色深、虚拟桌面尺寸与 RDP 远程会话标志（`read_screen_orientation`），`0.75–1.60 ms` 纯 `user32.dll` 零截屏、零 VID/PID/序列号/设备路径暴露直查物理鼠标/键盘/HID 接入数量、左手鼠标左右键互换（`SM_SWAPBUTTON`）、按键与滚轮能力、触控/手写笔与平板模式（`read_input_devices`），`0.75–1.51 ms` 纯 `kernel32.dll` 零截屏、零用户名/主机名/位置暴露直查 Windows 界面语言（`zh-CN`/`en-US`）、区域日期时间格式、24 小时制、小数点/列表分隔符、时区 UTC 偏移与本机当前时间（`read_system_locale`），`0.86–1.52 ms` 纯 `winreg` + `user32`/`shell32` 零截屏、零壁纸/账号路径泄露直查 Windows 应用/系统浅深色主题、高对比度模式、透明与动画开关、DWM 强调色 `#RRGGBB` 与任务栏自动隐藏状态（`read_display_theme`），`0.76–1.37 ms` 纯 `kernel32.dll` 零卷标/序列号/UNC 路径直查逻辑盘符类型、总/可用/已用容量（GiB）、空闲占比与下载前空间断言（`read_disk_space`），`7.40–7.50 ms` 零截屏、零启动命令行/路径暴露直查本机运行进程（`CreateToolhelp32Snapshot` + `K32GetProcessMemoryInfo`）、PID、线程数、工作集内存与 `require_running`/`expect_not_running` 存活断言（`read_process_list`），`2.33–13.17 ms` 零发包、零 IP/代理地址暴露直查本机联网状态、活跃网卡类型（`ethernet`/`wifi`/`vpn`）、物理链路速率与代理开关（`read_network_state`），`27.30–41.81 ms` 零截屏直读 Windows 11/10 任务栏通知区域与溢出托盘图标标签、分类及归一化坐标（`read_tray_icons`），`3.57–7.50 ms` 零截屏读取 Windows Core Audio 默认扬声器/麦克风设备名、主音量 `0–100%`、静音状态与实时播放峰值电平（`is_audio_playing`，`read_audio_state`），`1.88–1.89 ms` 零原文直读剪贴板序列号、可用格式（`text`/`image`/`files`/`html`/`rtf`）、C 级字数、DIB 图片宽高、脱敏 `CF_HDROP` 文件名与属主进程（`read_clipboard_meta`），`1.20–2.44 ms` 零截屏检测窗口假死（`IsHungAppWindow`）、UIPI 管理员提权（`TokenElevation`）、DWM 虚拟桌面隐藏、去阴影精确边框（`DWMWA_EXTENDED_FRAME_BOUNDS`）、布局态与进程内存（`read_window_state`），`15.40–22.43 ms` 不关闭活动右键/下拉菜单直读全部菜单项标签、快捷键、启用/禁用/勾选/子菜单状态与坐标（`read_active_menu`），`0.96–1.25 ms` 零截屏检测锁屏/安全桌面、键鼠空闲时长、电源/电池与内存负载（`read_system_metrics`），`1.08–1.21 ms` 零截屏读取前台窗口 BCP-47 键盘区域码、大小写/数字/滚动锁定、修饰键与跨进程 CJK 输入法 IME 状态（`read_keyboard_state`），`1.07–1.43 ms` 零截屏识别全部 14 类系统光标（`wait`/`appstarting` 忙态转圈拦截、`ibeam`、`hand`、`cross`、`size*`、`no`，`read_cursor_state`），`24.85–25.87 ms` 读取滚动进度与视口占比（`read_scroll_position`），`12.24–12.98 ms` 读取活动悬浮提示（`read_tooltip`），`19.53–20.89 ms` 读取进度条与跑马灯（`read_progress_bar`），`10.18–45.85 ms` 取色断言（`read_pixel_color`），`15.38–17.17 ms` 提取状态栏（`read_status_bar`），`2.63–2.99 ms` 直测光标（`read_caret_position`），`12.34–13.02 ms` 识别模态弹窗（`read_active_dialog`），`30.87–32.73 ms` 抓取 DOM 控件树（`read_control_tree`）、`3.10–3.65 ms` 零剪贴板直读选区与正文（`read_text_selection`）、`4.37–5.15 ms` 直查键盘焦点（`read_focused_control`）——均支持只读态安全放行——搭配物理鼠标位移 **`0 px`** 的 `select_list_item`/`scroll_control`/`set_value`/`focus_control`/`invoke_control`。底层由 **全 `veripane_brain` 代码库 100%（86/86）`*Outcome` 与 100%（88/88）`*Spec` 全量 `@dataclass(slots=True)` 零 `__dict__` 里程碑——末尾 29 项动作模块 `*Outcome`（14 个文件）提速 `1.31×–1.54×` 且合计内存立省 `-54.9%`（`9,976→4,496 B`，单实例最高省 `-69.8%`：`DragTextOutcome` `1.54×`/`-65.1%`、`SelectListItemOutcome` `1.51×`/`-39.5%`、`ReadTableOutcome` `1.48×`/`-51.2%`、`FocusControlOutcome` `1.45×`/`-46.5%`、`SetSliderOutcome` `1.45×`/`-46.5%`、`FocusWindowOutcome` `1.45×`/`344→104 B -69.8%`、`ClipboardOpsOutcome` `1.43×`/`-53.5%`、`WindowArrangeOutcome` `1.41×`/`-58.1%`、`ScrollControlOutcome` `1.35×`/`-32.6%`）+ `control_state.py` 全 56/56 `Read*Outcome`（`1.28×–1.72×`，内存省 `-26.2%` 至 `-83.3%`）**、**MCP 动作 O(1) `frozenset` 精确分类（提速 `9.3×–26.2×`：自定位判定 `26.2×`/`0.061 µs`、只读判定 `19.4×`/`0.061 µs`、10 步混合批次 `9.3×`）+ 56 项零坐标读原语 O(1) `_UNIFORM_READ_DISPATCH` 派发表（彻底移除 2,564 行 O(N) `isinstance` 链，`mcp_server.py` 净瘦身 `-2,420` 行 / `-102 KB`，编译提速 `1.52×`）**、**全 `veripane_brain` 代码库 100%（87/87）动作 `*Spec` C `member_descriptor` 零反射槽位工厂收官里程碑——末尾 12 项 `control_state.py` 解析器二次提速 `1.31×–1.64×`（12/12 全部亚微秒 `0.57–0.70 µs/次`：`parse_read_usb_and_storage_topology_spec` `1.64×`/`0.63 µs`、`parse_read_display_dpi_and_scaling_profile_spec` `1.63×`/`0.58 µs`、`parse_read_font_and_cleartype_settings_spec` `1.61×`/`0.60 µs`、`parse_read_gpu_and_graphics_adapters_spec` `1.55×`/`0.67 µs`、`parse_read_wireless_and_bluetooth_radios_spec` `1.55×`/`0.61 µs`、`parse_read_security_and_defender_posture_spec` `1.54×`/`0.68 µs`、`parse_read_sleep_and_display_timeouts_spec` `1.53×`/`0.61 µs`、`parse_read_media_and_camera_privacy_spec` `1.52×`/`0.59 µs`、`parse_read_taskbar_and_shell_settings_spec` `1.51×`/`0.57 µs`、`parse_read_cpu_and_memory_load_spec` `1.48×`/`0.57 µs`、`parse_read_windows_session_info_spec` `1.45×`/`0.57 µs`、`parse_read_startup_and_boot_performance_spec` `1.31×`/`0.70 µs`）**、**`control_state.py` 下段 12 项解析器 C `member_descriptor` 零反射槽位工厂 + 1 键快退二次提速 `1.49×–1.76×`（12/12 全部亚微秒 `0.52–0.76 µs/次`：`parse_read_printer_status_spec` `1.76×`/`0.67 µs`、`parse_read_accessibility_settings_spec` `1.76×`/`0.67 µs`、`parse_read_virtual_desktop_spec` `1.72×`/`0.72 µs`、`parse_read_screen_orientation_spec` `1.70×`/`0.75 µs`、`parse_read_window_zorder_spec` `1.68×`/`0.76 µs`、`parse_read_notification_dnd_spec` `1.66×`/`0.63 µs`、`parse_read_os_and_hardware_profile_spec` `1.62×`/`0.67 µs`、`parse_read_display_hdr_and_nightlight_spec` `1.57×`/`0.58 µs`、`parse_read_input_devices_spec` `1.55×`/`0.53 µs`、`parse_read_power_profile_spec` `1.55×`/`0.63 µs`、`parse_read_windows_services_spec` `1.53×`/`0.57 µs`、`parse_read_default_apps_spec` `1.49×`/`0.52 µs`）**、**`control_state.py` 中段 12 项解析器 C `member_descriptor` 零反射槽位工厂二次提速 `1.43×–1.69×`（12/12 全部亚微秒 `0.48–0.76 µs/次`：`parse_read_audio_state_spec` `1.69×`/`0.66 µs`、`parse_read_process_list_spec` `1.69×`/`0.76 µs`、`parse_read_tray_icons_spec` `1.67×`/`0.73 µs`、`parse_read_window_state_spec` `1.64×`/`0.74 µs`、`parse_read_display_theme_spec` `1.61×`/`0.56 µs`、`parse_read_clipboard_meta_spec` `1.58×`/`0.58 µs`、`parse_read_disk_space_spec` `1.56×`/`0.63 µs`、`parse_read_system_locale_spec` `1.56×`/`0.51 µs`、`parse_read_keyboard_state_spec` `1.53×`/`0.60 µs`、`parse_read_system_metrics_spec` `1.49×`/`0.55 µs`、`parse_read_network_state_spec` `1.49×`/`0.48 µs`、`parse_read_active_menu_spec` `1.43×`/`0.56 µs`）**、**`control_state.py` 前 12 大核心 UI 检视解析器 C `member_descriptor` 零反射槽位工厂二次提速 `1.17×–1.52×`（10/12 突破亚微秒，最快 `0.45 µs/次`：`parse_read_scroll_position_spec` `1.52×`/`0.85 µs`、`parse_read_control_state_spec` `1.50×`、`parse_read_control_tree_spec` `1.50×`/`0.85 µs`、`parse_read_pixel_color_spec` `1.36×`、`parse_read_text_selection_spec` `1.35×`/`0.59 µs`、`parse_read_progress_bar_spec` `1.35×`/`0.66 µs`、`parse_read_focused_control_spec` `1.32×`/`0.67 µs`、`parse_read_active_dialog_spec` `1.32×`/`0.55 µs`、`parse_read_status_bar_spec` `1.24×`/`0.58 µs`、`parse_read_cursor_state_spec` `1.24×`/`0.49 µs`、`parse_read_tooltip_spec` `1.23×`/`0.50 µs`、`parse_read_caret_position_spec` `1.17×`/`0.45 µs`）**、**全 9 大独立语义动作模块（10 个 `*Spec` 类）C `member_descriptor` 零反射槽位工厂二次提速 `1.21×–1.51×`（`parse_read_table_spec` `1.51×`/`0.89 µs`、`parse_context_menu_spec` `1.41×`、`parse_set_slider_spec` `1.30×`、`parse_clipboard_ops_spec` `1.30×`/`0.71 µs`、`parse_menu_bar_spec` `1.24×`、`parse_fill_form_spec` `1.23×`、`parse_select_tab_spec` `1.23×`/`0.68 µs`、`parse_expand_tree_spec` `1.22×`、`parse_file_dialog_spec` `1.21×`/`0.85 µs`）**、**全 11 项 `window_manager.py`（6 项）与 `control_invoke.py`（5 项）C `member_descriptor` 零反射槽位工厂二次提速 `1.24×–1.67×`（8/11 突破亚微秒：`parse_scroll_control_spec` `1.67×`、`parse_select_list_item_spec` `1.60×`、`parse_invoke_control_spec` `1.49×`/`0.97 µs`、`parse_set_value_spec` `1.49×`、`parse_focus_control_spec` `1.46×`/`0.98 µs`、`parse_read_window_list_spec` `1.42×`/`0.82 µs`、`parse_focus_window_spec` `1.31×`/`0.76 µs`、`parse_launch_app_spec` `1.29×`/`0.72 µs`、`parse_window_arrange_spec` `1.26×`/`0.94 µs`、`parse_close_window_spec` `1.25×`/`0.79 µs`、`parse_read_monitors_spec` `1.24×`/`0.47 µs`）**、**实现全 `veripane_brain` 代码库全部 84 个 `*Spec` 100% `__slots__` 收官 + C `member_descriptor` 零反射槽位构造（`parse_drag_text_spec` 提速 `3.40×`、`parse_read_text_spec` `1.72×`/`0.81 µs`、`parse_set_toggle_spec` `1.56×`/`0.97 µs`、`parse_wait_until_spec` `1.54×`、`parse_type_into_spec` `1.54×`、`parse_click_text_spec` `1.52×`/`0.90 µs`、`parse_select_option_spec` `1.52×`/`0.97 µs`、`parse_hover_text_spec` `1.45×`/`0.87 µs`、`parse_assert_screen_spec` `1.39×`/`0.86 µs`、`parse_scroll_until_spec` `1.17×`）**、**实现全部 47 项 `control_state.py` 规格解析器 100% `__slots__` 收官——末尾 11 项提速 `1.36×–2.05×`（`parse_read_printer_status_spec` `2.00×–2.05×`、`parse_read_windows_services_spec` `1.85×–1.94×`、`parse_read_accessibility_settings_spec` `1.81×–1.85×`、`parse_read_os_and_hardware_profile_spec` `1.79×–1.83×`、`parse_read_display_hdr_and_nightlight_spec` `1.68×–1.69×`、`parse_read_media_and_camera_privacy_spec` `1.60×–1.63×`、`parse_read_default_apps_spec` `1.58×`、`parse_read_sleep_and_display_timeouts_spec` `1.55×–1.56×`、`parse_read_gpu_and_graphics_adapters_spec` `1.36×–1.50×`、`parse_read_windows_session_info_spec` `1.49×`、`parse_read_security_and_defender_posture_spec` `1.46×–1.47×`）**、**提速 1.37×–1.90× 下段 10 大 `control_state.py` 解析器（`parse_read_power_profile_spec` `1.46×–1.90×`、`parse_read_screen_orientation_spec` `1.79×–1.84×`、`parse_read_system_locale_spec` `1.64×–1.82×`/`0.97 µs`、`parse_read_virtual_desktop_spec` `1.52×–1.81×`、`parse_read_display_theme_spec` `1.72×–1.78×`、`parse_read_window_zorder_spec` `1.67×–1.77×`、`parse_read_notification_dnd_spec` `1.68×`、`parse_read_input_devices_spec` `1.56×–1.67×`/`0.99 µs`、`parse_read_disk_space_spec` `1.54×–1.63×`、`parse_read_process_list_spec` `1.37×–1.53×`）**、**提速 1.30×–1.92× 中段 10 大 `control_state.py` 解析器（`parse_read_scroll_position_spec` `1.82×–1.92×`、`parse_read_cursor_state_spec` `1.59×–1.69×`/`0.75 µs`、`parse_read_network_state_spec` `1.57×–1.69×`/`0.87 µs`、`parse_read_keyboard_state_spec` `1.65×–1.66×`、`parse_read_audio_state_spec` `1.59×–1.60×`、`parse_read_tray_icons_spec` `1.55×–1.60×`、`parse_read_window_state_spec` `1.58×–1.59×`、`parse_read_clipboard_meta_spec` `1.57×–1.59×`、`parse_read_active_menu_spec` `1.39×–1.44×`、`parse_read_system_metrics_spec` `1.30×–1.34×`）**、**提速 1.64×–2.02× 10 大 `control_state.py` 核心 UI 检视解析器（`parse_read_pixel_color_spec` `2.02×`、`parse_read_control_state_spec` `1.81×`、`parse_read_progress_bar_spec` `1.80×`、`parse_read_focused_control_spec` `1.76×`、`parse_read_text_selection_spec` `1.73×`、`parse_read_control_tree_spec` `1.71×`、`parse_read_active_dialog_spec` `1.69×`/`0.92 µs`、`parse_read_tooltip_spec` `1.69×`/`0.78 µs`、`parse_read_status_bar_spec` `1.68×`/`0.92 µs`、`parse_read_caret_position_spec` `1.64×`/`0.65 µs`）**、**提速 1.67×–1.95× 9 大独立动作模块解析器（`parse_context_menu_spec` `1.95×`、`parse_menu_bar_spec` `1.83×`、`parse_clipboard_ops_spec` `1.81×`、`parse_fill_form_spec` `1.80×`、`parse_expand_tree_spec` `1.79×`、`parse_set_slider_spec` `1.74×`、`parse_read_table_spec` `1.73×`、`parse_file_dialog_spec` `1.71×`、`parse_select_tab_spec` `1.67×`/`0.90 µs`）**、**提速 1.46×–1.94× 11 大窗口管理与 COM-UIA 解析器（`parse_focus_control_spec` `1.94×`、`parse_select_list_item_spec` `1.93×`、`parse_invoke_control_spec` `1.90×`、`parse_set_value_spec` `1.85×`、`parse_scroll_control_spec` `1.84×`、`parse_launch_app_spec` `1.73×`、`parse_read_window_list_spec` `1.69×`、`parse_read_monitors_spec` `1.54×`/`0.70 µs`、`parse_close_window_spec` `1.49×`、`parse_focus_window_spec` `1.46×`、`parse_window_arrange_spec` `1.46×`）**、**提速 1.26×–2.28× 7 大语义动作解析器（`parse_hover_text_spec` `2.28×`、`parse_read_text_spec` `2.27×`/`0.92 µs`、`parse_scroll_until_spec` `2.17×`、`parse_wait_until_spec` `1.92×`、`parse_select_option_spec` `1.86×`、`parse_set_toggle_spec` `1.85×`、`parse_assert_screen_spec` `1.26×`）**、**提速 2.11×–2.17× `parse_click_text_spec`（`1.42 µs`/次）、提速 1.89×–2.01× `parse_type_into_spec`（`1.57 µs`/次）、提速 1.64×–1.70× 30 步剧本校验 `validate_playbook_payload`（`81 µs`/份）、提速 1.14×–1.23× `read_com_uia_tooltips` 及全 14,350+ 行 `uia.py` 彻底清零逐次 `WinDLL` 加载**、**提速 42.49×–47.15× `window_manager._default_win32_get_fg_hwnd`（`0.31 µs`/次）、提速 2.97×–3.39× `_enum_win32_progress_bars`（`11 µs`/次）、提速 1.66×–1.69× `_read_win32_scroll_info`（`37 µs`/次）、提速 1.10×–1.13× `query_popup_menu_elements` 与单系统调用 `CallNtPowerInformation` 提速 `1.08×–1.11×` 的 `read_win32_sleep_and_display_timeouts`**、**提速 19.14×–20.30× `read_win32_printer_status`（`0.41 ms`/次，实时 `winreg` `Device` + 单次调用 TLS `EnumPrintersW`）、提速 1.27×–1.30× TLS COM `IQueryAssociations` `read_win32_default_apps`（`7.50 ms`/次）与提速 1.20×–1.21× TLS COM `IMMDeviceEnumerator` `read_win32_audio_state`（`2.29 ms`/次）**、**提速 1.25×–1.32× 预绑定 TLS `read_win32_active_menu`（`252 µs`/次）与提速 1.12× 零堆分配 TLS `find_visible_windows`**、**提速 2.03×–4.39× 预绑定 TLS `read_win32_clipboard_meta`（`18 µs`/次）、`read_win32_system_locale`（`20 µs`/次）、`read_win32_screen_orientation`（`16 µs`/次）、`read_win32_cursor_state`（`15 µs`/次）与单次调用 `read_win32_input_devices`（`25 µs`/次）**、**提速 3.97×–4.20× 预绑定 TLS `read_win32_system_metrics`（`24 µs`/次）、提速 1.64×–1.81× `read_win32_power_profile`（`72 µs`/次）、提速 1.48×–1.61× `read_win32_display_theme`（`88 µs`/次）与提速 1.59×–1.65× `read_win32_accessibility_settings`（`50 µs`/次）**、**提速 2.44×–2.55× 预绑定 TLS `read_win32_window_state`（`88 µs`/次）、提速 1.87×–1.97× `read_win32_keyboard_state`（`94 µs`/次）与提速 1.63×–1.71× `read_win32_notification_dnd`（`115 µs`/次）**、**提速 1.86×–1.91× Windows 11 XAML 桥接直达 `read_win32_tray_icons`（`13.9 ms`/次，跳过 8 个遗留子桥）与提速 2.13×–2.18× 预绑定 TLS/裁剪冗余 RPC `read_win32_virtual_desktop`（`1.16 ms`/次）**、**提速 1.82×–1.86× 单次调用 TLS `GetIfTable` 网卡遥测（`0.62 ms`/次）与提速 1.48×–1.53× 预绑定 DLL 最低位扫描磁盘空间检测（`85 µs`/次）**、**提速 2.42×–4.39× O(N log N) 扫描线与 O(1) 双矩形并集面积 `_zorder_rect_union_area`（25 窗仅 `49 µs`）及提速 1.28×–1.29× 预绑定 DLL `read_win32_window_zorder`（`0.40 ms`/次）**、**提速 2.36×–2.87× 单系统调用 x64 `NtQuerySystemInformation(5)` 进程与内存枚举（`2.1–2.5 ms`/次，零 `OpenProcess`）与提速 1.12× 单系统调用 TLS 前台窗口读取（`32 µs`/次）**、**提速 1.26×–1.46× 24bpp GDI+ 单次分配解码（1440p 峰值内存立省 57% / 14.7 MB）、提速 1.32× 且体积缩小 13.1% 的 `brain` 24bpp PNG 编码与提速 6.48×–134.39× 位精确扫描线 `draw_thick_line`**、**提速 2.85×–2.96× 双探针 `control_state._match_snapshot_elements`（100 控件仅 `10.3–23.7 µs`）、提速 1.40× 单遍无闭包 `_sanitize_tree_node`（85 节点仅 `48.3 µs`）与 O(1) `_MCP_SEMANTIC_PARSERS` 动作派发**、**提速 5.55×–9.15× 无损 Unicode 探针 `wait_conditions` UIA 匹配器（80 控件仅 `6.3–9.6 µs`）与提速 1.78× TLS 分块 BGRA 密集差分（1280×720 仅 `0.223 ms`）**、**提速 1.86× 单次解码 `vision_brain` `plan_step`（1280×720 帧 `5.57 ms`）、提速 1.39× L1 分块 AVX2 BGRA `measure_roi_ink_ratio_from_array` 与提速 4.88× CJK/ASCII `is_readonly_intent`（`1.14 µs`/句）**、**提速 1.82×–1.86× `table_reader._finalize_table`（`64.5 µs`/表）与单遍流式 `cluster_elements_into_table`**、**提速 2.05× `trace_report.py`（60 步 HTML 瀑布 `0.425 ms`）与 1.74× `audit_replay.py`（120 条时间线 `0.513 ms`）**、**提速 3.30×–6.72× `contains_sensitive_secret`（`0.25 µs`/次）、5.15×–5.40× `is_sensitive_file_path`（`1.03 µs`/次）与 1.25× `playbook_linter.py`**、**提速 1.73×–3.14× 无缓存 `nl_planner.py`（纯 C 分类器 `28.8 µs`/句 + 零 AST 递归下降 `Decimal` 求值 `3.14×`）**、**提速 1.59×–1.90× 三桶 `som.py` `build_som_elements`（UIA `80 µs`/帧、`SomElement` 构造提速 `4.62×`）**、**提速 4.39×–4.44× BGRA 密集差分（`capture.py` `compute_sampled_diff_ratio`，`87 µs`/帧，RGB 密集 `2.26×`）**、**提速 1.87×–3.99× L2 缓存驻留 SIMD 视觉核验器（`verifier.py`，局部差分 `0.80 ms`/帧）**、**提速 3.58×–4.58× COM 虚表派发（`uia.py` `_bind_vfn`/`_vcall`/`_com_release`）**、**提速 1.39×–1.82× `image_codec.py`（`SHCreateMemStream` + 正步长三平面 BGRA↔RGB 拷贝）**、**提速 1.67×–4.13× IPC 通道（帧信封 `4.13×`、Rust `pydantic_core` UIA 序列化 `3.11×`、单次命令解析 `1.67×`）**、**提速 5.79× 系统级急停钩子解引用（`safety.py`，`0.10 µs/事件`）**、**提速 1.39×–3.30× `auth.py` 授权引擎**、**提速 2.11× 写时复制 `audit.py`（NTFS JSONL 落盘提速 1.61×）**、**提速 2.52×–4.88× `input_exec.py` + 单次系统调用急停修饰键原子释放（刷新热态三件套新纪录 p50 `0.72 s` / 最快 `0.68 s`！）**、**1.83×–16.40× `fast_path.py`**、**4.64× `window_manager.py`**、**1.43×–27.34× `win_ocr.py`**、**2.78×–4.18× 无损 Unicode 探针 `text_grounding.py`**、**3.02×–3.25× `dpi.py`**、**3.42× `grounding.py`**、**4.63×/5.13× `voice.py`**、**12.80×–13.33× 菜单栏匹配**、**3.63× `file_dialog`**、**2.01×–2.51× `vision_brain`**、**2.06× 口语算术**、**9.09× `veripane record`**、**7.12× uint32 稀疏 `wait_until` 差分** 与 **3 路并行 `Windows.Media.Ocr`** 驱动。
- **默认「一次授权模式」、五类真危险本机确认与四重急停（安全门控提速 6.05×）**：启动或首次指挥时仅在本机弹窗授权**一次**（可选范围：`全部操作` / `指定应用白名单` / `仅只读`，有效期：`本次会话` / `24 小时`），授权后点击、输入、滚动、拖拽、启停/切窗、复制粘贴、保存文件**全程零弹窗**；桌面悬浮条（`WS_EX_NOACTIVATE` + `WDA_EXCLUDEFROMCAPTURE` + Tier-3 黑名单）实时显示授权状态与剩余时间并支持**一键撤销**，到期自动失效回只读。仅**五类真正危险**（删文件/清空回收站/格式化、付款/转账/下单、发消息/发邮件/发布、改系统安全设置、装卸载软件）弹 AI 点不了的本机确认窗，密码与验证码永久硬拦交还本人；**四种急停**（喊停、双击 `Esc`/`F8`、悬浮条急停、真人动鼠标键盘夺回）与远程 `safety_reset`/远程续期永久拒绝全部保留，并支持 `--strict-auth`（`strict_mode=true`）一键切回旧四级严格模式；`PreActionGatekeeper` 引入精确 C 级字面预筛**提速 6.05×**（`21.75 µs`/次）。
- **原生免疫 Windows 智能应用控制（SAC）**：全链路只调用微软签名系统 DLL（`d3d11.dll`、`dxgi.dll`、`dwmapi.dll`、`gdiplus.dll`、`gdi32.dll`、`shlwapi.dll`、`shell32.dll`、`iphlpapi.dll`、`wininet.dll`、`user32.dll`、`kernel32.dll`、`advapi32.dll`、`imm32.dll`、`ole32.dll`、`UIAutomationCore.dll`、`winmm.dll`），**无需关闭智能应用控制**，不依赖未签名 `.pyd` 或 `.exe`。

---

## 快速开始（一键接入 MCP）

### 方式一：让你的编码 AI 自己完成安装与接线

把下面这句话发给 **Claude Code / Codex / Cursor / Antigravity**（直接读取 [`skills/veripane-computer-use/SKILL.md`](skills/veripane-computer-use/SKILL.md)）：

```text
阅读 skills/veripane-computer-use/SKILL.md，运行 veripane.cmd doctor --json 检查环境，再按 veripane.cmd setup --target all 的输出把 veripane 接入我的 MCP 配置，不要改动我现有的模型供应商和环境变量。
```

### 方式二：30 秒手动自检与配置生成（零 API Key 可用）

```powershell
# 1. 检查 DXGI 截屏、COM UIA、GDI+ SAC 编解码与模型就绪状态
.\veripane.cmd doctor --json

# 2. 一键打印 Claude Code / Codex / Cursor / Antigravity 四端 MCP 配置片段
.\veripane.cmd setup --target all --transport stdio

# 3. 在本机跑一遍真实性能基准测试
.\veripane.cmd bench --json

# 4. 运行声明式 JSON 动作剧本（默认安全 Dry-Run；加 --live 执行真实键鼠注入）
.\veripane.cmd run .\playbook.json --json
```

<details>
<summary><b>各客户端 MCP 配置示例（Claude Code · Codex · Cursor · Antigravity）</b></summary>

**Claude Code（一行命令或 `.mcp.json`）：**
```powershell
claude mcp add veripane -- python C:\path\to\VeriPane\dist\veripane-portable.pyz mcp --transport stdio --live
```

**Codex（`~/.codex/config.toml`）：**
```toml
[mcp_servers.veripane]
command = "python"
args = ["C:\\path\\to\\VeriPane\\dist\\veripane-portable.pyz", "mcp", "--transport", "stdio", "--live"]
```

**Cursor（`.cursor/mcp.json`）/ Antigravity（`~/.gemini/config/mcp_config.json`）：**
```json
{
  "mcpServers": {
    "veripane": {
      "command": "python",
      "args": ["C:\\path\\to\\VeriPane\\dist\\veripane-portable.pyz", "mcp", "--transport", "stdio", "--live"]
    }
  }
}
```

如需通过 SSH 本地隧道使用 Streamable HTTP（严格只绑 `127.0.0.1:18766`，严禁公网暴露），详见 [docs/mcp-setup.md](docs/mcp-setup.md)。

</details>

---

## 实测性能基准

实测环境：**Windows 11 Pro（`3440×1440` 带鱼屏 @ 96 DPI，开启智能应用控制）**，全部数字由 `veripane bench --json`、`scripts/v3_stability_20x.py` 与 `scripts/v3_voice_e2e_verify.py` 真机实测产生（无估算）：

| 测试项（`3440×1440 → 1280×536`） | v0.1 GDI 基线 | v0.2 DXGI | **v0.3 优化后实测** | 累计提速 |
|---|---:|---:|---:|---:|
| **动态画面实时截屏 + JPEG 编码**（`n=20`，严格 100% 脏帧） | `199.17 ms` p50 | `19.33 ms` p50 | **`10.37 ms` p50**（p95 `14.79 ms`） | **19.2×** |
| **静止画面硬件变化检测**（`n=20`） | `199.17 ms` p50 | `8.23 ms` 强制等待 | **`0.01 ms` p50**（p95 `0.09 ms`） | **零等待** |
| **Win32 `SendInput` 真机点击**（`n=15`） | `29.36 ms` p50 | `7.72 ms` p50 | **`4.37 ms` p50**（p95 `4.83 ms`） | **6.7×** |
| **完整控制环单步**（严格 100% 脏帧+前台+闸门+点击，`n=15`） | `222.00 ms` p50 | `26.62 ms` p50 | **`17.72 ms` p50**（p95 `22.60 ms`） | **12.5×** |
| **硬件急停触发**（本机熔断 / IPC 应答 / `F8` 触发） | `4.08 ms` / `0.46 ms` | `4.61 ms` / `0.45 ms` | **`4.18 ms` / `0.59 ms` / `0.15 ms`** | 毫秒级 |
| **COM `IUIAutomation` 语义树采集**（计算器 37 / `msinfo32` 60 控件，`n=15`） | — | `42.92` / `131.12 ms` | **`9.80` / `67.99 ms` p50** | **4.38× / 1.93×** |
| **视觉 Set-of-Mark（`annotate_som=True`）+ `element_id` 零坐标点击**（`charmap.exe`） | — | — | **标注渲染 `12.97 ms`** · 零坐标命中 | UIA `18 → 29` 实测 |
| **三件套整句 20 连跑稳定性**（记事本+Edge+计算器精确读回） | — | — | **`20/20`（100%）· `2.52 s` p50**（`2.12–4.61 s`） | Edge 20/20 一次过 |
| **25 种任意说法自然语言规划**（口语/省略/倒装/中文算术） | — | `23/25`（92.0%） | **`25/25`（100.0%）** | 零漏项 |
| **离线语音 → 三件套端到端\***（`SenseVoiceSmall int8 ONNX`，3 轮） | — | — | **冷启 `4.21 s` / 热窗 `2.94–3.02 s`**（`3/3` 全过） | 离线 STT `66–197 ms` |
| **执行中语音喊停\***（「停」/「别动」，2 轮实测） | — | — | **`42.5–45.2 ms` 触发急停**（`235–443 ms` 全停，`2/2`） | 零误点 |

<sub>\* 语音证据等级声明：宿主机当前无物理麦克风输入设备（`winmm.waveInGetNumDevs() == 0`），语音端到端与喊停实测均采用可复现的 16 kHz 中文神经人声 WAV（`zh-CN-XiaoxiaoNeural` / `zh-CN-YunxiNeural`）实时流式注入 **100% 离线本地 SenseVoiceSmall int8 ONNX 模型**（无云端识别、无文本旁路）；同时已内置基于微软签名 `winmm.dll` 的实时麦克风采集接口。</sub>

---

## 任意软件定位与画图防漏填

由 `scripts/v2_unseen_apps_verify.py` 与 `scripts/v3_unseen_apps_verify.py` 在 **8 款未预设的 Windows 11 原生/桌面软件**上真机实测（零假成功）：

| 未预设软件 | 实测任务 | 实测证据与指标 | 结果 |
|---|---|---|---:|
| **画图 (`mspaint.exe`)** | 1）空白画布尝试填充（开启 `prevent_flood_leak=True`）<br>2）UIA 选原生`矩形`绘制 + 封闭预检后填红 | 1）点击前预判将漏满 `98.53%` → **点击前直接中止（0 像素受损）**<br>2）预判封闭内部 `12.94%` → 真机实填 **`13.34%`**（零溢出！） | **通过** |
| **字符映射表 (`charmap.exe`)** | 通用 UIA 定位并勾选`高级查看(V)`复选框 | `707 ms`，验证 UIA 控件数动态展开 **`18 → 29`** | **通过** |
| **Windows 设置 (`SystemSettings.exe`)** | 非破坏性导航点击`蓝牙和其他设备` + 诚实处理 RDP 禁改项 | 页面跳转验证通过（`61 → 54` 控件）；远程会话下被禁用的分辨率下拉框诚实报 `NEEDS_MODEL`，绝不造假 | **通过** |
| **文件资源管理器 (`explorer.exe`)** | 只读查看仓库目录项目总数 | **`232 ms`**，**0 次修改动作**，准确读回 **`12 个项目`** | **通过** |
| **Windows 时钟 (`ms-clock:`)** | 通用 COM UIA 定位点击`秒表`导航标签 | **`1,666 ms`**，验证同窗口（`ApplicationFrameHost.exe`）UIA 树变迁 **`42 → 45`** | **通过** |
| **系统信息 (`msinfo32.exe`)** | 纯只读 COM UIA 系统摘要与硬件信息读回 | **`1,100 ms`**，**0 次修改动作**，读回 **`90`** 个系统控件 | **通过** |
| **Microsoft Store (`WinStore.App.exe`)** | 纯只读 UIA 检视 + 无 VLM Key 开放式筛选诚实报缺 | **`4,707 ms`**，**0 次修改动作**，开放任务诚实报 `NEEDS_MODEL`（零假成功） | **通过** |
| **带登录态桌面 IDE (`Antigravity.exe`)** | 纯只读 COM UIA 检视登录工作区状态 | **`336 ms`**，**0 次修改动作**，读回 **`60`** 个控件 | **通过** |

---

## 任意模型接入（BYOM）

内置快速通道与本地 UIA/视觉定位 **零 API Key 即可运行**。如需接大模型处理开放任务，复制 [`config/secrets.env.example`](config/secrets.env.example) 为 `.secrets/env`（已被 `.gitignore` 严格排除，绝不进仓库）：

| 模型来源 | `provider` | 接口地址 | 是否需要 Key |
|---|---|---|---|
| **OpenAI**（GPT-4o / GPT-5） | `"openai"` | `https://api.openai.com/v1` | `OPENAI_API_KEY` |
| **DeepSeek** | `"deepseek"` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` |
| **Google Gemini** | `"gemini"` | 原生 `generateContent` REST | `GEMINI_API_KEY` |
| **通义千问 Qwen-VL** | `"qwen-vl"` | DashScope OpenAI 兼容端点 | `DASHSCOPE_API_KEY` |
| **OpenRouter** | `"openrouter"` | `https://openrouter.ai/api/v1` | `OPENROUTER_API_KEY` |
| **本地 Ollama**（`qwen2.5vl` / `llava`） | `"ollama"` | 原生 `http://127.0.0.1:11434/api/chat` | **无需 Key（全离线）** |
| **UI-TARS / vLLM / LM Studio** | `"ui-tars"` / `"vllm"` / `"lmstudio"` | 本地 OpenAI 兼容 `/v1` | **无需 Key（全离线）** |

---

## 四级安全架构与隐私边界

| 级别 | 覆盖范围 | 策略 |
|---|---|---|
| **Tier 0（默认开放）** | 看屏、UIA 读回、记事本/计算器等普通安全操作 | 默认放行 |
| **Tier 1（会话授权）** | 浏览器、微信/钉钉/邮箱等受保护软件及登录流程 | 默认弹出本机置顶倒计时确认窗（`VeriPane 本地安全授权确认`），本机用户点同意后生效 |
| **Tier 2（逐次确认）** | 发送/Send、删除/Delete、付款/Pay、发布/Publish、终端命令 | 拦截并返回 `confirmation_id` 与倒计时；只读导航词（如`查看已发送邮件`）不误报 |
| **Tier 3（永不触碰）** | 验证码、支付密码/PIN、密码管理器、UAC、VeriPane 授权窗与急停悬浮条 | **绝对硬拒绝**，任何会话授权均不可绕过 |

- **数据不出本机**：零遥测；使用快速通道、本地 UIA 或本地 Ollama 时所有画面留在 `127.0.0.1`。仅当你在 `.secrets/env` 中显式配置云端 Key 时，当前步截图才直连你指定的模型接口。
- **审计脱敏**：`logs/mcp_audit.jsonl` 自动脱敏密钥，`desktop_read_result` 只记元数据不落屏上正文。

---

## 免安装打包与智能应用控制

| 产物形态 | 体积 | 冷启动（`--help`） | Windows 智能应用控制（强制模式） |
|---|---:|---:|---|
| **`dist/veripane-portable.pyz`**（单文件 zipapp） | **155.1 KB** | **~92 ms p50** | **直接放行（0 未签名二进制，全走微软签名系统 DLL）** |
| **`dist/veripane-portable-win64.zip`** | **155.6 KB** | **~92 ms p50** | **解压即用，内置 `veripane.cmd` 与 `SKILL.md`** |
| **`core/` 原生 Rust `.exe`**（CI 构建产物） | **~1.2 MB** | `< 20 ms` | 未签名版本会被强制 SAC 拦截；公开发布需接入 **Azure Trusted Signing** 或 EV 代码签名 |

本地一键构建免安装包：
```powershell
python scripts/build_portable.py
```

---

## 常见问题（FAQ）

**问：使用 VeriPane 需要关闭 Windows 智能应用控制或杀毒软件吗？**  
不需要。VeriPane 的 Windows 运行时全部直接调用微软签名系统 DLL（`d3d11.dll`、`dxgi.dll`、`gdiplus.dll`、`gdi32.dll`、`user32.dll`、`ole32.dll`、`UIAutomationCore.dll`、`winmm.dll`），不依赖未签名 `.exe` 或 `.pyd`。

**问：远程 AI 能不能自己解除急停或偷点本机授权按钮？**  
不能。远程 `safety_reset` 永久拒绝并记入审计；本机授权弹窗与急停悬浮条均列入 Tier-3 硬黑名单，且悬浮条调用了 `WDA_EXCLUDEFROMCAPTURE` 对截屏流隐身。

**问：如何录制自己的演示 GIF？**  
```powershell
python scripts/record_demo_gif.py --live --seconds 5 --fps 6 --output logs/my_demo.gif
```

**问：改名后 MCP 工具名和协议变了吗？如何迁移？**  
全部 **11 个 MCP 工具名**（`session_open`、`session_status`、`session_revoke`、`screen_observe`、`desktop_execute_goal`、`desktop_perform_actions`、`desktop_read_result`、`voice_command`、`safety_emergency_stop`、`safety_reset`、`audit_recent`）及 JSON 协议字段 **100% 保持兼容不变**。迁移只需把客户端配置中的启动模块与服务标识改为 `veripane`（如 `veripane_brain.mcp_server` / `dist/veripane-portable.pyz`）。

**问：可以完全离线使用吗？**  
可以。内置快速通道与 UIA 定位无需联网，配合本地 **Ollama**（如 `qwen2.5vl:7b`）与离线 **faster-whisper** 即可全离线运行。

---

## 许可证

MIT License — 详见 [LICENSE](LICENSE)。
