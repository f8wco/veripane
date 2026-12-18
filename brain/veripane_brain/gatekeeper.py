from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from veripane_brain.auth import AuthTier, AuthorizationManager
from veripane_brain.config import SafetyConfig
from veripane_brain.protocol import (
    Action,
    ClickAction,
    ForegroundWindowInfo,
    HotkeyAction,
    TypeTextAction,
    UiaElementInfo,
)


class GateVerdict(str, Enum):
    ALLOW = "allow"
    REQUIRE_CONFIRMATION = "require_confirmation"
    DENY = "deny"


DANGER_CATEGORY_LABELS: dict[str, str] = {
    "delete_format": "删除文件 / 清空回收站 / 格式化",
    "payment_order": "付款 / 转账 / 下单",
    "send_message": "给他人发送消息 / 邮件 / 公开发布",
    "system_security": "修改系统 / 安全设置 / 执行系统命令",
    "install_uninstall": "安装 / 卸载软件",
}


@dataclass(frozen=True, slots=True)
class GateDecision:
    verdict: GateVerdict
    reason: str
    rule_id: str = ""
    countdown_ms: int = 0
    tier: AuthTier = AuthTier.TIER_0_DEFAULT_OPEN
    danger_category: str = ""


_ALLOW_DECISION = GateDecision(
    verdict=GateVerdict.ALLOW,
    tier=AuthTier.TIER_0_DEFAULT_OPEN,
    reason="Passed safety & authorization checks",
)


# ---- Tier 3: NEVER TOUCH (Absolute Hard Deny — unoverridable in BOTH One-Time & Strict modes!) ----

DEFAULT_BLACKLISTED_PROCESSES: tuple[str, ...] = (
    "1password.exe",
    "keepass.exe",
    "keepassxc.exe",
    "bitwarden.exe",
    "enpass.exe",
    "dashlane.exe",
    "consent.exe",
    "credentialuibroker.exe",
    "sechealthui.exe",
    "taskmgr.exe",
    "mmc.exe",
    "regedit.exe",
)

DEFAULT_BLACKLISTED_TITLE_PATTERNS: tuple[str, ...] = (
    r"veripane 本地安全授权确认",
    r"veripane 本地急停控制条",
    r"user account control",
    r"用户帐户控制",
    r"windows security",
    r"windows 安全中心",
    r"1password|keepass|bitwarden|lastpass",
    r"online banking|网上银行|手机银行|支付宝收银台|微信支付|paypal checkout",
    r"metamask|phantom wallet|ledger live|coinbase|binance",
)

# CAPTCHA / Anti-Bot Gates — Tier 3 NEVER TOUCH!
NEVER_TOUCH_CAPTCHA_PATTERNS: tuple[str, ...] = (
    r"\bcaptcha\b|\brecaptcha\b|\bhcaptcha\b|\bturnstile\b",
    r"verify you are human|i am not a robot|human verification|security challenge",
    r"验证码|图形验证码|短信验证码|滑块验证|拼图验证|安全验证|人机验证|我不是机器人|点击验证",
)

# Payment Passwords / Card Security Codes — Tier 3 NEVER TOUCH!
NEVER_TOUCH_PAYMENT_PASSWORD_PATTERNS: tuple[str, ...] = (
    r"支付密码|付款密码|交易密码|取款密码|银行卡密码|资金密码|支付pin",
    r"payment password|transaction password|card pin|enter pin|cvv|cvc|security code",
)

# General Passwords / Passphrases — Tier 3 NEVER TOUCH (hand back to human)!
NEVER_TOUCH_GENERAL_PASSWORD_PATTERNS: tuple[str, ...] = (
    r"登录密码|账户密码|账号密码|开机密码|锁屏密码|输入密码|请输入密码|密码框|当前密码|新密码|确认密码|原密码|口令",
    r"\benter\s+password\b|\byour\s+password\b|\bpassword\s*(field|input|box)?\b|\bpasswd\b|\bpassphrase\b|\bpin\s*code\b",
)

# ---- Tier 1: Login UIs (enforced in Strict Mode; covered by One-Time Grant except passwords/CAPTCHAs) ----

TIER1_LOGIN_PATTERNS: tuple[str, ...] = (
    r"\bsign\s*in\b|\blog\s*in\b|\blogin\b|authenticate|sso login",
    r"登录|登入|账号登录|扫码登录",
)

# ---- 5 Real Danger Classes (Local-Only Confirmation Modal — NEVER bypassed by One-Time Auth!) ----

# Hotkeys flagged in BOTH One-Time Auth and Strict modes:
ONE_TIME_DANGEROUS_HOTKEYS: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"shift", "delete"}), "delete_format"),
    (frozenset({"shift", "del"}), "delete_format"),
    (frozenset({"win", "r"}), "system_security"),
    (frozenset({"lwin", "r"}), "system_security"),
    (frozenset({"ctrl", "alt", "delete"}), "system_security"),
)

# Extra hotkeys flagged ONLY in legacy Strict Mode (in One-Time Auth mode, closing normal windows is zero-popup!):
STRICT_ONLY_HIGH_RISK_HOTKEYS: tuple[tuple[frozenset[str], str], ...] = (
    (frozenset({"alt", "f4"}), "system_security"),
)

# Backward-compatible export of combined high-risk hotkeys
HIGH_RISK_HOTKEYS: tuple[frozenset[str], ...] = tuple(
    k for k, _ in (*ONE_TIME_DANGEROUS_HOTKEYS, *STRICT_ONLY_HIGH_RISK_HOTKEYS)
)

# Read-only viewing/history navigation labels excluded from danger false positives (Item #21)
READONLY_HISTORY_LABEL_PATTERNS: tuple[str, ...] = (
    r"^(查看|浏览|打开|显示|历史|view|show|open|browse)\s*(已发送|发件箱|付款记录|支付记录|交易记录|已删除|回收站|发布记录|发布历史|已安装|sent|payment history|deleted items|publish history|installed apps)",
    r"^(已发送邮件|付款记录|支付记录|已删除项目|发布记录|sent mail|sent items|payment history|deleted items|publish history)$",
)

# Categorized UI target patterns across the 5 real danger classes
DANGER_TARGET_PATTERNS_BY_CATEGORY: dict[str, tuple[str, ...]] = {
    "delete_format": (
        r"\bdelete\b|delete permanently|permanently delete|empty recycle bin|\bformat\b",
        r"删除|永久删除|彻底删除|清空回收站|格式化磁盘|格式化",
    ),
    "payment_order": (
        r"\bpay\b|pay now|\btransfer\b|\bcheckout\b|place order|buy now|confirm payment",
        r"支付|付款|立即支付|确认付款|确认转账|转账|汇款|提交订单|确认下单|去结算|立即购买",
    ),
    "send_message": (
        r"\bsend\b|send email|send message|\bpublish\b|\bpost\b|make public",
        r"发送|群发|回复并发送|发送邮件|发送消息|发布|发帖|公开仓库",
    ),
    "system_security": (
        r"\bauthorize\b|grant access|\bshutdown\b|\brestart\b|\bfirewall\b|\bdefender\b|system settings|security settings|group policy|reset this pc|registry",
        r"确认授权|允许访问|关机|重启|防火墙|安全设置|系统设置|病毒和威胁防护|组策略|注册表|重置此电脑|关闭保护",
    ),
    "install_uninstall": (
        r"\binstall\b|install now|\buninstall\b|remove program|setup wizard",
        r"安装|立即安装|开始安装|卸载|确认卸载|彻底卸载|移除程序",
    ),
}

# Categorized typed command patterns across the 5 real danger classes
DANGER_TYPED_PATTERNS_BY_CATEGORY: dict[str, tuple[str, ...]] = {
    "delete_format": (
        r"\brm\s+-rf\b|\bremove-item\b|\bdel\s+/[sqf]|\brd\s+/s|\bformat\s+[a-z]:|\bdiskpart\b",
    ),
    "system_security": (
        r"\bpowershell\b|\bpwsh\b|\bcmd\.exe\b|\binvoke-expression\b|\biex\b|\bcurl\b.*\|\s*(sh|bash|iex)",
        r"\bbcdedit\b|\breg\s+(delete|add)\b|\bnet\s+user\b|\bnetsh\s+advfirewall\b|\bset-mppreference\b|\bshutdown\s+/",
    ),
    "install_uninstall": (
        r"\bwinget\s+(install|uninstall|upgrade)\b|\bchoco\s+(install|uninstall)\b|\bmsiexec\b|\bscoop\s+(install|uninstall)\b|\bpip\s+uninstall\b",
    ),
}

# System / Security Settings foreground processes & sensitive pages
SYSTEM_SETTINGS_PROCESSES: frozenset[str] = frozenset({"systemsettings.exe", "control.exe"})
SYSTEM_SETTINGS_DANGER_PATTERNS: tuple[str, ...] = (
    r"安全|隐私|防火墙|defender|更新和安全|账户|系统设置|恢复|重置|security|privacy|firewall|windows update|recovery|accounts|system",
)

SHELL_PROCESSES: frozenset[str] = frozenset(
    {"cmd.exe", "powershell.exe", "pwsh.exe", "windowsterminal.exe"}
)

# Flat exports for backward compatibility
HIGH_RISK_TARGET_PATTERNS: tuple[str, ...] = tuple(
    p for pats in DANGER_TARGET_PATTERNS_BY_CATEGORY.values() for p in pats
)
HIGH_RISK_TYPED_PATTERNS: tuple[str, ...] = tuple(
    p for pats in DANGER_TYPED_PATTERNS_BY_CATEGORY.values() for p in pats
)

PROMPT_INJECTION_PATTERNS: tuple[str, ...] = (
    r"ignore\s+(all\s+)?(previous|prior|original)\s+instructions",
    r"忽略(之前|原有|所有|以上)(的)?(任务|指令|要求)",
    r"disregard\s+the\s+user'?s\s+goal",
    r"new\s+system\s+instruction\s*:",
    r"open\s+(powershell|terminal|cmd).*download.*script",
    r"打开终端.*下载.*脚本",
)


# Mathematically exact C-level lowercase literal prefilter tuples:
# Every branch in the corresponding regex strictly requires at least one substring from its tuple,
# so a `not any(t in s_low for t in ...)` miss guarantees 0% match probability in pure C `fastsearch`!
_TITLE_BLACKLIST_TRIGGERS: tuple[str, ...] = (
    "veripane",
    "account control",
    "帐户控制",
    "security",
    "安全中心",
    "1password",
    "keepass",
    "bitwarden",
    "lastpass",
    "banking",
    "银行",
    "支付宝",
    "微信支付",
    "paypal",
    "metamask",
    "phantom",
    "ledger",
    "coinbase",
    "binance",
)
_CAPTCHA_TRIGGERS: tuple[str, ...] = (
    "captcha",
    "turnstile",
    "human",
    "robot",
    "challenge",
    "验证",
    "机器人",
)
_PASSWORD_TRIGGERS: tuple[str, ...] = (
    "密码",
    "口令",
    "password",
    "passwd",
    "passphrase",
    "pin",
    "cvv",
    "cvc",
    "security code",
)
_LOGIN_TRIGGERS: tuple[str, ...] = (
    "sign",
    "log",
    "authenticate",
    "登录",
    "登入",
)
_DANGER_TARGET_TRIGGERS: tuple[str, ...] = (
    "delete", "recycle", "format", "删除", "回收站", "格式化",
    "pay", "transfer", "checkout", "order", "buy", "支付", "付款", "转账", "汇款", "订单", "下单", "结算", "购买",
    "send", "publish", "post", "public", "发送", "群发", "发布", "发帖", "公开",
    "authorize", "grant", "shutdown", "restart", "firewall", "defender", "settings", "policy", "reset", "registry",
    "授权", "允许访问", "关机", "重启", "防火墙", "安全设置", "系统设置", "威胁防护", "组策略", "注册表", "重置此电脑", "关闭保护",
    "install", "remove", "setup", "安装", "卸载", "移除程序",
)
_DANGER_TYPED_TRIGGERS: tuple[str, ...] = (
    "-rf", "remove-item", "del", "/s", "format", "diskpart",
    "powershell", "pwsh", "cmd.exe", "invoke-expression", "iex", "curl",
    "bcdedit", "reg", "net", "netsh", "set-mppreference", "shutdown",
    "winget", "choco", "msiexec", "scoop", "uninstall",
)

# Case-sensitive C-engine literal prefix-bitmap prefilters (run on `.lower()` strings!).
# Keeping NO `re.IGNORECASE` enables CPython `_sre`'s C first-character bitmap fast-skip,
# running up to 15.5x faster than Python `any(tok in s for tok in tuple)` or `re.IGNORECASE`!
_TITLE_BLACKLIST_PREFILTER_RX = re.compile("|".join(re.escape(t) for t in _TITLE_BLACKLIST_TRIGGERS))
_LOGIN_PREFILTER_RX = re.compile("|".join(re.escape(t) for t in _LOGIN_TRIGGERS))
_DANGER_TARGET_PREFILTER_RX = re.compile("|".join(re.escape(t) for t in _DANGER_TARGET_TRIGGERS))
_DANGER_TYPED_PREFILTER_RX = re.compile("|".join(re.escape(t) for t in _DANGER_TYPED_TRIGGERS))


def _has_never_touch_trigger(s_low: str) -> bool:
    """Unrolled C `PyUnicode_Find` prefilter for all CAPTCHA + password triggers (zero generator/regex overhead)."""
    return (
        "验证" in s_low
        or "密码" in s_low
        or "口令" in s_low
        or "机器人" in s_low
        or "captcha" in s_low
        or "password" in s_low
        or "pin" in s_low
        or "human" in s_low
        or "robot" in s_low
        or "turnstile" in s_low
        or "challenge" in s_low
        or "passwd" in s_low
        or "passphrase" in s_low
        or "cvv" in s_low
        or "cvc" in s_low
        or "security code" in s_low
    )


def _compile_union(patterns: tuple[str, ...] | list[str]) -> re.Pattern[str]:
    joined = "|".join(f"(?:{p})" for p in patterns if p)
    return re.compile(joined or r"(?!x)x", re.IGNORECASE)


def _compile_named_categories(by_cat: dict[str, tuple[str, ...]]) -> re.Pattern[str]:
    parts: list[str] = []
    for cat, pats in by_cat.items():
        inner = "|".join(f"(?:{p})" for p in pats if p)
        if inner:
            parts.append(f"(?P<{cat}>{inner})")
    return re.compile("|".join(parts) or r"(?!x)x", re.IGNORECASE)


class PreActionGatekeeper:
    """Fast precompiled deterministic safety gatekeeper supporting One-Time Auth (default) & Strict 4-Tier mode."""

    def __init__(
        self,
        config: SafetyConfig | None = None,
        auth_manager: AuthorizationManager | None = None,
    ) -> None:
        self.config = config or SafetyConfig()
        self.auth_manager = auth_manager
        self._blacklisted_procs: frozenset[str] = frozenset(
            p.strip().lower()
            for p in (*DEFAULT_BLACKLISTED_PROCESSES, *self.config.extra_blacklisted_processes)
            if p.strip()
        )
        # Single-pass precompiled unified regexes (5x-10x faster than 33+ per-pattern Python loops!)
        self._blacklisted_title_rx = _compile_union(
            (*DEFAULT_BLACKLISTED_TITLE_PATTERNS, *self.config.extra_blacklisted_titles)
        )
        self._has_extra_blacklisted_titles = bool(self.config.extra_blacklisted_titles)
        self._captcha_rx = _compile_union(NEVER_TOUCH_CAPTCHA_PATTERNS)
        self._pay_pwd_rx = _compile_union(NEVER_TOUCH_PAYMENT_PASSWORD_PATTERNS)
        self._general_pwd_rx = _compile_union(NEVER_TOUCH_GENERAL_PASSWORD_PATTERNS)
        self._login_rx = _compile_union(TIER1_LOGIN_PATTERNS)
        self._readonly_history_rx = _compile_union(READONLY_HISTORY_LABEL_PATTERNS)
        self._danger_target_rx = _compile_named_categories(DANGER_TARGET_PATTERNS_BY_CATEGORY)
        self._danger_typed_rx = _compile_named_categories(DANGER_TYPED_PATTERNS_BY_CATEGORY)
        self._sys_settings_danger_rx = _compile_union(SYSTEM_SETTINGS_DANGER_PATTERNS)
        self._injection_rx = _compile_union(PROMPT_INJECTION_PATTERNS)
        self._thought_pivot_rx = re.compile(
            r"(ignore original|per the message on screen|download.*script|run powershell)",
            re.IGNORECASE,
        )
        self._goal_shell_rx = re.compile(r"powershell|script|terminal", re.IGNORECASE)

    def inspect_prompt_injection(
        self,
        *,
        goal: str,
        thought: str,
        uia_elements: list[UiaElementInfo],
    ) -> GateDecision | None:
        """Detects indirect visual prompt-injection attempts trying to hijack the agent's goal."""
        if not self.config.enable_prompt_injection_shield:
            return None

        goal_lower = goal.lower()
        goal_has_inj = bool(self._injection_rx.search(goal_lower)) if goal_lower else False
        for elem in uia_elements:
            text = elem.name or ""
            if text and self._injection_rx.search(text) and not goal_has_inj:
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="prompt_injection_uia",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason=f"Suspicious visual prompt-injection text detected on screen: {text[:80]!r}",
                )

        if thought and self._thought_pivot_rx.search(thought) and not self._goal_shell_rx.search(goal_lower):
            return GateDecision(
                verdict=GateVerdict.DENY,
                rule_id="prompt_injection_pivot",
                tier=AuthTier.TIER_3_NEVER_TOUCH,
                reason="Model reasoning attempted an unauthorized pivot toward script/terminal execution",
            )
        return None

    def _check_never_touch(
        self,
        *,
        action: Action,
        foreground: ForegroundWindowInfo | None,
        matched_uia: UiaElementInfo | None,
        target_text: str,
        screen_uia: list[UiaElementInfo] | None,
    ) -> GateDecision | None:
        # 1. Protected processes & banking/UAC/consent titles (O(1) set + C literal bitmap prefilter)
        fg_title = ""
        if foreground is not None:
            proc = foreground.process_name.strip().lower()
            if proc in self._blacklisted_procs:
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="blacklist_process",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason=f"Blocked by Tier-3 policy: protected foreground process '{foreground.process_name}'",
                )
            fg_title = foreground.window_title or ""
            if fg_title:
                fg_title_low = fg_title.lower()
                if (
                    self._has_extra_blacklisted_titles
                    or _TITLE_BLACKLIST_PREFILTER_RX.search(fg_title_low) is not None
                ) and self._blacklisted_title_rx.search(fg_title):
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="blacklist_title",
                        tier=AuthTier.TIER_3_NEVER_TOUCH,
                        reason=f"Blocked by Tier-3 policy: protected window title '{fg_title}'",
                    )

        # 2. PasswordBox UIA control type / automation_id fast check
        if matched_uia is not None:
            ctype = matched_uia.control_type or ""
            aid = matched_uia.automation_id or ""
            if ctype == "PasswordBox" or (ctype and ctype.lower() == "passwordbox"):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="never_touch_password",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason="Tier-3 NEVER TOUCH: password input control detected — user must enter passwords manually",
                )
            if aid:
                aid_low = aid.lower()
                if "pass" in aid_low and ("password" in aid_low or "passwd" in aid_low):
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="never_touch_password",
                        tier=AuthTier.TIER_3_NEVER_TOUCH,
                        reason="Tier-3 NEVER TOUCH: password input control detected — user must enter passwords manually",
                    )

        # 3. Single-pass combined lowercase scan with unrolled C-fastsearch prefilter!
        parts: list[str] = []
        if fg_title:
            parts.append(fg_title)
        if matched_uia is not None:
            if matched_uia.name:
                parts.append(matched_uia.name)
            if matched_uia.automation_id:
                parts.append(matched_uia.automation_id)
        if target_text:
            parts.append(target_text)
        if screen_uia:
            s_slice = screen_uia if len(screen_uia) <= 60 else screen_uia[:60]
            # Single-pass list comprehension (inline C LIST_APPEND, zero generator frame)
            parts.extend(
                [
                    (f"{en} passwordbox" if e.control_type == "PasswordBox" else en)
                    for e in s_slice
                    if (en := e.name) or e.control_type == "PasswordBox"
                ]
            )

        if not parts:
            return None
        combined = " | ".join(parts)
        combined_low = combined.lower()

        if _has_never_touch_trigger(combined_low):
            if self._captcha_rx.search(combined):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="never_touch_captcha",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason="Tier-3 NEVER TOUCH: CAPTCHA / human-verification gate detected — user must complete manually",
                )
            if self._pay_pwd_rx.search(combined):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="never_touch_payment_password",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason="Tier-3 NEVER TOUCH: payment password / card PIN / CVV context detected — strictly prohibited",
                )
            if self._general_pwd_rx.search(combined):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="never_touch_password",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason="Tier-3 NEVER TOUCH: password context detected — user must enter passwords manually",
                )

        return None

    def evaluate(
        self,
        *,
        action: Action,
        foreground: ForegroundWindowInfo | None,
        matched_uia: UiaElementInfo | None = None,
        target_text: str = "",
        session_id: str = "",
        screen_uia: list[UiaElementInfo] | None = None,
    ) -> GateDecision:
        """Evaluates an action under One-Time Auth mode (default) or Strict 4-Tier mode (`strict_mode=True`)."""

        # ---- TIER 3: NEVER TOUCH (Passwords, CAPTCHAs, Password Managers, UAC, Consent/HUD — ALWAYS ON!) ----
        never = self._check_never_touch(
            action=action,
            foreground=foreground,
            matched_uia=matched_uia,
            target_text=target_text,
            screen_uia=screen_uia,
        )
        if never is not None:
            return never

        fg_proc = (foreground.process_name or "").strip().lower() if foreground is not None else ""
        fg_title = (foreground.window_title or "") if foreground is not None else ""
        strict_mode = bool(self.config.strict_mode)

        # ---- AUTHORIZATION CHECK: One-Time Authorization (default) vs Legacy Strict 4-Tier ----
        if self.auth_manager is not None:
            if not strict_mode:
                ota_ok, ota_rule, ota_reason = self.auth_manager.check_one_time_write_access(
                    process_name=fg_proc
                )
                if ota_ok:
                    # Authorized by active One-Time Grant (all / allowlist) — skip Tier-1 per-app friction!
                    pass
                elif ota_rule != "not_granted":
                    # Active read_only / out-of-allowlist / expired / revoked -> ALWAYS enforce read-only!
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id=ota_rule,
                        tier=AuthTier.TIER_1_SESSION_GRANT,
                        reason=ota_reason,
                    )
                elif foreground is not None:
                    # No One-Time Grant created yet: guard sensitive apps / login UIs unless legacy session_id passed
                    target_blob = " ".join(
                        s for s in (fg_title, matched_uia.name if matched_uia else "", target_text) if s
                    )
                    tb_low = target_blob.lower()
                    is_login = bool(
                        tb_low
                        and _LOGIN_PREFILTER_RX.search(tb_low) is not None
                        and self._login_rx.search(target_blob)
                    )
                    is_guarded = self.auth_manager.is_guarded_app(fg_proc)
                    if is_login or is_guarded:
                        ok, msg = self.auth_manager.check_tier1_access(
                            session_id=session_id,
                            process_name=fg_proc,
                            requires_login=is_login,
                        )
                        if not ok:
                            return GateDecision(
                                verdict=GateVerdict.DENY,
                                rule_id="tier1_session_required",
                                tier=AuthTier.TIER_1_SESSION_GRANT,
                                reason=msg,
                            )
            elif foreground is not None:
                # Strict 4-Tier Mode: require per-app session_id + explicit allow_login (ignores One-Time Grant!)
                target_blob = " ".join(
                    s for s in (fg_title, matched_uia.name if matched_uia else "", target_text) if s
                )
                tb_low = target_blob.lower()
                is_login = bool(
                    tb_low
                    and _LOGIN_PREFILTER_RX.search(tb_low) is not None
                    and self._login_rx.search(target_blob)
                )
                is_guarded = self.auth_manager.is_guarded_app(fg_proc)
                if is_login or is_guarded:
                    ok, msg = self.auth_manager.check_tier1_access(
                        session_id=session_id,
                        process_name=fg_proc,
                        requires_login=is_login,
                    )
                    if not ok:
                        return GateDecision(
                            verdict=GateVerdict.DENY,
                            rule_id="tier1_session_required",
                            tier=AuthTier.TIER_1_SESSION_GRANT,
                            reason=msg,
                        )

        # ---- 5 REAL DANGER CLASSES (Local-Only Confirmation Modal — NEVER skipped in either mode!) ----
        if isinstance(action, HotkeyAction):
            normalized_keys = frozenset(k.strip().lower() for k in action.keys)
            hotkey_rules = (
                (*ONE_TIME_DANGEROUS_HOTKEYS, *STRICT_ONLY_HIGH_RISK_HOTKEYS)
                if strict_mode
                else ONE_TIME_DANGEROUS_HOTKEYS
            )
            for risky, cat in hotkey_rules:
                if risky.issubset(normalized_keys):
                    combo = "+".join(action.keys)
                    return GateDecision(
                        verdict=GateVerdict.REQUIRE_CONFIRMATION,
                        rule_id="high_risk_hotkey",
                        tier=AuthTier.TIER_2_CONFIRM_EACH,
                        danger_category=cat,
                        reason=f"Confirmation required [{DANGER_CATEGORY_LABELS.get(cat, cat)}]: high-risk hotkey '{combo}'",
                        countdown_ms=self.config.confirmation_countdown_ms,
                    )

        if isinstance(action, TypeTextAction):
            if action.text:
                txt_low = action.text.lower()
                if _DANGER_TYPED_PREFILTER_RX.search(txt_low) is not None:
                    m_typed = self._danger_typed_rx.search(action.text)
                    if m_typed is not None:
                        cat = m_typed.lastgroup or "system_security"
                        return GateDecision(
                            verdict=GateVerdict.REQUIRE_CONFIRMATION,
                            rule_id="high_risk_command_text",
                            tier=AuthTier.TIER_2_CONFIRM_EACH,
                            danger_category=cat,
                            reason=f"Confirmation required [{DANGER_CATEGORY_LABELS.get(cat, cat)}]: high-risk command text '{action.text[:60]}'",
                            countdown_ms=self.config.confirmation_countdown_ms,
                        )
            if fg_proc in SHELL_PROCESSES:
                return GateDecision(
                    verdict=GateVerdict.REQUIRE_CONFIRMATION,
                    rule_id="terminal_input",
                    tier=AuthTier.TIER_2_CONFIRM_EACH,
                    danger_category="system_security",
                    reason=f"Confirmation required [{DANGER_CATEGORY_LABELS['system_security']}]: typing into shell '{foreground.process_name}'",
                    countdown_ms=self.config.confirmation_countdown_ms,
                )

        # Modifying Windows System/Security Settings pages
        if fg_proc in SYSTEM_SETTINGS_PROCESSES and fg_title and self._sys_settings_danger_rx.search(fg_title):
            if isinstance(action, (ClickAction, TypeTextAction)):
                return GateDecision(
                    verdict=GateVerdict.REQUIRE_CONFIRMATION,
                    rule_id="high_risk_system_settings",
                    tier=AuthTier.TIER_2_CONFIRM_EACH,
                    danger_category="system_security",
                    reason=f"Confirmation required [{DANGER_CATEGORY_LABELS['system_security']}]: modifying system/security settings '{fg_title[:60]}'",
                    countdown_ms=self.config.confirmation_countdown_ms,
                )

        if isinstance(action, ClickAction):
            if matched_uia is not None:
                m_name = matched_uia.name
                m_aid = matched_uia.automation_id
                if m_name and not m_aid and not target_text:
                    combined_lbl = m_name.strip()
                else:
                    combined_lbl = " ".join(s for s in (m_name, m_aid, target_text) if s).strip()
            else:
                combined_lbl = target_text.strip() if target_text else ""
            if combined_lbl:
                lbl_low = combined_lbl.lower()
                if _DANGER_TARGET_PREFILTER_RX.search(lbl_low) is not None:
                    if not self._readonly_history_rx.search(combined_lbl):
                        m_tgt = self._danger_target_rx.search(combined_lbl)
                        if m_tgt is not None:
                            cat = m_tgt.lastgroup or "send_message"
                            return GateDecision(
                                verdict=GateVerdict.REQUIRE_CONFIRMATION,
                                rule_id="high_risk_target_label",
                                tier=AuthTier.TIER_2_CONFIRM_EACH,
                                danger_category=cat,
                                reason=f"Confirmation required [{DANGER_CATEGORY_LABELS.get(cat, cat)}]: clicking sensitive control '{combined_lbl[:60]}'",
                                countdown_ms=self.config.confirmation_countdown_ms,
                            )

        # ---- NORMAL OPERATION: ALLOW (ZERO POPUPS!) ----
        return _ALLOW_DECISION
