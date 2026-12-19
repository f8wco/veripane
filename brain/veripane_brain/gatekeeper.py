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

_STRICT_DANGEROUS_HOTKEYS: tuple[tuple[frozenset[str], str], ...] = (
    *ONE_TIME_DANGEROUS_HOTKEYS,
    *STRICT_ONLY_HIGH_RISK_HOTKEYS,
)
# Every dangerous hotkey combo strictly requires at least one of these anchor keys + >= 2 keys.
_DANGER_HOTKEY_ANCHORS: frozenset[str] = frozenset({"delete", "del", "r", "f4"})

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


# Pure-ASCII literal prefilters (all codepoints < 128, NO `re.IGNORECASE`):
# Keeping non-ASCII CJK characters OUT of these regexes is critical — in CPython `_sre`, even ONE
# codepoint > 255 disables the C 256-bit first-character bitmap fast-skip and falls back to linear
# NFA backtracking! Splitting pure-ASCII C-bitmap regexes + CJK `PyUnicode_Find` checks gated by
# `s_low.isascii()` (1 C flag check) is 100% mathematically lossless and up to 5x-10x faster!
_TITLE_BLACKLIST_ASCII_TRIGGERS: tuple[str, ...] = (
    "veripane",
    "account control",
    "security",
    "1password",
    "keepass",
    "bitwarden",
    "lastpass",
    "banking",
    "paypal",
    "metamask",
    "phantom",
    "ledger",
    "coinbase",
    "binance",
)
_CAPTCHA_ASCII_TRIGGERS: tuple[str, ...] = (
    "captcha",
    "turnstile",
    "human",
    "robot",
    "challenge",
)
_PASSWORD_ASCII_TRIGGERS: tuple[str, ...] = (
    "password",
    "passwd",
    "passphrase",
    "pin",
    "cvv",
    "cvc",
    "security code",
)
_LOGIN_ASCII_TRIGGERS: tuple[str, ...] = (
    "sign",
    "log",
    "authenticate",
)
_DANGER_TARGET_ASCII_TRIGGERS: tuple[str, ...] = (
    "delete", "recycle", "format",
    "pay", "transfer", "checkout", "order", "buy",
    "send", "publish", "post", "public",
    "authorize", "grant", "shutdown", "restart", "firewall", "defender", "settings", "policy", "reset", "registry",
    "install", "remove", "setup",
)
_DANGER_TARGET_CJK_TRIGGERS: tuple[str, ...] = (
    "删除", "回收站", "格式化",
    "支付", "付款", "转账", "汇款", "订单", "下单", "结算", "购买",
    "发送", "群发", "发布", "发帖", "公开",
    "授权", "允许访问", "关机", "重启", "防火墙", "安全设置", "系统设置", "威胁防护", "组策略", "注册表", "重置此电脑", "关闭保护",
    "安装", "卸载", "移除程序",
)
_DANGER_TYPED_TRIGGERS: tuple[str, ...] = (
    "-rf", "remove-item", "del", "/s", "format", "diskpart",
    "powershell", "pwsh", "cmd.exe", "invoke-expression", "iex", "curl",
    "bcdedit", "reg", "net", "netsh", "set-mppreference", "shutdown",
    "winget", "choco", "msiexec", "scoop", "uninstall",
)

# Backward-compatible combined trigger tuples
_TITLE_BLACKLIST_TRIGGERS: tuple[str, ...] = (
    "veripane 本地",
    *_TITLE_BLACKLIST_ASCII_TRIGGERS[1:],
    "帐户控制",
    "安全中心",
    "银行",
    "支付宝",
    "微信支付",
)
_CAPTCHA_TRIGGERS: tuple[str, ...] = (*_CAPTCHA_ASCII_TRIGGERS, "验证", "机器人")
_PASSWORD_TRIGGERS: tuple[str, ...] = ("密码", "口令", *_PASSWORD_ASCII_TRIGGERS)
_LOGIN_TRIGGERS: tuple[str, ...] = (*_LOGIN_ASCII_TRIGGERS, "登录", "登入")
_DANGER_TARGET_TRIGGERS: tuple[str, ...] = (*_DANGER_TARGET_ASCII_TRIGGERS, *_DANGER_TARGET_CJK_TRIGGERS)

# Pure-ASCII C-bitmap prefilter regexes (100% < 128 chars -> full CPython 256-bit C charset fast-skip!).
# Note: `"veripane 本地"` requires CJK `"本地"` so it lives exclusively in `_has_title_blacklist_trigger`'s
# non-ASCII branch — eliminating false triggers on ordinary ASCII `"VeriPane - GitHub - Microsoft Edge"` windows!
_TITLE_BLACKLIST_ASCII_RX = re.compile(
    "|".join(re.escape(t) for t in _TITLE_BLACKLIST_ASCII_TRIGGERS[1:])
)
_NEVER_TOUCH_ASCII_RX = re.compile(
    "|".join(re.escape(t) for t in (*_CAPTCHA_ASCII_TRIGGERS, *_PASSWORD_ASCII_TRIGGERS))
)
_LOGIN_ASCII_RX = re.compile("|".join(re.escape(t) for t in _LOGIN_ASCII_TRIGGERS))
_DANGER_TARGET_ASCII_RX = re.compile("|".join(re.escape(t) for t in _DANGER_TARGET_ASCII_TRIGGERS))
_DANGER_TYPED_PREFILTER_RX = re.compile("|".join(re.escape(t) for t in _DANGER_TYPED_TRIGGERS))

# Legacy names preserved for compatibility
_TITLE_BLACKLIST_PREFILTER_RX = _TITLE_BLACKLIST_ASCII_RX
_LOGIN_PREFILTER_RX = _LOGIN_ASCII_RX
_DANGER_TARGET_PREFILTER_RX = _DANGER_TARGET_ASCII_RX

_TITLE_BLACKLIST_ASCII_SEARCH = _TITLE_BLACKLIST_ASCII_RX.search
_NEVER_TOUCH_ASCII_SEARCH = _NEVER_TOUCH_ASCII_RX.search
_LOGIN_ASCII_SEARCH = _LOGIN_ASCII_RX.search
_DANGER_TARGET_ASCII_SEARCH = _DANGER_TARGET_ASCII_RX.search
_DANGER_TYPED_PREFILTER_SEARCH = _DANGER_TYPED_PREFILTER_RX.search


def _has_title_blacklist_trigger(s_low: str) -> bool:
    """Lossless unrolled C `PyUnicode_Find` prefilter for Tier-3 window titles (gated by `isascii()`)."""
    if (
        "pass" in s_low
        or "security" in s_low
        or "bank" in s_low
        or "bitwarden" in s_low
        or "paypal" in s_low
        or "account control" in s_low
        or "metamask" in s_low
        or "phantom" in s_low
        or "ledger" in s_low
        or "coinbase" in s_low
        or "binance" in s_low
    ):
        return True
    if s_low.isascii():
        return False
    return (
        "veripane 本地" in s_low
        or "银行" in s_low
        or "支付宝" in s_low
        or "微信支付" in s_low
        or "安全中心" in s_low
        or "帐户控制" in s_low
    )


def _has_never_touch_trigger(s_low: str) -> bool:
    """Lossless unrolled C `PyUnicode_Find` prefilter for CAPTCHA + password terms (gated by `isascii()`)."""
    if (
        "pass" in s_low
        or "pin" in s_low
        or "captcha" in s_low
        or "human" in s_low
        or "robot" in s_low
        or "turnstile" in s_low
        or "challenge" in s_low
        or "cv" in s_low
        or "security code" in s_low
    ):
        return True
    if s_low.isascii():
        return False
    return "密码" in s_low or "验证" in s_low or "口令" in s_low or "机器人" in s_low


def _has_login_trigger(s_low: str) -> bool:
    if "sign" in s_low or "log" in s_low or "authenticate" in s_low:
        return True
    if s_low.isascii():
        return False
    return "登录" in s_low or "登入" in s_low


def _has_danger_target_trigger(s_low: str) -> bool:
    if s_low.isascii():
        return (
            "delete" in s_low
            or "pay" in s_low
            or "send" in s_low
            or "install" in s_low
            or "format" in s_low
            or "publish" in s_low
            or "post" in s_low
            or "transfer" in s_low
            or "checkout" in s_low
            or "order" in s_low
            or "buy" in s_low
            or "recycle" in s_low
            or "public" in s_low
            or "authorize" in s_low
            or "grant" in s_low
            or "shutdown" in s_low
            or "restart" in s_low
            or "firewall" in s_low
            or "defender" in s_low
            or "settings" in s_low
            or "policy" in s_low
            or "reset" in s_low
            or "registry" in s_low
            or "remove" in s_low
            or "setup" in s_low
        )
    for tok in _DANGER_TARGET_CJK_TRIGGERS:
        if tok in s_low:
            return True
    return (
        "delete" in s_low
        or "pay" in s_low
        or "send" in s_low
        or "install" in s_low
        or "format" in s_low
        or "publish" in s_low
        or "post" in s_low
        or "transfer" in s_low
        or "checkout" in s_low
        or "order" in s_low
        or "buy" in s_low
        or "recycle" in s_low
        or "public" in s_low
        or "authorize" in s_low
        or "grant" in s_low
        or "shutdown" in s_low
        or "restart" in s_low
        or "firewall" in s_low
        or "defender" in s_low
        or "settings" in s_low
        or "policy" in s_low
        or "reset" in s_low
        or "registry" in s_low
        or "remove" in s_low
        or "setup" in s_low
    )


def _has_danger_typed_trigger(s_low: str) -> bool:
    """Lossless unrolled C `PyUnicode_Find` prefilter for high-risk shell/CLI command text."""
    return (
        "powershell" in s_low
        or "cmd.exe" in s_low
        or "del" in s_low
        or "format" in s_low
        or "reg" in s_low
        or "net" in s_low
        or "-rf" in s_low
        or "remove-item" in s_low
        or "/s" in s_low
        or "diskpart" in s_low
        or "pwsh" in s_low
        or "invoke-expression" in s_low
        or "iex" in s_low
        or "curl" in s_low
        or "bcdedit" in s_low
        or "set-mppreference" in s_low
        or "shutdown" in s_low
        or "winget" in s_low
        or "choco" in s_low
        or "msiexec" in s_low
        or "scoop" in s_low
        or "uninstall" in s_low
    )


# First character of every anchored `^...` pattern in `READONLY_HISTORY_LABEL_PATTERNS`
_READONLY_HISTORY_FIRST_CHARS: frozenset[str] = frozenset(
    {"查", "浏", "打", "显", "历", "已", "付", "支", "发", "v", "s", "o", "b", "p", "d"}
)


def _compile_union(patterns: tuple[str, ...] | list[str], *, ignore_case: bool = True) -> re.Pattern[str]:
    joined = "|".join(f"(?:{p})" for p in patterns if p)
    return re.compile(joined or r"(?!x)x", re.IGNORECASE if ignore_case else 0)


def _compile_named_categories(
    by_cat: dict[str, tuple[str, ...]], *, ignore_case: bool = True
) -> re.Pattern[str]:
    parts: list[str] = []
    for cat, pats in by_cat.items():
        inner = "|".join(f"(?:{p})" for p in pats if p)
        if inner:
            parts.append(f"(?P<{cat}>{inner})")
    return re.compile("|".join(parts) or r"(?!x)x", re.IGNORECASE if ignore_case else 0)


# Precompiled module-level case-sensitive C regexes (executed directly on already-lowercased strings,
# avoiding both per-instance regex compilation and CPython `_sre` `re.IGNORECASE` case-folding overhead!).
_DEFAULT_BLACKLISTED_TITLE_RX_CS = _compile_union(DEFAULT_BLACKLISTED_TITLE_PATTERNS, ignore_case=False)
_CAPTCHA_RX_CS = _compile_union(NEVER_TOUCH_CAPTCHA_PATTERNS, ignore_case=False)
_PAY_PWD_RX_CS = _compile_union(NEVER_TOUCH_PAYMENT_PASSWORD_PATTERNS, ignore_case=False)
_GENERAL_PWD_RX_CS = _compile_union(NEVER_TOUCH_GENERAL_PASSWORD_PATTERNS, ignore_case=False)
_LOGIN_RX_CS = _compile_union(TIER1_LOGIN_PATTERNS, ignore_case=False)
_READONLY_HISTORY_RX_CS = _compile_union(READONLY_HISTORY_LABEL_PATTERNS, ignore_case=False)
_DANGER_TARGET_RX_CS = _compile_named_categories(DANGER_TARGET_PATTERNS_BY_CATEGORY, ignore_case=False)
_DANGER_TARGET_ASCII_MATCH_RX = _compile_named_categories(
    {cat: (pats[0],) for cat, pats in DANGER_TARGET_PATTERNS_BY_CATEGORY.items()}, ignore_case=False
)
_DANGER_TARGET_CJK_MATCH_RX = _compile_named_categories(
    {cat: (pats[1],) for cat, pats in DANGER_TARGET_PATTERNS_BY_CATEGORY.items()}, ignore_case=False
)
_DANGER_TYPED_RX_CS = _compile_named_categories(DANGER_TYPED_PATTERNS_BY_CATEGORY, ignore_case=False)
_SYS_SETTINGS_DANGER_RX_CS = _compile_union(SYSTEM_SETTINGS_DANGER_PATTERNS, ignore_case=False)
_INJECTION_RX_IC = _compile_union(PROMPT_INJECTION_PATTERNS, ignore_case=True)
_THOUGHT_PIVOT_RX_IC = re.compile(
    r"(ignore original|per the message on screen|download.*script|run powershell)",
    re.IGNORECASE,
)
_GOAL_SHELL_RX_CS = re.compile(r"powershell|script|terminal")

_DEFAULT_BLACKLISTED_TITLE_SEARCH = _DEFAULT_BLACKLISTED_TITLE_RX_CS.search
_CAPTCHA_SEARCH = _CAPTCHA_RX_CS.search
_PAY_PWD_SEARCH = _PAY_PWD_RX_CS.search
_GENERAL_PWD_SEARCH = _GENERAL_PWD_RX_CS.search
_LOGIN_SEARCH = _LOGIN_RX_CS.search
_READONLY_HISTORY_SEARCH = _READONLY_HISTORY_RX_CS.search
_DANGER_TARGET_SEARCH = _DANGER_TARGET_RX_CS.search
_DANGER_TARGET_ASCII_MATCH_SEARCH = _DANGER_TARGET_ASCII_MATCH_RX.search
_DANGER_TARGET_CJK_MATCH_SEARCH = _DANGER_TARGET_CJK_MATCH_RX.search
_DANGER_TYPED_SEARCH = _DANGER_TYPED_RX_CS.search
_SYS_SETTINGS_DANGER_SEARCH = _SYS_SETTINGS_DANGER_RX_CS.search

_DEFAULT_BLACKLISTED_PROCS: frozenset[str] = frozenset(p.strip().lower() for p in DEFAULT_BLACKLISTED_PROCESSES)


def _match_never_touch_text_low(s_low: str) -> GateDecision | None:
    if not _has_never_touch_trigger(s_low):
        return None
    if _CAPTCHA_SEARCH(s_low) is not None:
        return GateDecision(
            verdict=GateVerdict.DENY,
            rule_id="never_touch_captcha",
            tier=AuthTier.TIER_3_NEVER_TOUCH,
            reason="Tier-3 NEVER TOUCH: CAPTCHA / human-verification gate detected — user must complete manually",
        )
    if _PAY_PWD_SEARCH(s_low) is not None:
        return GateDecision(
            verdict=GateVerdict.DENY,
            rule_id="never_touch_payment_password",
            tier=AuthTier.TIER_3_NEVER_TOUCH,
            reason="Tier-3 NEVER TOUCH: payment password / card PIN / CVV context detected — strictly prohibited",
        )
    if _GENERAL_PWD_SEARCH(s_low) is not None:
        return GateDecision(
            verdict=GateVerdict.DENY,
            rule_id="never_touch_password",
            tier=AuthTier.TIER_3_NEVER_TOUCH,
            reason="Tier-3 NEVER TOUCH: password context detected — user must enter passwords manually",
        )
    return None


class PreActionGatekeeper:
    """Fast precompiled deterministic safety gatekeeper supporting One-Time Auth (default) & Strict 4-Tier mode."""

    def __init__(
        self,
        config: SafetyConfig | None = None,
        auth_manager: AuthorizationManager | None = None,
    ) -> None:
        self.config = config or SafetyConfig()
        self.auth_manager = auth_manager
        if self.config.extra_blacklisted_processes:
            self._blacklisted_procs: frozenset[str] = _DEFAULT_BLACKLISTED_PROCS | frozenset(
                p.strip().lower() for p in self.config.extra_blacklisted_processes if p.strip()
            )
        else:
            self._blacklisted_procs = _DEFAULT_BLACKLISTED_PROCS
        self._has_extra_blacklisted_titles = bool(self.config.extra_blacklisted_titles)
        if self._has_extra_blacklisted_titles:
            self._extra_blacklisted_title_rx: re.Pattern[str] | None = _compile_union(
                self.config.extra_blacklisted_titles, ignore_case=True
            )
            self._blacklisted_title_rx = _compile_union(
                (*DEFAULT_BLACKLISTED_TITLE_PATTERNS, *self.config.extra_blacklisted_titles),
                ignore_case=True,
            )
        else:
            self._extra_blacklisted_title_rx = None
            self._blacklisted_title_rx = _DEFAULT_BLACKLISTED_TITLE_RX_CS
        self._captcha_rx = _CAPTCHA_RX_CS
        self._pay_pwd_rx = _PAY_PWD_RX_CS
        self._general_pwd_rx = _GENERAL_PWD_RX_CS
        self._login_rx = _LOGIN_RX_CS
        self._readonly_history_rx = _READONLY_HISTORY_RX_CS
        self._danger_target_rx = _DANGER_TARGET_RX_CS
        self._danger_typed_rx = _DANGER_TYPED_RX_CS
        self._sys_settings_danger_rx = _SYS_SETTINGS_DANGER_RX_CS
        self._injection_rx = _INJECTION_RX_IC
        self._thought_pivot_rx = _THOUGHT_PIVOT_RX_IC
        self._goal_shell_rx = _GOAL_SHELL_RX_CS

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

    def _check_never_touch_ctx(
        self,
        foreground: ForegroundWindowInfo | None,
        matched_uia: UiaElementInfo | None,
        target_text: str,
        screen_uia: list[UiaElementInfo] | None,
    ) -> tuple[GateDecision | None, str, str, str]:
        # 1. Protected processes & banking/UAC/consent titles (O(1) set + C literal bitmap prefilter)
        fg_proc = ""
        fg_title = ""
        fg_title_low = ""
        if foreground is not None:
            raw_proc = foreground.process_name
            if raw_proc:
                fg_proc = raw_proc.strip().lower()
                if fg_proc in self._blacklisted_procs:
                    return (
                        GateDecision(
                            verdict=GateVerdict.DENY,
                            rule_id="blacklist_process",
                            tier=AuthTier.TIER_3_NEVER_TOUCH,
                            reason=f"Blocked by Tier-3 policy: protected foreground process '{raw_proc}'",
                        ),
                        fg_proc,
                        fg_title,
                        fg_title_low,
                    )
            fg_title = foreground.window_title or ""
            if fg_title:
                fg_title_low = fg_title.lower()
                if (
                    _has_title_blacklist_trigger(fg_title_low)
                    and _DEFAULT_BLACKLISTED_TITLE_SEARCH(fg_title_low) is not None
                ) or (
                    self._extra_blacklisted_title_rx is not None
                    and self._extra_blacklisted_title_rx.search(fg_title) is not None
                ):
                    return (
                        GateDecision(
                            verdict=GateVerdict.DENY,
                            rule_id="blacklist_title",
                            tier=AuthTier.TIER_3_NEVER_TOUCH,
                            reason=f"Blocked by Tier-3 policy: protected window title '{fg_title}'",
                        ),
                        fg_proc,
                        fg_title,
                        fg_title_low,
                    )

        # 2. PasswordBox UIA control type / automation_id fast check
        if matched_uia is not None:
            ctype = matched_uia.control_type
            aid = matched_uia.automation_id
            if ctype == "PasswordBox" or (ctype and ctype.lower() == "passwordbox"):
                return (
                    GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="never_touch_password",
                        tier=AuthTier.TIER_3_NEVER_TOUCH,
                        reason="Tier-3 NEVER TOUCH: password input control detected — user must enter passwords manually",
                    ),
                    fg_proc,
                    fg_title,
                    fg_title_low,
                )
            if aid:
                aid_low = aid.lower()
                if "pass" in aid_low and ("password" in aid_low or "passwd" in aid_low):
                    return (
                        GateDecision(
                            verdict=GateVerdict.DENY,
                            rule_id="never_touch_password",
                            tier=AuthTier.TIER_3_NEVER_TOUCH,
                            reason="Tier-3 NEVER TOUCH: password input control detected — user must enter passwords manually",
                        ),
                        fg_proc,
                        fg_title,
                        fg_title_low,
                    )

        # 3. Zero-alloc fast path for the common case (all 87+ read primitives & target-only clicks):
        #    reuses `fg_title_low` directly without list allocation, `" | ".join`, or duplicate `.lower()`!
        if matched_uia is None and not screen_uia:
            if fg_title_low:
                dec = _match_never_touch_text_low(fg_title_low)
                if dec is not None:
                    return (dec, fg_proc, fg_title, fg_title_low)
            if target_text:
                dec = _match_never_touch_text_low(target_text.lower())
                if dec is not None:
                    return (dec, fg_proc, fg_title, fg_title_low)
            return (None, fg_proc, fg_title, fg_title_low)

        # General multi-source path (matched_uia and/or screen_uia present)
        if fg_title_low:
            dec = _match_never_touch_text_low(fg_title_low)
            if dec is not None:
                return (dec, fg_proc, fg_title, fg_title_low)

        parts: list[str] = []
        if matched_uia is not None:
            if matched_uia.name:
                parts.append(matched_uia.name)
            if matched_uia.automation_id:
                parts.append(matched_uia.automation_id)
        if target_text:
            parts.append(target_text)
        if screen_uia:
            s_slice = screen_uia if len(screen_uia) <= 60 else screen_uia[:60]
            parts.extend(
                [
                    (f"{en} passwordbox" if e.control_type == "PasswordBox" else en)
                    for e in s_slice
                    if (en := e.name) or e.control_type == "PasswordBox"
                ]
            )
        if parts:
            dec = _match_never_touch_text_low(" | ".join(parts).lower())
            if dec is not None:
                return (dec, fg_proc, fg_title, fg_title_low)
        return (None, fg_proc, fg_title, fg_title_low)

    def _check_never_touch(
        self,
        *,
        action: Action,
        foreground: ForegroundWindowInfo | None,
        matched_uia: UiaElementInfo | None,
        target_text: str,
        screen_uia: list[UiaElementInfo] | None,
    ) -> GateDecision | None:
        _ = action
        return self._check_never_touch_ctx(foreground, matched_uia, target_text, screen_uia)[0]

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
        never, fg_proc, fg_title, fg_title_low = self._check_never_touch_ctx(
            foreground, matched_uia, target_text, screen_uia
        )
        if never is not None:
            return never

        strict_mode = bool(self.config.strict_mode)

        # ---- AUTHORIZATION CHECK: One-Time Authorization (default) vs Legacy Strict 4-Tier ----
        auth_mgr = self.auth_manager
        if auth_mgr is not None:
            if not strict_mode:
                ota_ok, ota_rule, ota_reason = auth_mgr.check_one_time_write_access(
                    process_name=fg_proc
                )
                if ota_ok:
                    pass
                elif ota_rule != "not_granted":
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id=ota_rule,
                        tier=AuthTier.TIER_1_SESSION_GRANT,
                        reason=ota_reason,
                    )
                elif foreground is not None:
                    tb_low = (
                        f"{fg_title_low} {matched_uia.name.lower() if matched_uia and matched_uia.name else ''} {target_text.lower()}"
                        if (matched_uia is not None or target_text)
                        else fg_title_low
                    )
                    is_login = bool(
                        tb_low
                        and _has_login_trigger(tb_low)
                        and _LOGIN_SEARCH(tb_low) is not None
                    )
                    is_guarded = auth_mgr.is_guarded_app(fg_proc)
                    if is_login or is_guarded:
                        ok, msg = auth_mgr.check_tier1_access(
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
                tb_low = (
                    f"{fg_title_low} {matched_uia.name.lower() if matched_uia and matched_uia.name else ''} {target_text.lower()}"
                    if (matched_uia is not None or target_text)
                    else fg_title_low
                )
                is_login = bool(
                    tb_low
                    and _has_login_trigger(tb_low)
                    and _LOGIN_SEARCH(tb_low) is not None
                )
                is_guarded = auth_mgr.is_guarded_app(fg_proc)
                if is_login or is_guarded:
                    ok, msg = auth_mgr.check_tier1_access(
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
        act_t = type(action)
        is_click = act_t is ClickAction
        is_type = act_t is TypeTextAction
        is_hotkey = act_t is HotkeyAction
        if not (is_click or is_type or is_hotkey):
            is_click = isinstance(action, ClickAction)
            if not is_click:
                is_type = isinstance(action, TypeTextAction)
                if not is_type:
                    is_hotkey = isinstance(action, HotkeyAction)

        # Modifying Windows System/Security Settings pages
        if (
            (is_click or is_type)
            and fg_proc in SYSTEM_SETTINGS_PROCESSES
            and fg_title_low
            and _SYS_SETTINGS_DANGER_SEARCH(fg_title_low) is not None
        ):
            return GateDecision(
                verdict=GateVerdict.REQUIRE_CONFIRMATION,
                rule_id="high_risk_system_settings",
                tier=AuthTier.TIER_2_CONFIRM_EACH,
                danger_category="system_security",
                reason=f"Confirmation required [{DANGER_CATEGORY_LABELS['system_security']}]: modifying system/security settings '{fg_title[:60]}'",
                countdown_ms=self.config.confirmation_countdown_ms,
            )

        if is_click:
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
                if _has_danger_target_trigger(lbl_low):
                    if (
                        lbl_low[0] not in _READONLY_HISTORY_FIRST_CHARS
                        or _READONLY_HISTORY_SEARCH(lbl_low) is None
                    ):
                        if lbl_low.isascii():
                            m_tgt = _DANGER_TARGET_ASCII_MATCH_SEARCH(lbl_low)
                        else:
                            m_tgt = _DANGER_TARGET_CJK_MATCH_SEARCH(lbl_low)
                            if m_tgt is None:
                                m_tgt = _DANGER_TARGET_ASCII_MATCH_SEARCH(lbl_low)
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
            return _ALLOW_DECISION

        if is_type:
            if action.text:
                txt_low = action.text.lower()
                if _has_danger_typed_trigger(txt_low):
                    m_typed = _DANGER_TYPED_SEARCH(txt_low)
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
            return _ALLOW_DECISION

        if is_hotkey:
            keys = action.keys
            n_keys = len(keys)
            if n_keys >= 2:
                # Zero-alloc anchor check: every dangerous hotkey strictly requires at least one anchor key!
                if n_keys == 2:
                    k0 = keys[0].strip().lower()
                    k1 = keys[1].strip().lower()
                    if k0 not in _DANGER_HOTKEY_ANCHORS and k1 not in _DANGER_HOTKEY_ANCHORS:
                        return _ALLOW_DECISION
                    normalized_keys: frozenset[str] = frozenset((k0, k1))
                else:
                    normalized_keys = frozenset(k.strip().lower() for k in keys)
                hotkey_rules = _STRICT_DANGEROUS_HOTKEYS if strict_mode else ONE_TIME_DANGEROUS_HOTKEYS
                for risky, cat in hotkey_rules:
                    if risky.issubset(normalized_keys):
                        combo = "+".join(keys)
                        return GateDecision(
                            verdict=GateVerdict.REQUIRE_CONFIRMATION,
                            rule_id="high_risk_hotkey",
                            tier=AuthTier.TIER_2_CONFIRM_EACH,
                            danger_category=cat,
                            reason=f"Confirmation required [{DANGER_CATEGORY_LABELS.get(cat, cat)}]: high-risk hotkey '{combo}'",
                            countdown_ms=self.config.confirmation_countdown_ms,
                        )

        # ---- NORMAL OPERATION: ALLOW (ZERO POPUPS!) ----
        return _ALLOW_DECISION
