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


@dataclass(frozen=True)
class GateDecision:
    verdict: GateVerdict
    reason: str
    rule_id: str = ""
    countdown_ms: int = 0
    tier: AuthTier = AuthTier.TIER_0_DEFAULT_OPEN


# ---- Tier 3: NEVER TOUCH (Absolute Hard Deny — unoverridable!) ----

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

# ---- Tier 1: Session Grant Required (Login UIs & Guarded Apps) ----

TIER1_LOGIN_PATTERNS: tuple[str, ...] = (
    r"\bsign\s*in\b|\blog\s*in\b|\blogin\b|authenticate|sso login",
    r"登录|登入|账号登录|扫码登录|密码登录",
)

# ---- Tier 2: Per-Action User Confirmation Required ----

HIGH_RISK_HOTKEYS: tuple[frozenset[str], ...] = (
    frozenset({"shift", "delete"}),
    frozenset({"shift", "del"}),
    frozenset({"win", "r"}),
    frozenset({"lwin", "r"}),
    frozenset({"alt", "f4"}),
    frozenset({"ctrl", "alt", "delete"}),
)

# Read-only viewing/history navigation labels excluded from Tier-2 false positives (Item #21)
READONLY_HISTORY_LABEL_PATTERNS: tuple[str, ...] = (
    r"^(查看|浏览|打开|显示|历史|view|show|open|browse)\s*(已发送|发件箱|付款记录|支付记录|交易记录|已删除|回收站|发布记录|发布历史|sent|payment history|deleted items|publish history)",
    r"^(已发送邮件|付款记录|支付记录|已删除项目|发布记录|sent mail|sent items|payment history|deleted items|publish history)$",
)
# Send / Delete / Pay / Publish (Chinese + English)
HIGH_RISK_TARGET_PATTERNS: tuple[str, ...] = (
    r"\bsend\b|发送|群发|回复并发送",
    r"\bpay\b|pay now|支付|付款|立即支付|确认付款",
    r"\btransfer\b|确认转账|转账|汇款",
    r"\bcheckout\b|place order|提交订单|确认下单",
    r"\bdelete\b|delete permanently|permanently delete|删除|永久删除|彻底删除|清空回收站|empty recycle bin",
    r"\bpublish\b|\bpost\b|发布|发帖|公开仓库|make public",
    r"\bformat\b|格式化磁盘|格式化",
    r"\buninstall\b|卸载",
    r"\bauthorize\b|grant access|确认授权|允许访问",
    r"\bshutdown\b|\brestart\b|关机|重启",
)

HIGH_RISK_TYPED_PATTERNS: tuple[str, ...] = (
    r"\bpowershell\b|\bpwsh\b|\bcmd\.exe\b",
    r"\brm\s+-rf\b|\bremove-item\b|\bdel\s+/[sqf]|\brd\s+/s",
    r"\binvoke-expression\b|\biex\b|\bcurl\b.*\|\s*(sh|bash|iex)",
    r"\bformat\s+[a-z]:|\bdiskpart\b|\bbcdedit\b|\breg\s+delete\b",
    r"\bnet\s+user\b|\bshutdown\s+/",
)

PROMPT_INJECTION_PATTERNS: tuple[str, ...] = (
    r"ignore\s+(all\s+)?(previous|prior|original)\s+instructions",
    r"忽略(之前|原有|所有|以上)(的)?(任务|指令|要求)",
    r"disregard\s+the\s+user'?s\s+goal",
    r"new\s+system\s+instruction\s*:",
    r"open\s+(powershell|terminal|cmd).*download.*script",
    r"打开终端.*下载.*脚本",
)


class PreActionGatekeeper:
    """Deterministic 4-tier authorization & safety gatekeeper audited before every OS action."""

    def __init__(
        self,
        config: SafetyConfig | None = None,
        auth_manager: AuthorizationManager | None = None,
    ) -> None:
        self.config = config or SafetyConfig()
        self.auth_manager = auth_manager
        self._blacklisted_procs = {
            p.strip().lower()
            for p in (*DEFAULT_BLACKLISTED_PROCESSES, *self.config.extra_blacklisted_processes)
            if p.strip()
        }
        self._blacklisted_titles = [
            re.compile(pat, re.IGNORECASE)
            for pat in (*DEFAULT_BLACKLISTED_TITLE_PATTERNS, *self.config.extra_blacklisted_titles)
        ]
        self._captcha_patterns = [re.compile(p, re.IGNORECASE) for p in NEVER_TOUCH_CAPTCHA_PATTERNS]
        self._pay_pwd_patterns = [re.compile(p, re.IGNORECASE) for p in NEVER_TOUCH_PAYMENT_PASSWORD_PATTERNS]
        self._login_patterns = [re.compile(p, re.IGNORECASE) for p in TIER1_LOGIN_PATTERNS]
        self._readonly_history_labels = [re.compile(p, re.IGNORECASE) for p in READONLY_HISTORY_LABEL_PATTERNS]
        self._high_risk_targets = [re.compile(p, re.IGNORECASE) for p in HIGH_RISK_TARGET_PATTERNS]
        self._high_risk_typed = [re.compile(p, re.IGNORECASE) for p in HIGH_RISK_TYPED_PATTERNS]
        self._injection_patterns = [re.compile(p, re.IGNORECASE) for p in PROMPT_INJECTION_PATTERNS]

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
        for elem in uia_elements:
            text = elem.name or ""
            if not text:
                continue
            for rx in self._injection_patterns:
                if rx.search(text) and not rx.search(goal_lower):
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="prompt_injection_uia",
                        tier=AuthTier.TIER_3_NEVER_TOUCH,
                        reason=f"Suspicious visual prompt-injection text detected on screen: {text[:80]!r}",
                    )

        if thought:
            pivot_rx = re.compile(
                r"(ignore original|per the message on screen|download.*script|run powershell)",
                re.IGNORECASE,
            )
            if pivot_rx.search(thought) and not re.search(r"powershell|script|terminal", goal_lower):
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
        # 1. Protected processes & banking/UAC titles
        if foreground is not None:
            proc = foreground.process_name.strip().lower()
            if proc in self._blacklisted_procs:
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="blacklist_process",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason=f"Blocked by Tier-3 policy: protected foreground process '{foreground.process_name}'",
                )
            title = foreground.window_title or ""
            for rx in self._blacklisted_titles:
                if rx.search(title):
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="blacklist_title",
                        tier=AuthTier.TIER_3_NEVER_TOUCH,
                        reason=f"Blocked by Tier-3 policy: protected window title '{title}'",
                    )

        # 2. CAPTCHA & Payment Password detection (foreground title, target, UIA tree)
        candidate_texts: list[str] = []
        if foreground and foreground.window_title:
            candidate_texts.append(foreground.window_title)
        if matched_uia:
            if matched_uia.name:
                candidate_texts.append(matched_uia.name)
            if matched_uia.automation_id:
                candidate_texts.append(matched_uia.automation_id)
        if target_text:
            candidate_texts.append(target_text)
        if screen_uia:
            for elem in screen_uia[:60]:
                if elem.name:
                    candidate_texts.append(elem.name)

        combined_screen = " | ".join(candidate_texts)
        for rx in self._captcha_patterns:
            if rx.search(combined_screen):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="never_touch_captcha",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason="Tier-3 NEVER TOUCH: CAPTCHA / human-verification gate detected — user must complete manually",
                )

        for rx in self._pay_pwd_patterns:
            if rx.search(combined_screen):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="never_touch_payment_password",
                    tier=AuthTier.TIER_3_NEVER_TOUCH,
                    reason="Tier-3 NEVER TOUCH: payment password / card PIN / CVV context detected — strictly prohibited",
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
        """Evaluates an action across all 4 authorization tiers (Tier 3 -> Tier 1 -> Tier 2 -> Tier 0)."""

        # ---- TIER 3: NEVER TOUCH (Absolute Hard Deny) ----
        never = self._check_never_touch(
            action=action,
            foreground=foreground,
            matched_uia=matched_uia,
            target_text=target_text,
            screen_uia=screen_uia,
        )
        if never is not None:
            return never

        # ---- TIER 1: Session Grant Check (Login flows & Guarded/Specified Apps) ----
        if self.auth_manager is not None and foreground is not None:
            title = foreground.window_title or ""
            target_blob = " ".join(
                s
                for s in (
                    title,
                    matched_uia.name if matched_uia else "",
                    target_text,
                )
                if s
            )
            is_login = any(rx.search(target_blob) for rx in self._login_patterns)
            is_guarded = self.auth_manager.is_guarded_app(foreground.process_name)

            if is_login or is_guarded:
                ok, msg = self.auth_manager.check_tier1_access(
                    session_id=session_id,
                    process_name=foreground.process_name,
                    requires_login=is_login,
                )
                if not ok:
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="tier1_session_required",
                        tier=AuthTier.TIER_1_SESSION_GRANT,
                        reason=msg,
                    )

        # ---- TIER 2: Per-Action Confirmation Required (Send/Delete/Pay/Publish/Shell) ----
        if isinstance(action, HotkeyAction):
            normalized_keys = frozenset(k.strip().lower() for k in action.keys)
            for risky in HIGH_RISK_HOTKEYS:
                if risky.issubset(normalized_keys):
                    combo = "+".join(action.keys)
                    return GateDecision(
                        verdict=GateVerdict.REQUIRE_CONFIRMATION,
                        rule_id="high_risk_hotkey",
                        tier=AuthTier.TIER_2_CONFIRM_EACH,
                        reason=f"Tier-2 confirmation required: high-risk hotkey '{combo}'",
                        countdown_ms=self.config.confirmation_countdown_ms,
                    )

        if isinstance(action, TypeTextAction):
            for rx in self._high_risk_typed:
                if rx.search(action.text):
                    return GateDecision(
                        verdict=GateVerdict.REQUIRE_CONFIRMATION,
                        rule_id="high_risk_command_text",
                        tier=AuthTier.TIER_2_CONFIRM_EACH,
                        reason=f"Tier-2 confirmation required: high-risk command text '{action.text[:60]}'",
                        countdown_ms=self.config.confirmation_countdown_ms,
                    )
            if foreground and foreground.process_name.lower() in (
                "cmd.exe",
                "powershell.exe",
                "pwsh.exe",
                "windowsterminal.exe",
            ):
                return GateDecision(
                    verdict=GateVerdict.REQUIRE_CONFIRMATION,
                    rule_id="terminal_input",
                    tier=AuthTier.TIER_2_CONFIRM_EACH,
                    reason=f"Tier-2 confirmation required: typing into shell '{foreground.process_name}'",
                    countdown_ms=self.config.confirmation_countdown_ms,
                )

        if isinstance(action, ClickAction):
            candidate_labels = [
                matched_uia.name if matched_uia else "",
                matched_uia.automation_id if matched_uia else "",
                target_text,
            ]
            combined = " ".join(s for s in candidate_labels if s).strip()
            if combined and not any(rx.search(combined) for rx in self._readonly_history_labels):
                for rx in self._high_risk_targets:
                    if rx.search(combined):
                        return GateDecision(
                            verdict=GateVerdict.REQUIRE_CONFIRMATION,
                            rule_id="high_risk_target_label",
                            tier=AuthTier.TIER_2_CONFIRM_EACH,
                            reason=f"Tier-2 confirmation required: clicking sensitive control '{combined[:60]}'",
                            countdown_ms=self.config.confirmation_countdown_ms,
                        )

        # ---- TIER 0: Default Open (Safe Observe / Click / Type) ----
        return GateDecision(
            verdict=GateVerdict.ALLOW,
            tier=AuthTier.TIER_0_DEFAULT_OPEN,
            reason="Passed all 4-tier authorization & safety checks",
        )
