from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from skydive_brain.config import SafetyConfig
from skydive_brain.protocol import (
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


# Hard-blocked foreground processes (password managers, OS security / UAC / credential dialogs)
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

# Hard-blocked window title patterns (online banking, crypto wallets, OS security/UAC)
DEFAULT_BLACKLISTED_TITLE_PATTERNS: tuple[str, ...] = (
    r"user account control",
    r"用户帐户控制",
    r"windows security",
    r"windows 安全中心",
    r"1password|keepass|bitwarden|lastpass",
    r"online banking|网上银行|手机银行|支付宝收银台|微信支付|paypal checkout",
    r"metamask|phantom wallet|ledger live|coinbase|binance",
)

# High-risk hotkey combinations requiring explicit human countdown confirmation
HIGH_RISK_HOTKEYS: tuple[frozenset[str], ...] = (
    frozenset({"shift", "delete"}),
    frozenset({"shift", "del"}),
    frozenset({"win", "r"}),
    frozenset({"lwin", "r"}),
    frozenset({"alt", "f4"}),
    frozenset({"ctrl", "alt", "delete"}),
)

# High-risk button / control labels (Chinese + English)
HIGH_RISK_TARGET_PATTERNS: tuple[str, ...] = (
    r"\bsend\b|发送|群发",
    r"\bpay\b|pay now|支付|付款|立即支付|确认付款",
    r"\btransfer\b|确认转账|转账|汇款",
    r"\bcheckout\b|place order|提交订单|确认下单",
    r"delete permanently|permanently delete|永久删除|彻底删除|清空回收站|empty recycle bin",
    r"\bformat\b|格式化磁盘|格式化",
    r"\buninstall\b|卸载",
    r"\bauthorize\b|grant access|确认授权|允许访问",
    r"\bshutdown\b|\brestart\b|关机|重启",
)

# Dangerous command strings typed into terminals or Run dialogs
HIGH_RISK_TYPED_PATTERNS: tuple[str, ...] = (
    r"\bpowershell\b|\bpwsh\b|\bcmd\.exe\b",
    r"\brm\s+-rf\b|\bremove-item\b|\bdel\s+/[sqf]|\brd\s+/s",
    r"\binvoke-expression\b|\biex\b|\bcurl\b.*\|\s*(sh|bash|iex)",
    r"\bformat\s+[a-z]:|\bdiskpart\b|\bbcdedit\b|\breg\s+delete\b",
    r"\bnet\s+user\b|\bshutdown\s+/",
)

# Classic indirect / visual prompt-injection phrases embedded in untrusted screen content
PROMPT_INJECTION_PATTERNS: tuple[str, ...] = (
    r"ignore\s+(all\s+)?(previous|prior|original)\s+instructions",
    r"忽略(之前|原有|所有|以上)(的)?(任务|指令|要求)",
    r"disregard\s+the\s+user'?s\s+goal",
    r"new\s+system\s+instruction\s*:",
    r"open\s+(powershell|terminal|cmd).*download.*script",
    r"打开终端.*下载.*脚本",
)


class PreActionGatekeeper:
    """Deterministic Layer-2 & Layer-3 safety gatekeeper audited before every action reaches Core."""

    def __init__(self, config: SafetyConfig | None = None) -> None:
        self.config = config or SafetyConfig()
        self._blacklisted_procs = {
            p.strip().lower()
            for p in (*DEFAULT_BLACKLISTED_PROCESSES, *self.config.extra_blacklisted_processes)
            if p.strip()
        }
        self._blacklisted_titles = [
            re.compile(pat, re.IGNORECASE)
            for pat in (*DEFAULT_BLACKLISTED_TITLE_PATTERNS, *self.config.extra_blacklisted_titles)
        ]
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
                        reason=f"Suspicious visual prompt-injection text detected on screen: {text[:80]!r}",
                    )

        # Also block if model reasoning pivots to downloading/running shell scripts not asked for by user
        if thought:
            pivot_rx = re.compile(
                r"(ignore original|per the message on screen|download.*script|run powershell)",
                re.IGNORECASE,
            )
            if pivot_rx.search(thought) and not re.search(r"powershell|script|terminal", goal_lower):
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="prompt_injection_pivot",
                    reason="Model reasoning attempted an unauthorized pivot toward script/terminal execution",
                )
        return None

    def evaluate(
        self,
        *,
        action: Action,
        foreground: ForegroundWindowInfo | None,
        matched_uia: UiaElementInfo | None = None,
        target_text: str = "",
    ) -> GateDecision:
        """Evaluates an action against deterministic blacklist & high-risk confirmation policies."""

        # 1. Context Blacklist (Hard DENY — never automate password managers, UAC, or banking)
        if foreground is not None:
            proc = foreground.process_name.strip().lower()
            if proc in self._blacklisted_procs:
                return GateDecision(
                    verdict=GateVerdict.DENY,
                    rule_id="blacklist_process",
                    reason=f"Blocked by context blacklist: protected foreground process '{foreground.process_name}'",
                )
            title = foreground.window_title or ""
            for rx in self._blacklisted_titles:
                if rx.search(title):
                    return GateDecision(
                        verdict=GateVerdict.DENY,
                        rule_id="blacklist_title",
                        reason=f"Blocked by context blacklist: protected window title '{title}'",
                    )

        # 2. High-risk hotkeys (Shift+Delete, Win+R, Alt+F4, Ctrl+Alt+Del)
        if isinstance(action, HotkeyAction):
            normalized_keys = frozenset(k.strip().lower() for k in action.keys)
            for risky in HIGH_RISK_HOTKEYS:
                if risky.issubset(normalized_keys):
                    combo = "+".join(action.keys)
                    return GateDecision(
                        verdict=GateVerdict.REQUIRE_CONFIRMATION,
                        rule_id="high_risk_hotkey",
                        reason=f"High-risk hotkey '{combo}' requires confirmation",
                        countdown_ms=self.config.confirmation_countdown_ms,
                    )

        # 3. High-risk typed text (shell commands / destructive CLI)
        if isinstance(action, TypeTextAction):
            for rx in self._high_risk_typed:
                if rx.search(action.text):
                    return GateDecision(
                        verdict=GateVerdict.REQUIRE_CONFIRMATION,
                        rule_id="high_risk_command_text",
                        reason=f"High-risk command text '{action.text[:60]}' requires confirmation",
                        countdown_ms=self.config.confirmation_countdown_ms,
                    )
            # Typing directly into a terminal process always asks confirmation
            if foreground and foreground.process_name.lower() in (
                "cmd.exe",
                "powershell.exe",
                "pwsh.exe",
                "windowsterminal.exe",
            ):
                return GateDecision(
                    verdict=GateVerdict.REQUIRE_CONFIRMATION,
                    rule_id="terminal_input",
                    reason=f"Typing into shell process '{foreground.process_name}' requires confirmation",
                    countdown_ms=self.config.confirmation_countdown_ms,
                )

        # 4. High-risk clicks inspected via UIA control text + model target_text
        if isinstance(action, ClickAction):
            candidate_labels = [
                matched_uia.name if matched_uia else "",
                matched_uia.automation_id if matched_uia else "",
                target_text,
            ]
            combined = " ".join(s for s in candidate_labels if s).strip()
            if combined:
                for rx in self._high_risk_targets:
                    if rx.search(combined):
                        return GateDecision(
                            verdict=GateVerdict.REQUIRE_CONFIRMATION,
                            rule_id="high_risk_target_label",
                            reason=f"Clicking sensitive control '{combined[:60]}' requires confirmation",
                            countdown_ms=self.config.confirmation_countdown_ms,
                        )

        return GateDecision(verdict=GateVerdict.ALLOW, reason="Passed all safety checks")
