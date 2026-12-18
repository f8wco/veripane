"""General Natural-Language Intent & Slot Planner for VeriPane Windows Computer-Use.

Handles arbitrary colloquial Chinese & English phrasing (omitted app names, inverted
word order, filler words, zero-punctuation speech transcripts, Traditional/Simplified
Whisper output, ASR homophones, and spoken Chinese numerals/operators) without relying
on fixed trigger commands.
"""

from __future__ import annotations

import ast
from functools import lru_cache
import re
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any


@dataclass(slots=True)
class SubTaskSpec:
    kind: str  # "notepad_write" | "edge_search" | "calculator_eval" | "unseen_visual" | "unsupported"
    raw_goal: str
    params: dict[str, Any] = field(default_factory=dict)


# ---- Quote-Safe Masking ----

_QUOTE_SPAN_RX = re.compile(r"「[^」]*」|『[^』]*』|“[^”]*”|\"[^\"]*\"|'[^']*'")


_OUTER_QUOTE_MAP: dict[str, str] = {"「": "」", "『": "』", "“": "”", '"': '"', "'": "'"}


def _mask_quotes(text: str) -> tuple[str, dict[str, str]]:
    if (
        "「" not in text
        and "『" not in text
        and "“" not in text
        and '"' not in text
        and "'" not in text
    ):
        return (text, {})
    spans: dict[str, str] = {}

    def _repl(m: re.Match[str]) -> str:
        key = f"__Q{len(spans)}__"
        spans[key] = m.group(0)
        return key

    return (_QUOTE_SPAN_RX.sub(_repl, text), spans)


def _unmask_quotes(text: str, spans: dict[str, str]) -> str:
    if not spans or "__Q" not in text:
        return text
    out = text
    for k, v in spans.items():
        if k in out:
            out = out.replace(k, v)
    return out


def _strip_outer_quotes(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and _OUTER_QUOTE_MAP.get(s[0]) == s[-1]:
        return s[1:-1]
    return s


# ---- Traditional->Simplified + Common Offline Whisper ASR Normalization ----

_TRAD_PAIRS = [
    ("開", "开"), ("關", "关"), ("記", "记"), ("紀", "纪"), ("術", "术"), ("瀏", "浏"),
    ("覽", "览"), ("計", "计"), ("寫", "写"), ("並", "并"), ("讀", "读"), ("結", "结"),
    ("後", "后"), ("氣", "气"), ("驗", "验"), ("過", "过"), ("項", "项"), ("個", "个"),
    ("號", "号"), ("嗎", "吗"), ("這", "这"), ("裡", "里"), ("幫", "帮"), ("對", "对"),
    ("時", "时"), ("點", "点"), ("數", "数"), ("為", "为"), ("無", "无"), ("讓", "让"),
    ("說", "说"), ("請", "请"), ("謝", "谢"), ("來", "来"), ("網", "网"), ("頁", "页"),
    ("電", "电"), ("腦", "脑"), ("機", "机"), ("畫", "画"), ("圖", "图"), ("設", "设"),
    ("鐘", "钟"), ("鬧", "闹"), ("詞", "词"), ("語", "语"), ("聲", "声"), ("動", "动"),
    ("給", "给"), ("會", "会"), ("從", "从"), ("發", "发"), ("現", "现"), ("體", "体"),
    ("統", "统"), ("經", "经"), ("進", "进"), ("還", "还"), ("邊", "边"), ("間", "间"),
    ("問", "问"), ("題", "题"), ("門", "门"), ("檔", "档"), ("錄", "录"), ("刪", "删"),
    ("轉", "转"), ("帳", "账"), ("碼", "码"), ("確", "确"), ("認", "认"), ("執", "执"),
    ("檢", "检"), ("測", "测"), ("試", "试"), ("報", "报"), ("總", "总"), ("億", "亿"),
    ("萬", "万"), ("兩", "两"), ("負", "负"), ("餘", "余"), ("尋", "寻"), ("實", "实"),
]
_TRAD_CHAR_MAP: dict[str, str] = {t: s for t, s in _TRAD_PAIRS}
_TRAD_TO_SIMP = str.maketrans(_TRAD_CHAR_MAP)
_TRAD_CHAR_RX = re.compile("[" + "".join(_TRAD_CHAR_MAP.keys()) + "]")

_ASR_HOMOPHONE_RULES: list[tuple[re.Pattern[str], str]] = [
    # "技术本/纪事本/技式本/计时本" -> "记事本" when in writing/opening context
    (re.compile(r"(?:技术本|纪事本|技式本|计时本|记事版|既视本)"), "记事本"),
    (re.compile(r"(?:流览器|刘览器|浏覧器)"), "浏览器"),
    (re.compile(r"(?:记算器|计算起|计蒜器)"), "计算器"),
    (re.compile(r"(?:三项延收|三项严收|三件延收)"), "三项验收"),
    (re.compile(r"(?:血艳收|写艳收|写严收)"), "写验收"),
    (re.compile(r"记事本(里|中)?机(一句|一下|一笔)"), r"记事本\1记\2"),
]


_ASR_HOMOPHONE_MAP = {
    "技术本": "记事本", "纪事本": "记事本", "技式本": "记事本", "计时本": "记事本",
    "记事版": "记事本", "既视本": "记事本",
    "流览器": "浏览器", "刘览器": "浏览器", "浏覧器": "浏览器",
    "记算器": "计算器", "计算起": "计算器", "计蒜器": "计算器",
    "三项延收": "三项验收", "三项严收": "三项验收", "三件延收": "三项验收",
    "血艳收": "写验收", "写艳收": "写验收", "写严收": "写验收",
}
_ASR_HOMOPHONE_COMBINED_RX = re.compile("|".join(re.escape(k) for k in _ASR_HOMOPHONE_MAP))
_ASR_JI_TYPO_RX = re.compile(r"记事本(里|中)?机(一句|一下|一笔)")


def _rep_trad_char(m: re.Match[str]) -> str:
    return _TRAD_CHAR_MAP[m.group(0)]


def _rep_homophone(m: re.Match[str]) -> str:
    return _ASR_HOMOPHONE_MAP[m.group(0)]


def _normalize_and_mask(text: str) -> tuple[str, dict[str, str]]:
    """Single-pass quote mask + Traditional->Simplified & ASR homophone normalization."""
    if not text:
        return ("", {})
    masked, spans = _mask_quotes(text)
    if masked.isascii():
        return (masked, spans)
    norm = _TRAD_CHAR_RX.sub(_rep_trad_char, masked)
    norm = _ASR_HOMOPHONE_COMBINED_RX.sub(_rep_homophone, norm)
    if "机" in norm:
        norm = _ASR_JI_TYPO_RX.sub(r"记事本\1记\2", norm)
    return (norm, spans)


def normalize_asr_text(text: str) -> str:
    """Normalizes Traditional Chinese & common offline ASR homophones OUTSIDE quoted spans."""
    if not text or text.isascii():
        return text or ""
    norm, spans = _normalize_and_mask(text)
    return _unmask_quotes(norm, spans)


# ---- Spoken Chinese Numeral & Arithmetic Expression Parser ----

_CN_DIGITS: dict[str, int] = {
    "零": 0, "〇": 0, "一": 1, "二": 2, "两": 2, "三": 3, "四": 4,
    "五": 5, "六": 6, "七": 7, "八": 8, "九": 9,
}
_CN_UNITS: dict[str, int] = {"十": 10, "百": 100, "千": 1000}
_CN_BIG_UNITS: dict[str, int] = {"万": 10_000, "亿": 100_000_000}
_CN_NUM_CHAR_CLASS = r"[零〇一二两三四五六七八九十百千万亿点]"


_CN_FULLMATCH_RX = re.compile(rf"{_CN_NUM_CHAR_CLASS}+")


@lru_cache(maxsize=512)
def parse_chinese_number(token: str) -> str | None:
    """Converts a spoken Chinese numeral (e.g. '一百二十八', '二十五', '十二点五', '三百零五') to digits."""
    s = (token or "").strip()
    if not s:
        return None
    if not _CN_FULLMATCH_RX.fullmatch(s):
        return None
    # Avoid converting standalone conversational words like "一点"/"一下"/"两下" outside math
    if s in ("点",):
        return None

    parts = s.split("点")
    if len(parts) > 2:
        return None
    int_part = parts[0]
    frac_part = parts[1] if len(parts) == 2 else ""

    def _parse_int(sec: str) -> int:
        if not sec:
            return 0
        # Pure digit sequence like "二零二六"
        if all(c in _CN_DIGITS for c in sec) and len(sec) >= 2 and ("零" in sec or "〇" in sec or len(sec) >= 3):
            return int("".join(str(_CN_DIGITS[c]) for c in sec))

        total = 0
        section = 0
        num = 0
        has_num = False
        for ch in sec:
            if ch in _CN_DIGITS:
                num = _CN_DIGITS[ch]
                has_num = True
            elif ch in _CN_UNITS:
                unit = _CN_UNITS[ch]
                if not has_num:
                    num = 1  # "十五" -> 15
                section += num * unit
                num = 0
                has_num = False
            elif ch in _CN_BIG_UNITS:
                big = _CN_BIG_UNITS[ch]
                section += num
                if section == 0:
                    section = 1
                total += section * big
                section = 0
                num = 0
                has_num = False
            else:
                raise ValueError(ch)
        return total + section + num

    try:
        int_val = _parse_int(int_part)
        if frac_part:
            if not all(c in _CN_DIGITS for c in frac_part):
                return None
            frac_digits = "".join(str(_CN_DIGITS[c]) for c in frac_part)
            return f"{int_val}.{frac_digits}"
        return str(int_val)
    except Exception:
        return None


_SPOKEN_OP_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?:左括号|开括号)"), "("),
    (re.compile(r"(?:右括号|闭括号)"), ")"),
    (re.compile(r"(?:加上|加|plus)", re.IGNORECASE), "+"),
    (re.compile(r"(?:减去|减|minus)", re.IGNORECASE), "-"),
    (re.compile(r"(?:乘以|乘上|乘|multiplied\s+by|times)", re.IGNORECASE), "*"),
    (re.compile(r"(?:除以|除|divided\s+by|over)", re.IGNORECASE), "/"),
]

_CN_NUMBER_TOKEN_RX = re.compile(rf"(?<!\w)({_CN_NUM_CHAR_CLASS}+)(?!\w)")
_MATH_SYMBOL_MAP: dict[str, str] = {"×": "*", "÷": "/", "−": "-", "–": "-", "（": "(", "）": ")"}
_MATH_SYMBOL_TRANS = str.maketrans(_MATH_SYMBOL_MAP)
_MATH_SYMBOL_RX = re.compile("[×÷−–（）]")
_HAS_CN_NUM_RX = re.compile(_CN_NUM_CHAR_CLASS)
_HAS_SPOKEN_OP_RX = re.compile(r"[加减乘除]|plus|minus|times|multiplied|divided|over", re.IGNORECASE)
_SPOKEN_DIV_SHARE_RX = re.compile(
    rf"({_CN_NUM_CHAR_CLASS}+|\d+(?:\.\d+)?)\s*(?:平均)?分成\s*({_CN_NUM_CHAR_CLASS}+|\d+(?:\.\d+)?)\s*份?"
)
_SPOKEN_BRACKET_RX = re.compile(r"括号([^括号]+?)括号")
_SPOKEN_NEG_RX = re.compile(rf"负(?=\s*(?:\d|{_CN_NUM_CHAR_CLASS}))")
_NUM_L_PAT = rf"(?:[\d\)]|{_CN_NUM_CHAR_CLASS})"
_NUM_R_PAT = rf"(?:[\-\(\d]|{_CN_NUM_CHAR_CLASS}|负)"
_SPOKEN_PAREN_RX = re.compile(r"(?:左括号|开括号|右括号|闭括号)")
_SPOKEN_OP_MAP: dict[str, str] = {
    "加上": "+",
    "加": "+",
    "plus": "+",
    "减去": "-",
    "减": "-",
    "minus": "-",
    "乘以": "*",
    "乘上": "*",
    "乘": "*",
    "times": "*",
    "除以": "/",
    "除": "/",
    "over": "/",
}
_SPOKEN_ARITH_BOUNDED_RX = re.compile(
    rf"(?<={_NUM_L_PAT})\s*(加上|加|plus|减去|减|minus|乘以|乘上|乘|multiplied\s+by|times|除以|除|divided\s+by|over)\s*(?={_NUM_R_PAT})",
    re.IGNORECASE,
)
_SPOKEN_EN_ARITH_BOUNDED_RX = re.compile(
    r"(?<=[\d\)])\s*(plus|minus|multiplied\s+by|times|divided\s+by|over)\s*(?=[\-\(\d])",
    re.IGNORECASE,
)
_SPOKEN_EN_OP_RX = re.compile(r"plus|minus|times|multiplied|divided|over", re.IGNORECASE)
_OP_NEAR_CN_RX = re.compile(
    rf"(?:(?<=[\+\-\*\/\(])({_CN_NUM_CHAR_CLASS}+)|({_CN_NUM_CHAR_CLASS}+)(?=[\+\-\*\/\)]))"
)
_MATH_EXPR_FULL_RX = re.compile(r"[0-9\.\+\-\*\/\(\)]+")
_UNSUPPORTED_MATH_RX = re.compile(r"平方根|开方|sqrt|sin|cos|tan|log|\^", re.IGNORECASE)
_MATH_CAND_RX = re.compile(
    r"(?<!\d)-?\s*(?:\(?\s*-?\d+(?:\.\d+)?\s*\)?(?:\s*[\+\-\*\/]\s*\(?\s*-?\d+(?:\.\d+)?\s*\)?)+)"
)
_WS_STRIP_RX = re.compile(r"\s+")


def _rep_spoken_op(m: re.Match[str]) -> str:
    tok = m.group(1)
    mapped = _SPOKEN_OP_MAP.get(tok)
    if mapped is not None:
        return mapped
    low = tok.lower()
    mapped = _SPOKEN_OP_MAP.get(low)
    if mapped is not None:
        return mapped
    if low.startswith("multipl"):
        return "*"
    return "/"


def _rep_spoken_paren(m: re.Match[str]) -> str:
    return "(" if m.group(0)[0] in ("左", "开") else ")"


def _rep_cn_near_op(m: re.Match[str]) -> str:
    tok = m.group(1) or m.group(2) or ""
    val = parse_chinese_number(tok)
    return val if val is not None else tok


_HAS_ANY_NUM_RX = re.compile(rf"[\d{_CN_NUM_CHAR_CLASS[1:-1]}]")
_MATH_OP_CHARS = ("+", "-", "*", "/", "(", ")")


def _rep_math_sym(m: re.Match[str]) -> str:
    return _MATH_SYMBOL_MAP[m.group(0)]


_SPOKEN_ARITH_BOUNDED_LOW_RX = re.compile(
    rf"(?<={_NUM_L_PAT})\s*(加上|加|plus|减去|减|minus|乘以|乘上|乘|multiplied\s+by|times|除以|除|divided\s+by|over)\s*(?={_NUM_R_PAT})"
)
_SPOKEN_EN_ARITH_BOUNDED_LOW_RX = re.compile(
    r"(?<=[\d\)])\s*(plus|minus|multiplied\s+by|times|divided\s+by|over)\s*(?=[\-\(\d])"
)


def normalize_spoken_math_text(clause: str) -> str:
    """Converts spoken Chinese/English arithmetic phrases into standard ASCII arithmetic."""
    if not clause:
        return ""
    if clause.isascii():
        low = clause.lower()
        if (
            "plus" in low
            or "minus" in low
            or "times" in low
            or "multiplied" in low
            or "divided" in low
            or "over" in low
        ):
            return _SPOKEN_EN_ARITH_BOUNDED_LOW_RX.sub(_rep_spoken_op, low)
        return clause

    s = _MATH_SYMBOL_RX.sub(_rep_math_sym, clause)

    if "分成" in s:
        s = _SPOKEN_DIV_SHARE_RX.sub(r"\1/\2", s)
    if "括号" in s:
        s = _SPOKEN_BRACKET_RX.sub(r"(\1)", s)
        if "括号" in s:
            s = _SPOKEN_PAREN_RX.sub(_rep_spoken_paren, s)
    if "负" in s:
        s = _SPOKEN_NEG_RX.sub("-", s)

    has_cn_op = "加" in s or "减" in s or "乘" in s or "除" in s
    if has_cn_op:
        s = _SPOKEN_ARITH_BOUNDED_LOW_RX.sub(_rep_spoken_op, s)
    else:
        s_low = s.lower()
        if (
            "plus" in s_low
            or "minus" in s_low
            or "times" in s_low
            or "multiplied" in s_low
            or "divided" in s_low
            or "over" in s_low
        ):
            s = _SPOKEN_ARITH_BOUNDED_RX.sub(_rep_spoken_op, s)

    if (
        ("+" in s or "-" in s or "*" in s or "/" in s or "(" in s or ")" in s)
        and _HAS_CN_NUM_RX.search(s) is not None
    ):
        # Run up to twice to handle chains like "二十五+十七" and "三+五*四"
        s2 = _OP_NEAR_CN_RX.sub(_rep_cn_near_op, s)
        if s2 != s:
            s = _OP_NEAR_CN_RX.sub(_rep_cn_near_op, s2)
    return s


_SIMPLE_BINOP_RX = re.compile(r"(-?\d+(?:\.\d+)?)([\+\-\*\/])(-?\d+(?:\.\d+)?)")
_MATH_TOKEN_RX = re.compile(r"\d+(?:\.\d+)?|[\+\-\*\/\(\)]")


def _eval_math_recursive_descent(expr: str) -> Decimal | None:
    """Zero-AST recursive-descent Decimal evaluator with exact Python operator precedence."""
    tokens = _MATH_TOKEN_RX.findall(expr)
    if not tokens or "".join(tokens) != expr:
        return None
    n = len(tokens)
    pos = 0

    def _parse_expr() -> Decimal:
        nonlocal pos
        val = _parse_term()
        while pos < n:
            op = tokens[pos]
            if op == "+":
                pos += 1
                val = val + _parse_term()
            elif op == "-":
                pos += 1
                val = val - _parse_term()
            else:
                break
        return val

    def _parse_term() -> Decimal:
        nonlocal pos
        val = _parse_unary()
        while pos < n:
            op = tokens[pos]
            if op == "*":
                pos += 1
                val = val * _parse_unary()
            elif op == "/":
                pos += 1
                rhs = _parse_unary()
                if rhs == 0:
                    raise ZeroDivisionError("division by zero")
                val = val / rhs
            else:
                break
        return val

    def _parse_unary() -> Decimal:
        nonlocal pos
        if pos >= n:
            raise ValueError("unexpected end")
        tok = tokens[pos]
        if tok == "+":
            pos += 1
            return _parse_unary()
        if tok == "-":
            pos += 1
            return -_parse_unary()
        if tok == "(":
            pos += 1
            val = _parse_expr()
            if pos >= n or tokens[pos] != ")":
                raise ValueError("unclosed paren")
            pos += 1
            return val
        if tok in (")", "*", "/"):
            raise ValueError("unexpected operator")
        pos += 1
        return Decimal(tok)

    try:
        res = _parse_expr()
        return res if pos == n else None
    except Exception:
        return None


@lru_cache(maxsize=256)
def eval_math_expression(expr: str) -> Decimal | None:
    """Safely evaluates an arithmetic expression with exact Decimal math (zero AST overhead)."""
    if not expr:
        return None
    # Ultra-fast path for single binary arithmetic (e.g. "128*64", "-12.5/2.5", "720+180")
    sm = _SIMPLE_BINOP_RX.fullmatch(expr)
    if sm is not None:
        a = Decimal(sm.group(1))
        op = sm.group(2)
        b = Decimal(sm.group(3))
        if op == "*":
            return a * b
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if b == 0:
            return None
        return a / b
    if not _MATH_EXPR_FULL_RX.fullmatch(expr):
        return None
    return _eval_math_recursive_descent(expr)


def _has_unsupported_math(raw: str) -> bool:
    if "^" in raw or "平方根" in raw or "开方" in raw:
        return True
    low = raw.lower()
    return "sqrt" in low or "sin" in low or "cos" in low or "tan" in low or "log" in low


def extract_math_expression(clause: str, *, _already_normalized: bool = False) -> str | None:
    """Extracts a complete arithmetic expression (Arabic or spoken Chinese/English).

    Returns None when no valid arithmetic expression exists (NEVER substitutes a fake default!).
    """
    raw = clause if _already_normalized else normalize_asr_text(clause)
    if not _HAS_ANY_NUM_RX.search(raw):
        return None
    if _has_unsupported_math(raw):
        return None

    normalized = normalize_spoken_math_text(raw)
    candidates = _MATH_CAND_RX.findall(normalized)
    if not candidates:
        return None
    expr = candidates[0] if len(candidates) == 1 else max(candidates, key=len)
    if " " in expr or "\t" in expr or "\n" in expr or "\r" in expr:
        expr = _WS_STRIP_RX.sub("", expr)
    if eval_math_expression(expr) is None:
        return None
    return expr


# ---- Flexible Clause Segmentation & Intent/Slot Parsing ----

_MACRO_TRIPLE_RX = re.compile(
    r"(?:开始|启动|执行|跑一遍|跑个|来一套|来个|做一遍|做个)?\s*(?:三项|三件套|三件|三大件)\s*(?:验收|测试|演示|任务)",
    re.IGNORECASE,
)

_ZERO_PUNCT_SPLIT_RX = re.compile(
    r"(?<!^)(?=(?:然后|接着|紧接着|顺便|顺手|顺带|哦对了|对了|还有就是|还有|另外|最后再|最后|并且|同时|"
    r"再帮我|再给我|再用|再把|再打开|再上网|再网上|再搜|再查|再算|再写|再记|再来|再去|and\s+then\s+|then\s+))",
    re.IGNORECASE,
)

_TRAILING_NOISE_RX = re.compile(
    r"(?:\s*(?:并读回结果|并读回|读回结果|读回来|读一下|并保存|保存一下|保存起来|并关闭|关闭掉|"
    r"等于多少|等于几|是多少|得多少|得几|结果是多少|结果是几|"
    r"一下|一下子|呗|吧|呢|哈|呀|啊|好吗|行吗|可以吗|谢谢|谢了|搞定|完事))+\s*[。，,!！?？]*$",
    re.IGNORECASE,
)

_LEADING_FILLER_RX = re.compile(
    r"^(?:[呃嗯啊哦喂哎诶呀嘿]+[\s，,、]*|"
    r"(?:那个|就是说|麻烦你|麻烦|请你|请|能不能|可以|帮我|给我|替我|顺便|顺手|顺带|哦对了|对了|"
    r"还有就是|还有|另外|首先|先|再|然后|接着|紧接着|最后|并且|同时|来|去|直接|"
    r"hey|please|could\s+you|can\s+you|first|then|next|also|finally|and)\s*[，,、]?)+",
    re.IGNORECASE,
)

_LOCAL_READONLY_HINT_RX = re.compile(
    r"(?:系统信息|文件夹|目录|多少个项目|设置里|设置中|控制面板|时钟|闹钟|计时器|秒表|商店|store|截图|画图|mspaint|paint|字符映射|charmap|任务管理器)",
    re.IGNORECASE,
)

_NOTEPAD_APP_RX = re.compile(r"(?:记事本|notepad|备忘录|文本文档|新建文档|新文档)", re.IGNORECASE)
_NOTEPAD_IMPLICIT_RX = re.compile(
    r"(?:记一下|记一句|记句|记一段|记下来|记一笔|留一句|留句|留段话|写个备忘|备忘一下|记录一下|记录|帮我记|给我记|随手记|jot\s+down|note\s+down|take\s+a\s+note)",
    re.IGNORECASE,
)
_EDGE_APP_RX = re.compile(r"(?:edge|浏览器|网页|必应|bing|百度|谷歌|google|上网|网上)", re.IGNORECASE)
_SEARCH_VERB_RX = re.compile(r"(?:搜索|搜一下|搜搜|搜个|搜下|搜|查一下|查查|查询|查个|查下|瞅瞅|瞅一下|search|look\s*up|google|bing)", re.IGNORECASE)
_CALC_APP_RX = re.compile(r"(?:计算器|calculator|\bcalc\b)", re.IGNORECASE)
_CALC_VERB_RX = re.compile(r"(?:算一下|算下|算算|算个|计算|求一下|等于几|等于多少|是多少|compute|calculate|what\s+is)", re.IGNORECASE)


_TRAILING_NOISE_END_CHARS: frozenset[str] = frozenset(
    "果回来下存闭掉少几子呗吧呢哈呀啊吗谢了定事。，,!！?？"
)
_CHA_SEARCH_VERB_RX = re.compile(r"查一下|查查|查询|查个|查下")
_CALC_WORD_LOW_RX = re.compile(r"\bcalc\b")
_LOOKUP_LOW_RX = re.compile(r"look\s*up")
_JOT_NOTE_LOW_RX = re.compile(r"jot\s+down|note\s+down|take\s+a\s+note")
_WHAT_IS_LOW_RX = re.compile(r"what\s+is")


def _has_notepad_app_low(s: str) -> bool:
    return (
        "记事本" in s
        or "notepad" in s
        or "备忘录" in s
        or "文本文档" in s
        or "新建文档" in s
        or "新文档" in s
    )


def _has_edge_app_low(s: str) -> bool:
    return (
        "edge" in s
        or "浏览器" in s
        or "网页" in s
        or "必应" in s
        or "bing" in s
        or "百度" in s
        or "谷歌" in s
        or "google" in s
        or "上网" in s
        or "网上" in s
    )


def _has_calc_app_low(s: str) -> bool:
    return (
        "计算器" in s
        or "calculator" in s
        or ("calc" in s and _CALC_WORD_LOW_RX.search(s) is not None)
    )


def _has_search_verb_low(s: str) -> bool:
    return (
        "搜" in s
        or "search" in s
        or "google" in s
        or "bing" in s
        or ("查" in s and _CHA_SEARCH_VERB_RX.search(s) is not None)
        or ("瞅" in s and ("瞅瞅" in s or "瞅一下" in s))
        or ("look" in s and _LOOKUP_LOW_RX.search(s) is not None)
    )


def _has_notepad_implicit_low(s: str) -> bool:
    if "记" in s and (
        "记一下" in s
        or "记一句" in s
        or "记句" in s
        or "记一段" in s
        or "记下来" in s
        or "记一笔" in s
        or "记录" in s
        or "帮我记" in s
        or "给我记" in s
        or "随手记" in s
    ):
        return True
    if "留" in s and ("留一句" in s or "留句" in s or "留段话" in s):
        return True
    if "备忘" in s and ("写个备忘" in s or "备忘一下" in s):
        return True
    if ("jot" in s or "note" in s) and _JOT_NOTE_LOW_RX.search(s) is not None:
        return True
    return False


def _has_calc_verb_low(s: str) -> bool:
    return (
        ("算" in s and ("算一下" in s or "算下" in s or "算算" in s or "算个" in s or "计算" in s))
        or "求一下" in s
        or "等于几" in s
        or "等于多少" in s
        or "是多少" in s
        or "compute" in s
        or "calculate" in s
        or ("what" in s and _WHAT_IS_LOW_RX.search(s) is not None)
    )


def _has_local_readonly_low(s: str) -> bool:
    return (
        "系统信息" in s
        or "文件夹" in s
        or "目录" in s
        or "多少个项目" in s
        or "设置里" in s
        or "设置中" in s
        or "控制面板" in s
        or "时钟" in s
        or "闹钟" in s
        or "计时器" in s
        or "秒表" in s
        or "商店" in s
        or "store" in s
        or "截图" in s
        or "画图" in s
        or "paint" in s
        or "字符映射" in s
        or "charmap" in s
        or "任务管理器" in s
    )


def _clean_slot_text(raw: str) -> str:
    s = _strip_outer_quotes(raw.strip())
    if s and s[-1] in _TRAILING_NOISE_END_CHARS:
        s = _TRAILING_NOISE_RX.sub("", s).strip(" ，,。.;；:：!！?？")
        s = _strip_outer_quotes(s)
    # Remove leftover colloquial particles like leading "个"/"一句"/"一段"/"下" ONLY when unquoted
    return s.strip()


_ANY_INTENT_HINT_RX = re.compile(
    "|".join(
        (
            _NOTEPAD_APP_RX.pattern,
            _NOTEPAD_IMPLICIT_RX.pattern,
            _EDGE_APP_RX.pattern,
            _SEARCH_VERB_RX.pattern,
            _CALC_APP_RX.pattern,
            _CALC_VERB_RX.pattern,
            _LOCAL_READONLY_HINT_RX.pattern,
        )
    ),
    re.IGNORECASE,
)


def _looks_like_intent_clause(masked_clause: str) -> bool:
    s = masked_clause.lower()
    if (
        _has_notepad_app_low(s)
        or _has_edge_app_low(s)
        or _has_calc_app_low(s)
        or _has_search_verb_low(s)
        or _has_notepad_implicit_low(s)
        or _has_calc_verb_low(s)
        or _has_local_readonly_low(s)
    ):
        return True
    return extract_math_expression(masked_clause, _already_normalized=True) is not None


_COARSE_SPLIT_RX = re.compile(r"[；;。\n!！?？]+")
_COMMA_SPLIT_RX = re.compile(r"[，,、]+")
_TRANS_START_RX = re.compile(
    r"^(?:再|然后|接着|顺便|顺手|顺带|并|同时|还有|另外|最后|哦对了|对了|用|打开|在|把|去|搜|查|算|记|写|and\b|then\b|also\b)",
    re.IGNORECASE,
)
_Q_TOKEN_RX = re.compile(r"(__Q\d+__)")
_NOTEPAD_BA_RX = re.compile(
    r"把\s*(.+?)\s*(?:写入|写进|写到|记进|记到|存入|存进|存到|输入到|打进|打到|放到|放进)\s*(?:记事本|notepad|备忘录|文本文档)",
    re.IGNORECASE,
)
_NOTEPAD_VERB_RX = re.compile(
    r"(?:写入并读回|写入|写进|写下|写个|写一句|写句|写一段|写|输入|打一句|打字|记一下|记一句|记句|记一段|记下来|记一笔|记录一下|记录|留一句|留句|留段话|写个备忘|备忘一下|帮我记|给我记|随手记|jot\s+down|note\s+down|take\s+a\s+note|write|type)\s*(?:入|进|下|个|一句|句|一段|一下)?\s*(.+)$",
    re.IGNORECASE,
)
_NOTEPAD_TRAIL_CN_RX = re.compile(r"(?:到|进|在)?\s*(?:记事本|notepad|备忘录|文本文档)(?:里|中)?\s*$", re.IGNORECASE)
_NOTEPAD_TRAIL_EN_RX = re.compile(r"\s+in\s+notepad\s*$", re.IGNORECASE)
_EDGE_BA_RX = re.compile(
    r"把\s*(.+?)\s*(?:放|在|用|拿|去)?\s*(?:edge|浏览器|网页|必应|bing|百度|谷歌|google|网上|上网)?(?:里|中)?\s*(?:搜索|搜一下|搜搜|搜个|搜下|搜|查一下|查查|查询|查)",
    re.IGNORECASE,
)
_EDGE_VERB_RX = re.compile(
    r"(?:搜索|搜一下|搜搜|搜个|搜下|搜|查一下|查查|查询|查个|查下|瞅瞅|瞅一下|查|search(?:\s+for)?|look\s*up|google|bing)\s*(?:一下|下|个)?\s*(.+)$",
    re.IGNORECASE,
)
_EDGE_TRAIL_EN_RX = re.compile(r"\s+(?:on|in|with|using)\s+(?:edge|bing|google|browser)\s*$", re.IGNORECASE)
_CHA_SEARCH_RX = re.compile(r"查(?!看|收|验)")
_CHA_NON_SEARCH_RX = re.compile(r"查看|检查|查收|查验")


_ZERO_PUNCT_TOKEN_RX = re.compile(
    r"(然后|接着|紧接着|顺便|顺手|顺带|哦对了|对了|还有就是|还有|另外|最后再|最后|并且|同时|"
    r"再帮我|再给我|再用|再把|再打开|再上网|再网上|再搜|再查|再算|再写|再记|再来|再去|and\s+then\s+|then\s+)",
    re.IGNORECASE,
)
# Case-sensitive (`flags=0`) mirrors avoid CPython's Unicode case-folding loop on CJK characters (~4.6x faster!)
_ZERO_PUNCT_TOKEN_LOW_RX = re.compile(_ZERO_PUNCT_TOKEN_RX.pattern)
_LEADING_FILLER_LOW_RX = re.compile(_LEADING_FILLER_RX.pattern)
_TRANS_START_LOW_RX = re.compile(_TRANS_START_RX.pattern)
_NOTEPAD_VERB_LOW_RX = re.compile(_NOTEPAD_VERB_RX.pattern)
_NOTEPAD_TRAIL_CN_LOW_RX = re.compile(_NOTEPAD_TRAIL_CN_RX.pattern)
_NOTEPAD_TRAIL_EN_LOW_RX = re.compile(_NOTEPAD_TRAIL_EN_RX.pattern)
_EDGE_VERB_LOW_RX = re.compile(_EDGE_VERB_RX.pattern)
_EDGE_TRAIL_EN_LOW_RX = re.compile(_EDGE_TRAIL_EN_RX.pattern)


_LEADING_FILLER_FIRST_CHARS: frozenset[str] = frozenset(
    "呃嗯啊哦喂哎诶呀嘿那就像麻请能可帮给替顺对还另首先再然接紧最并同来去直hHpPcCfFtTnNaA"
)


_TRANS_START_FIRST_CHARS: frozenset[str] = frozenset(
    "再然接顺并同还另最哦对用打在把去搜查算记写aAtT"
)


def _split_zero_punct(chunk: str) -> list[str]:
    """Prefix-indexed split equivalent to `_ZERO_PUNCT_SPLIT_RX.split(chunk)` without lookbehind/lookahead."""
    # Only ASCII transitions are `and then ` / `then ` (both contain 't'/'T'); skip .lower() otherwise!
    if "t" in chunk or "T" in chunk:
        low = chunk.lower()
        if len(low) == len(chunk):
            _search = _ZERO_PUNCT_TOKEN_LOW_RX.search
            target = low
        else:
            _search = _ZERO_PUNCT_TOKEN_RX.search
            target = chunk
    else:
        _search = _ZERO_PUNCT_TOKEN_LOW_RX.search
        target = chunk
    m = _search(target, 1)
    if m is None:
        return [chunk]
    out: list[str] = []
    prev = 0
    while m is not None:
        pos = m.start()
        seg = chunk[prev:pos].strip()
        if seg:
            out.append(seg)
        prev = pos
        m = _search(target, m.end())
    tail = chunk[prev:].strip()
    if tail:
        out.append(tail)
    return out


def _segment_masked_clauses(masked: str) -> list[str]:
    """Splits a quote-masked sentence into atomic intent clauses, even without commas/punctuation."""
    # 1. Strong sentence breaks (fast C `in` pre-check skips regex on clean sentences)
    if (
        "；" in masked
        or ";" in masked
        or "。" in masked
        or "\n" in masked
        or "!" in masked
        or "！" in masked
        or "?" in masked
        or "？" in masked
    ):
        coarse = [c.strip() for c in _COARSE_SPLIT_RX.split(masked) if c.strip()]
    else:
        s0 = masked.strip()
        coarse = [s0] if s0 else []

    # 2. Comma/pause splits with single-evaluation `cur_intent` carry-forward
    medium: list[str] = []
    for chunk in coarse:
        if "，" not in chunk and "," not in chunk and "、" not in chunk:
            medium.append(chunk)
            continue
        parts = [p.strip() for p in _COMMA_SPLIT_RX.split(chunk) if p.strip()]
        if len(parts) <= 1:
            medium.append(chunk)
            continue
        cur = parts[0]
        cur_intent: bool | None = None
        _trans_first = _TRANS_START_FIRST_CHARS
        for nxt in parts[1:]:
            if nxt[0] not in _trans_first:
                starts_trans = False
            elif nxt[0] in ("a", "A", "t", "T"):
                nxt_low = nxt.lower()
                starts_trans = (
                    _TRANS_START_LOW_RX.match(nxt_low) is not None
                    if len(nxt_low) == len(nxt)
                    else _TRANS_START_RX.match(nxt) is not None
                )
            else:
                starts_trans = _TRANS_START_LOW_RX.match(nxt) is not None
            # Only merge pure filler prefixes ("呃那个", "哦对了", "麻烦帮我") into the next clause!
            if len(cur) <= 8:
                if cur_intent is None:
                    cur_intent = _looks_like_intent_clause(cur)
                if not cur_intent:
                    cur = f"{cur} {nxt}".strip()
                    cur_intent = None
                    continue
            if starts_trans:
                medium.append(cur)
                cur = nxt
                cur_intent = None
                continue
            if cur_intent is None:
                cur_intent = _looks_like_intent_clause(cur)
            if cur_intent:
                nxt_intent = _looks_like_intent_clause(nxt)
                if nxt_intent:
                    medium.append(cur)
                    cur = nxt
                    cur_intent = True
                    continue
            cur = f"{cur}，{nxt}"
            cur_intent = None
        cur_s = cur.strip()
        if cur_s:
            medium.append(cur_s)

    # 3. Zero-punctuation transition splits (common in raw offline speech recognition!)
    fine: list[str] = []
    for chunk in medium:
        subparts = _split_zero_punct(chunk)
        if len(subparts) <= 1:
            fine.append(chunk)
            continue
        cur = subparts[0]
        cur_intent_z: bool | None = None
        for nxt in subparts[1:]:
            if cur_intent_z is None:
                cur_intent_z = _looks_like_intent_clause(cur)
            if cur_intent_z:
                nxt_intent_z = _looks_like_intent_clause(nxt)
                if nxt_intent_z:
                    fine.append(cur)
                    cur = nxt
                    cur_intent_z = True
                    continue
            cur = f"{cur}{nxt}"
            cur_intent_z = None
        cur_s = cur.strip()
        if cur_s:
            fine.append(cur_s)

    return fine


def _extract_quoted_span(mc: str, spans: dict[str, str]) -> str | None:
    """Zero-regex O(1) lookup of the first `__Q<n>__` placeholder in `mc`."""
    idx = mc.find("__Q")
    if idx < 0:
        return None
    end = mc.find("__", idx + 3)
    if end < 0:
        return None
    tok = mc[idx : end + 2]
    val = spans.get(tok)
    if val is None:
        return None
    return _strip_outer_quotes(val)


def _extract_notepad_content(mc: str, spans: dict[str, str]) -> str:
    if spans:
        q = _extract_quoted_span(mc, spans)
        if q is not None:
            return q

    full = _unmask_quotes(mc, spans) if spans else mc
    if "把" in full:
        m_ba = _NOTEPAD_BA_RX.search(full)
        if m_ba:
            return _clean_slot_text(m_ba.group(1))

    low = full.lower()
    if len(low) == len(full):
        m_verb = _NOTEPAD_VERB_LOW_RX.search(low)
        cand = full[m_verb.start(1) : m_verb.end(1)] if m_verb else ""
    else:
        m_verb = _NOTEPAD_VERB_RX.search(full)
        cand = m_verb.group(1) if m_verb else ""
    if cand:
        c_low = cand.lower()
        if len(c_low) == len(cand):
            if " " in cand:
                m_te = _NOTEPAD_TRAIL_EN_LOW_RX.search(c_low)
                if m_te is not None:
                    cand = cand[: m_te.start()]
                    c_low = c_low[: m_te.start()]
            m_tc = _NOTEPAD_TRAIL_CN_LOW_RX.search(c_low)
            if m_tc is not None:
                cand = cand[: m_tc.start()]
        else:
            if " " in cand:
                cand = _NOTEPAD_TRAIL_EN_RX.sub("", cand)
            cand = _NOTEPAD_TRAIL_CN_RX.sub("", cand)
        return _clean_slot_text(cand)
    return ""


def _extract_edge_query(mc: str, spans: dict[str, str]) -> str:
    if spans:
        q = _extract_quoted_span(mc, spans)
        if q is not None:
            return q

    full = _unmask_quotes(mc, spans) if spans else mc
    if "把" in full:
        m_ba = _EDGE_BA_RX.search(full)
        if m_ba:
            return _clean_slot_text(m_ba.group(1))

    low = full.lower()
    if len(low) == len(full):
        m_verb = _EDGE_VERB_LOW_RX.search(low)
        cand = full[m_verb.start(1) : m_verb.end(1)] if m_verb else ""
    else:
        m_verb = _EDGE_VERB_RX.search(full)
        cand = m_verb.group(1) if m_verb else ""
    if cand:
        if " " in cand:
            c_low = cand.lower()
            if len(c_low) == len(cand):
                m_te = _EDGE_TRAIL_EN_LOW_RX.search(c_low)
                if m_te is not None:
                    cand = cand[: m_te.start()]
            else:
                cand = _EDGE_TRAIL_EN_RX.sub("", cand)
        return _clean_slot_text(cand)
    return ""


def parse_natural_goal(sentence: str) -> list[SubTaskSpec]:
    """Decomposes arbitrary single- or multi-app natural language into structured SubTaskSpecs."""
    raw_in = (sentence or "").strip()
    if not raw_in:
        return []

    masked, spans = _normalize_and_mask(raw_in)

    # Check if the entire sentence is a macro 3-app acceptance trigger (e.g. "开始三项验收")
    if not spans and len(masked) <= 28 and _MACRO_TRIPLE_RX.search(masked) is not None:
        return [
            SubTaskSpec(
                kind="notepad_write",
                raw_goal="记事本写入「VeriPane v3 验收通过」",
                params={"text": "VeriPane v3 验收通过"},
            ),
            SubTaskSpec(
                kind="edge_search",
                raw_goal="用 Edge 搜索「VeriPane Windows MCP」",
                params={"query": "VeriPane Windows MCP"},
            ),
            SubTaskSpec(
                kind="calculator_eval",
                raw_goal="用计算器算 128*64",
                params={"expr": "128*64"},
            ),
        ]
    if spans:
        full_len = len(masked) + sum(len(v) - len(k) for k, v in spans.items())
        if full_len <= 28 and _MACRO_TRIPLE_RX.search(_unmask_quotes(masked, spans)) is not None:
            return [
                SubTaskSpec(
                    kind="notepad_write",
                    raw_goal="记事本写入「VeriPane v3 验收通过」",
                    params={"text": "VeriPane v3 验收通过"},
                ),
                SubTaskSpec(
                    kind="edge_search",
                    raw_goal="用 Edge 搜索「VeriPane Windows MCP」",
                    params={"query": "VeriPane Windows MCP"},
                ),
                SubTaskSpec(
                    kind="calculator_eval",
                    raw_goal="用计算器算 128*64",
                    params={"expr": "128*64"},
                ),
            ]

    clauses_masked = _segment_masked_clauses(masked)

    specs: list[SubTaskSpec] = []
    _filler_first = _LEADING_FILLER_FIRST_CHARS
    _filler_low_match = _LEADING_FILLER_LOW_RX.match
    _filler_sub = _LEADING_FILLER_RX.sub
    for mc in clauses_masked:
        if mc and mc[0] in _filler_first:
            mc_l0 = mc.lower()
            if len(mc_l0) == len(mc):
                fm = _filler_low_match(mc_l0)
                mc_clean = mc[fm.end() :].strip() if fm is not None else mc
            else:
                mc_clean = _filler_sub("", mc).strip()
        else:
            mc_clean = mc
        if not mc_clean:
            continue
        full_clause = _unmask_quotes(mc_clean, spans) if spans else mc_clean
        mc_low = mc_clean.lower()

        has_notepad_app = _has_notepad_app_low(mc_low)
        has_edge_app = _has_edge_app_low(mc_low)
        has_calc_app = _has_calc_app_low(mc_low)

        # Guard: explicit non-preset local apps (Paint, Settings, Clock, Store, Explorer, etc.) -> unseen_visual
        if (
            not has_notepad_app
            and not has_edge_app
            and not has_calc_app
            and _has_local_readonly_low(mc_low)
        ):
            specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 1. Explicit Edge/browser search OR implicit web search ("搜一下天气", "上网查查X", "google X")
        has_cha = "查" in mc_low
        has_search_verb = _has_search_verb_low(mc_low) or (
            has_edge_app and has_cha and _CHA_SEARCH_RX.search(mc_low) is not None
        )
        is_implicit_web_search = (
            has_search_verb
            and not has_notepad_app
            and not has_calc_app
            and (not has_cha or _CHA_NON_SEARCH_RX.search(mc_low) is None)
        )
        if (has_edge_app and has_search_verb) or is_implicit_web_search:
            query = _extract_edge_query(mc_clean, spans)
            if query:
                specs.append(SubTaskSpec(kind="edge_search", raw_goal=full_clause, params={"query": query}))
            else:
                specs.append(
                    SubTaskSpec(kind="unsupported", raw_goal=full_clause, params={"reason": "Missing search query"})
                )
            continue

        # 2. Explicit Notepad OR implicit quick-note ("记一下「...」", "帮我留一句...", "jot down ...")
        has_implicit_note = (not has_calc_app) and _has_notepad_implicit_low(mc_low)
        if has_notepad_app or has_implicit_note:
            content = _extract_notepad_content(mc_clean, spans)
            if content:
                specs.append(SubTaskSpec(kind="notepad_write", raw_goal=full_clause, params={"text": content}))
            else:
                specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 3. Explicit Calculator OR spoken/written arithmetic expression ("算一下二十五加十七", "128乘64等于多少")
        expr = extract_math_expression(mc_clean, _already_normalized=True)
        has_calc_verb = _has_calc_verb_low(mc_low) if (not has_calc_app and expr is not None) else False
        if has_calc_app or (has_calc_verb and expr is not None) or (expr is not None and len(mc_clean) <= 28):
            if expr is not None:
                specs.append(SubTaskSpec(kind="calculator_eval", raw_goal=full_clause, params={"expr": expr}))
            else:
                specs.append(
                    SubTaskSpec(
                        kind="unsupported",
                        raw_goal=full_clause,
                        params={
                            "reason": (
                                f"No supported arithmetic expression found in {full_clause!r} "
                                "(refusing to substitute a default expression)"
                            )
                        },
                    )
                )
            continue

        # 4. Any other app / open-ended visual task -> Vision + UIA pipeline
        specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))

    return specs
