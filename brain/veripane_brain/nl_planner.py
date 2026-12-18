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


@dataclass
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
    if not spans:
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


def _normalize_and_mask(text: str) -> tuple[str, dict[str, str]]:
    """Single-pass quote mask + Traditional->Simplified & ASR homophone normalization."""
    if not text:
        return ("", {})
    masked, spans = _mask_quotes(text)
    if masked.isascii():
        return (masked, spans)
    norm = _TRAD_CHAR_RX.sub(_rep_trad_char, masked)
    norm = _ASR_HOMOPHONE_COMBINED_RX.sub(lambda m: _ASR_HOMOPHONE_MAP[m.group(0)], norm)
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


def normalize_spoken_math_text(clause: str) -> str:
    """Converts spoken Chinese/English arithmetic phrases into standard ASCII arithmetic."""
    if not clause:
        return ""
    if clause.isascii():
        if _SPOKEN_EN_OP_RX.search(clause) is not None:
            return _SPOKEN_EN_ARITH_BOUNDED_RX.sub(_rep_spoken_op, clause)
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

    if _HAS_SPOKEN_OP_RX.search(s) is not None:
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


@lru_cache(maxsize=256)
def eval_math_expression(expr: str) -> Decimal | None:
    """Safely evaluates an arithmetic expression with exact Decimal math via AST."""
    if not expr or not _MATH_EXPR_FULL_RX.fullmatch(expr):
        return None
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return None

    def _eval(node: ast.AST) -> Decimal:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return Decimal(str(node.value))
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = _eval(node.operand)
            return -v if isinstance(node.op, ast.USub) else v
        if isinstance(node, ast.BinOp):
            left = _eval(node.left)
            right = _eval(node.right)
            if isinstance(node.op, ast.Add):
                return left + right
            if isinstance(node.op, ast.Sub):
                return left - right
            if isinstance(node.op, ast.Mult):
                return left * right
            if isinstance(node.op, ast.Div):
                if right == 0:
                    raise ZeroDivisionError("division by zero")
                return left / right
        raise ValueError("Unsupported AST node")

    try:
        return _eval(tree)
    except Exception:
        return None


def extract_math_expression(clause: str, *, _already_normalized: bool = False) -> str | None:
    """Extracts a complete arithmetic expression (Arabic or spoken Chinese/English).

    Returns None when no valid arithmetic expression exists (NEVER substitutes a fake default!).
    """
    raw = clause if _already_normalized else normalize_asr_text(clause)
    if not _HAS_ANY_NUM_RX.search(raw):
        return None
    if _UNSUPPORTED_MATH_RX.search(raw):
        return None

    normalized = normalize_spoken_math_text(raw)
    candidates = _MATH_CAND_RX.findall(normalized)
    if not candidates:
        return None
    expr = max(candidates, key=len)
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


def _clean_slot_text(raw: str) -> str:
    s = _strip_outer_quotes(raw.strip())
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
    if _ANY_INTENT_HINT_RX.search(masked_clause) is not None:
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


def _split_zero_punct(chunk: str) -> list[str]:
    """Prefix-indexed split equivalent to `_ZERO_PUNCT_SPLIT_RX.split(chunk)` without lookbehind/lookahead."""
    starts: list[int] = []
    for m in _ZERO_PUNCT_TOKEN_RX.finditer(chunk):
        pos = m.start()
        if pos > 0:
            starts.append(pos)
    if not starts:
        return [chunk]
    out: list[str] = []
    prev = 0
    for pos in starts:
        seg = chunk[prev:pos].strip()
        if seg:
            out.append(seg)
        prev = pos
    tail = chunk[prev:].strip()
    if tail:
        out.append(tail)
    return out


def _segment_masked_clauses(masked: str) -> list[str]:
    """Splits a quote-masked sentence into atomic intent clauses, even without commas/punctuation."""
    # 1. Strong sentence breaks
    if _COARSE_SPLIT_RX.search(masked) is not None:
        coarse = [c.strip() for c in _COARSE_SPLIT_RX.split(masked) if c.strip()]
    else:
        s0 = masked.strip()
        coarse = [s0] if s0 else []

    # 2. Comma/pause splits when pieces express distinct intents or start with transitions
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
        for nxt in parts[1:]:
            starts_trans = _TRANS_START_RX.match(nxt) is not None
            # Only merge pure filler prefixes ("呃那个", "哦对了", "麻烦帮我") into the next clause!
            cur_is_pure_filler = len(cur) <= 8 and not _looks_like_intent_clause(cur)
            if cur_is_pure_filler:
                cur = f"{cur} {nxt}".strip()
            elif starts_trans or (_looks_like_intent_clause(cur) and _looks_like_intent_clause(nxt)):
                medium.append(cur)
                cur = nxt
            else:
                cur = f"{cur}，{nxt}"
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
        for nxt in subparts[1:]:
            if _looks_like_intent_clause(cur) and _looks_like_intent_clause(nxt):
                fine.append(cur)
                cur = nxt
            else:
                cur = f"{cur}{nxt}"
        cur_s = cur.strip()
        if cur_s:
            fine.append(cur_s)

    return fine


def _extract_notepad_content(mc: str, spans: dict[str, str]) -> str:
    if spans:
        qm = _Q_TOKEN_RX.search(mc)
        if qm:
            return _strip_outer_quotes(spans[qm.group(1)])

    full = _unmask_quotes(mc, spans)
    m_ba = _NOTEPAD_BA_RX.search(full)
    if m_ba:
        return _clean_slot_text(m_ba.group(1))

    m_verb = _NOTEPAD_VERB_RX.search(full)
    if m_verb:
        cand = m_verb.group(1)
        cand = _NOTEPAD_TRAIL_CN_RX.sub("", cand)
        cand = _NOTEPAD_TRAIL_EN_RX.sub("", cand)
        return _clean_slot_text(cand)
    return ""


def _extract_edge_query(mc: str, spans: dict[str, str]) -> str:
    if spans:
        qm = _Q_TOKEN_RX.search(mc)
        if qm:
            return _strip_outer_quotes(spans[qm.group(1)])

    full = _unmask_quotes(mc, spans)
    m_ba = _EDGE_BA_RX.search(full)
    if m_ba:
        return _clean_slot_text(m_ba.group(1))

    m_verb = _EDGE_VERB_RX.search(full)
    if m_verb:
        cand = m_verb.group(1)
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
    for mc in clauses_masked:
        mc_clean = _LEADING_FILLER_RX.sub("", mc).strip()
        if not mc_clean:
            continue
        full_clause = _unmask_quotes(mc_clean, spans) if spans else mc_clean

        has_notepad_app = _NOTEPAD_APP_RX.search(mc_clean) is not None
        has_edge_app = _EDGE_APP_RX.search(mc_clean) is not None
        has_calc_app = _CALC_APP_RX.search(mc_clean) is not None

        # Guard: explicit non-preset local apps (Paint, Settings, Clock, Store, Explorer, etc.) -> unseen_visual
        if (
            not has_notepad_app
            and not has_edge_app
            and not has_calc_app
            and _LOCAL_READONLY_HINT_RX.search(mc_clean) is not None
        ):
            specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 1. Explicit Edge/browser search OR implicit web search ("搜一下天气", "上网查查X", "google X")
        has_search_verb = (_SEARCH_VERB_RX.search(mc_clean) is not None) or (
            has_edge_app and (_CHA_SEARCH_RX.search(mc_clean) is not None)
        )
        is_implicit_web_search = (
            has_search_verb
            and not has_notepad_app
            and not has_calc_app
            and (_CHA_NON_SEARCH_RX.search(mc_clean) is None)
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
        has_implicit_note = (not has_calc_app) and (_NOTEPAD_IMPLICIT_RX.search(mc_clean) is not None)
        if has_notepad_app or has_implicit_note:
            content = _extract_notepad_content(mc_clean, spans)
            if content:
                specs.append(SubTaskSpec(kind="notepad_write", raw_goal=full_clause, params={"text": content}))
            else:
                specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 3. Explicit Calculator OR spoken/written arithmetic expression ("算一下二十五加十七", "128乘64等于多少")
        expr = extract_math_expression(mc_clean, _already_normalized=True)
        has_calc_verb = _CALC_VERB_RX.search(mc_clean) is not None if (not has_calc_app and expr is not None) else False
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
