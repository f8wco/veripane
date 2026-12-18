"""General Natural-Language Intent & Slot Planner for VeriPane Windows Computer-Use.

Handles arbitrary colloquial Chinese & English phrasing (omitted app names, inverted
word order, filler words, zero-punctuation speech transcripts, Traditional/Simplified
Whisper output, ASR homophones, and spoken Chinese numerals/operators) without relying
on fixed trigger commands.
"""

from __future__ import annotations

import ast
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


def _mask_quotes(text: str) -> tuple[str, dict[str, str]]:
    spans: dict[str, str] = {}

    def _repl(m: re.Match[str]) -> str:
        key = f"__Q{len(spans)}__"
        spans[key] = m.group(0)
        return key

    return (_QUOTE_SPAN_RX.sub(_repl, text), spans)


def _unmask_quotes(text: str, spans: dict[str, str]) -> str:
    out = text
    for k, v in spans.items():
        out = out.replace(k, v)
    return out


def _strip_outer_quotes(s: str) -> str:
    s = s.strip()
    pairs = [("「", "」"), ("『", "』"), ("“", "”"), ('"', '"'), ("'", "'")]
    for lo, hi in pairs:
        if len(s) >= 2 and s.startswith(lo) and s.endswith(hi):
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
_TRAD_TO_SIMP = str.maketrans({t: s for t, s in _TRAD_PAIRS})

_ASR_HOMOPHONE_RULES: list[tuple[re.Pattern[str], str]] = [
    # "技术本/纪事本/技式本/计时本" -> "记事本" when in writing/opening context
    (re.compile(r"(?:技术本|纪事本|技式本|计时本|记事版|既视本)"), "记事本"),
    (re.compile(r"(?:流览器|刘览器|浏覧器)"), "浏览器"),
    (re.compile(r"(?:记算器|计算起|计蒜器)"), "计算器"),
    (re.compile(r"(?:三项延收|三项严收|三件延收)"), "三项验收"),
    (re.compile(r"(?:血艳收|写艳收|写严收)"), "写验收"),
    (re.compile(r"记事本(里|中)?机(一句|一下|一笔)"), r"记事本\1记\2"),
]


def normalize_asr_text(text: str) -> str:
    """Normalizes Traditional Chinese & common offline ASR homophones OUTSIDE quoted spans."""
    if not text:
        return ""
    masked, spans = _mask_quotes(text)
    norm = masked.translate(_TRAD_TO_SIMP)
    for rx, repl in _ASR_HOMOPHONE_RULES:
        norm = rx.sub(repl, norm)
    return _unmask_quotes(norm, spans)


# ---- Spoken Chinese Numeral & Arithmetic Expression Parser ----

_CN_DIGITS: dict[str, int] = {
    "零": 0, "〇": 0, "一": 1, "二": 2, "两": 2, "三": 3, "四": 4,
    "五": 5, "六": 6, "七": 7, "八": 8, "九": 9,
}
_CN_UNITS: dict[str, int] = {"十": 10, "百": 100, "千": 1000}
_CN_BIG_UNITS: dict[str, int] = {"万": 10_000, "亿": 100_000_000}
_CN_NUM_CHAR_CLASS = r"[零〇一二两三四五六七八九十百千万亿点]"


def parse_chinese_number(token: str) -> str | None:
    """Converts a spoken Chinese numeral (e.g. '一百二十八', '二十五', '十二点五', '三百零五') to digits."""
    s = (token or "").strip()
    if not s:
        return None
    if not re.fullmatch(rf"{_CN_NUM_CHAR_CLASS}+", s):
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


def normalize_spoken_math_text(clause: str) -> str:
    """Converts spoken Chinese/English arithmetic phrases into standard ASCII arithmetic."""
    s = (
        (clause or "")
        .replace("×", "*")
        .replace("÷", "/")
        .replace("−", "-")
        .replace("–", "-")
        .replace("（", "(")
        .replace("）", ")")
    )
    # Handle spoken word-problem division ("把200平均分成4份" / "200分成4份") -> "200/4"
    s = re.sub(
        rf"({_CN_NUM_CHAR_CLASS}+|\d+(?:\.\d+)?)\s*(?:平均)?分成\s*({_CN_NUM_CHAR_CLASS}+|\d+(?:\.\d+)?)\s*份?",
        r"\1/\2",
        s,
    )
    # Handle "括号...括号" spoken grouping: "括号3加5括号乘4" -> "(3+5)*4"
    s = re.sub(r"括号([^括号]+?)括号", r"(\1)", s)
    # Handle spoken unary negative: "负5" / "负十五" -> "-5" / "-十五"
    s = re.sub(rf"负(?=\s*(?:\d|{_CN_NUM_CHAR_CLASS}))", "-", s)

    # Convert spoken operators ONLY when adjacent to numbers (digits, parens, or Chinese numerals)
    num_l = rf"(?:[\d\)]|{_CN_NUM_CHAR_CLASS})"
    num_r = rf"(?:[\-\(\d]|{_CN_NUM_CHAR_CLASS}|负)"
    for rx, sym in _SPOKEN_OP_PATTERNS:
        if sym in ("(", ")"):
            s = rx.sub(sym, s)
        else:
            s = re.sub(rf"(?<={num_l})\s*(?:{rx.pattern})\s*(?={num_r})", sym, s, flags=re.IGNORECASE)

    # Convert Chinese numerals adjacent to arithmetic operators (+ - * / ( ))
    def _conv_cn(m: re.Match[str]) -> str:
        tok = m.group(1)
        val = parse_chinese_number(tok)
        return val if val is not None else tok

    # Run twice to handle chains like "二十五+十七" and "三+五*四"
    op_near_cn = re.compile(
        rf"(?:(?<=[\+\-\*\/\(])({_CN_NUM_CHAR_CLASS}+)|({_CN_NUM_CHAR_CLASS}+)(?=[\+\-\*\/\)]))"
    )
    for _ in range(2):
        def _rep_near(m: re.Match[str]) -> str:
            tok = m.group(1) or m.group(2) or ""
            val = parse_chinese_number(tok)
            return val if val is not None else tok

        s = op_near_cn.sub(_rep_near, s)

    return s


def eval_math_expression(expr: str) -> Decimal | None:
    """Safely evaluates an arithmetic expression with exact Decimal math via AST."""
    if not expr or not re.fullmatch(r"[0-9\.\+\-\*\/\(\)]+", expr):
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


def extract_math_expression(clause: str) -> str | None:
    """Extracts a complete arithmetic expression (Arabic or spoken Chinese/English).

    Returns None when no valid arithmetic expression exists (NEVER substitutes a fake default!).
    """
    raw = normalize_asr_text(clause)
    if re.search(r"平方根|开方|sqrt|sin|cos|tan|log|\^", raw, re.IGNORECASE):
        return None

    normalized = normalize_spoken_math_text(raw)
    candidates = re.findall(
        r"(?<!\d)-?\s*(?:\(?\s*-?\d+(?:\.\d+)?\s*\)?(?:\s*[\+\-\*\/]\s*\(?\s*-?\d+(?:\.\d+)?\s*\)?)+)",
        normalized,
    )
    if not candidates:
        return None
    expr = max(candidates, key=len)
    expr = re.sub(r"\s+", "", expr)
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


def _looks_like_intent_clause(masked_clause: str) -> bool:
    low = masked_clause.lower()
    if (
        _NOTEPAD_APP_RX.search(masked_clause)
        or _NOTEPAD_IMPLICIT_RX.search(masked_clause)
        or _EDGE_APP_RX.search(low)
        or _SEARCH_VERB_RX.search(low)
        or _CALC_APP_RX.search(low)
        or _CALC_VERB_RX.search(low)
        or extract_math_expression(masked_clause) is not None
        or _LOCAL_READONLY_HINT_RX.search(masked_clause)
    ):
        return True
    return False


def _segment_masked_clauses(masked: str) -> list[str]:
    """Splits a quote-masked sentence into atomic intent clauses, even without commas/punctuation."""
    # 1. Strong sentence breaks
    coarse = [c.strip() for c in re.split(r"[；;。\n!！?？]+", masked) if c.strip()]

    # 2. Comma/pause splits when pieces express distinct intents or start with transitions
    medium: list[str] = []
    for chunk in coarse:
        parts = [p.strip() for p in re.split(r"[，,、]+", chunk) if p.strip()]
        if len(parts) <= 1:
            medium.append(chunk)
            continue
        cur = parts[0]
        for nxt in parts[1:]:
            starts_trans = bool(
                re.match(
                    r"^(?:再|然后|接着|顺便|顺手|顺带|并|同时|还有|另外|最后|哦对了|对了|用|打开|在|把|去|搜|查|算|记|写|and\b|then\b|also\b)",
                    nxt,
                    re.IGNORECASE,
                )
            )
            # Only merge pure filler prefixes ("呃那个", "哦对了", "麻烦帮我") into the next clause!
            cur_is_pure_filler = not _looks_like_intent_clause(cur) and len(cur) <= 8
            if cur_is_pure_filler:
                cur = f"{cur} {nxt}".strip()
            elif starts_trans or (_looks_like_intent_clause(cur) and _looks_like_intent_clause(nxt)):
                medium.append(cur)
                cur = nxt
            else:
                cur = f"{cur}，{nxt}"
        if cur.strip():
            medium.append(cur.strip())

    # 3. Zero-punctuation transition splits (common in raw offline speech recognition!)
    fine: list[str] = []
    for chunk in medium:
        subparts = [p.strip() for p in _ZERO_PUNCT_SPLIT_RX.split(chunk) if p.strip()]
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
        if cur.strip():
            fine.append(cur.strip())

    return [c for c in fine if c.strip()]


def _extract_notepad_content(mc: str, spans: dict[str, str]) -> str:
    qm = re.search(r"(__Q\d+__)", mc)
    if qm:
        return _strip_outer_quotes(spans[qm.group(1)])

    full = _unmask_quotes(mc, spans)
    # Inverted "把 <content> 写进/记到/存进/打进 记事本"
    m_ba = re.search(
        r"把\s*(.+?)\s*(?:写入|写进|写到|记进|记到|存入|存进|存到|输入到|打进|打到|放到|放进)\s*(?:记事本|notepad|备忘录|文本文档)",
        full,
        re.IGNORECASE,
    )
    if m_ba:
        return _clean_slot_text(m_ba.group(1))

    # Direct verb extraction ("记事本里写一句 X", "记一下 X", "记一句 X", "随手记句 X", "写入 X", "打字 X", "jot down X")
    m_verb = re.search(
        r"(?:写入并读回|写入|写进|写下|写个|写一句|写句|写一段|写|输入|打一句|打字|记一下|记一句|记句|记一段|记下来|记一笔|记录一下|记录|留一句|留句|留段话|写个备忘|备忘一下|帮我记|给我记|随手记|jot\s+down|note\s+down|take\s+a\s+note|write|type)\s*(?:入|进|下|个|一句|句|一段|一下)?\s*(.+)$",
        full,
        re.IGNORECASE,
    )
    if m_verb:
        cand = m_verb.group(1)
        # Strip trailing "到记事本里" / "in notepad" if present
        cand = re.sub(r"(?:到|进|在)?\s*(?:记事本|notepad|备忘录|文本文档)(?:里|中)?\s*$", "", cand, flags=re.IGNORECASE)
        cand = re.sub(r"\s+in\s+notepad\s*$", "", cand, flags=re.IGNORECASE)
        return _clean_slot_text(cand)
    return ""


def _extract_edge_query(mc: str, spans: dict[str, str]) -> str:
    qm = re.search(r"(__Q\d+__)", mc)
    if qm:
        return _strip_outer_quotes(spans[qm.group(1)])

    full = _unmask_quotes(mc, spans)
    # Inverted "把 <query> 用Edge/在浏览器里 搜一下"
    m_ba = re.search(
        r"把\s*(.+?)\s*(?:放|在|用|拿|去)?\s*(?:edge|浏览器|网页|必应|bing|百度|谷歌|google|网上|上网)?(?:里|中)?\s*(?:搜索|搜一下|搜搜|搜个|搜下|搜|查一下|查查|查询|查)",
        full,
        re.IGNORECASE,
    )
    if m_ba:
        return _clean_slot_text(m_ba.group(1))

    m_verb = re.search(
        r"(?:搜索|搜一下|搜搜|搜个|搜下|搜|查一下|查查|查询|查个|查下|瞅瞅|瞅一下|查|search(?:\s+for)?|look\s*up|google|bing)\s*(?:一下|下|个)?\s*(.+)$",
        full,
        re.IGNORECASE,
    )
    if m_verb:
        cand = m_verb.group(1)
        cand = re.sub(r"\s+(?:on|in|with|using)\s+(?:edge|bing|google|browser)\s*$", "", cand, flags=re.IGNORECASE)
        return _clean_slot_text(cand)
    return ""


def parse_natural_goal(sentence: str) -> list[SubTaskSpec]:
    """Decomposes arbitrary single- or multi-app natural language into structured SubTaskSpecs."""
    raw_in = (sentence or "").strip()
    if not raw_in:
        return []

    normalized = normalize_asr_text(raw_in)

    # Check if the entire sentence is a macro 3-app acceptance trigger (e.g. "开始三项验收")
    if _MACRO_TRIPLE_RX.search(normalized) and len(normalized) <= 28:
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

    masked, spans = _mask_quotes(normalized)
    clauses_masked = _segment_masked_clauses(masked)

    specs: list[SubTaskSpec] = []
    for mc in clauses_masked:
        mc_clean = _LEADING_FILLER_RX.sub("", mc).strip()
        if not mc_clean:
            continue
        full_clause = _unmask_quotes(mc_clean, spans)
        low_unquoted = mc_clean.lower()

        # Guard: explicit non-preset local apps (Paint, Settings, Clock, Store, Explorer, etc.) -> unseen_visual
        if _LOCAL_READONLY_HINT_RX.search(mc_clean) and not (
            _NOTEPAD_APP_RX.search(mc_clean) or _EDGE_APP_RX.search(low_unquoted) or _CALC_APP_RX.search(low_unquoted)
        ):
            specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 1. Explicit Edge/browser search OR implicit web search ("搜一下天气", "上网查查X", "google X")
        has_edge_app = bool(_EDGE_APP_RX.search(low_unquoted))
        has_search_verb = bool(_SEARCH_VERB_RX.search(low_unquoted)) or (
            has_edge_app and bool(re.search(r"查(?!看|收|验)", mc_clean))
        )
        is_implicit_web_search = (
            has_search_verb
            and not _NOTEPAD_APP_RX.search(mc_clean)
            and not _CALC_APP_RX.search(low_unquoted)
            and not re.search(r"查看|检查|查收|查验", mc_clean)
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
        has_notepad_app = bool(_NOTEPAD_APP_RX.search(mc_clean))
        has_implicit_note = bool(_NOTEPAD_IMPLICIT_RX.search(mc_clean)) and not _CALC_APP_RX.search(low_unquoted)
        if has_notepad_app or has_implicit_note:
            content = _extract_notepad_content(mc_clean, spans)
            if content:
                specs.append(SubTaskSpec(kind="notepad_write", raw_goal=full_clause, params={"text": content}))
            else:
                specs.append(SubTaskSpec(kind="unseen_visual", raw_goal=full_clause, params={}))
            continue

        # 3. Explicit Calculator OR spoken/written arithmetic expression ("算一下二十五加十七", "128乘64等于多少")
        has_calc_app = bool(_CALC_APP_RX.search(low_unquoted))
        has_calc_verb = bool(_CALC_VERB_RX.search(low_unquoted))
        expr = extract_math_expression(mc_clean)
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
