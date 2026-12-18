from __future__ import annotations

from decimal import Decimal

import pytest

from veripane_brain.fast_path import decompose_cross_app_goal, eval_math_expression, numbers_match_expected
from veripane_brain.nl_planner import extract_math_expression, normalize_asr_text, parse_chinese_number
from veripane_brain.voice import is_stop_phrase
from veripane_core_py.safety import HumanOverrideDetector
from veripane_core_py.win32_types import LLKHF_INJECTED, VK_F8


# 22 genuinely diverse phrasings of the same 3-app intent (notepad + web search + calculator math)
TWENTY_TWO_PHRASINGS = [
    ("01_formal", "在记事本写入「验收通过」，再用Edge搜索上海天气，最后用计算器算25+17", "验收通过", "上海天气", Decimal("42")),
    ("02_fillers", "呃那个，麻烦帮我在记事本里写一句「你好世界」呗，然后用浏览器搜一下人工智能，再算一下 37+58 好吗", "你好世界", "人工智能", Decimal("95")),
    ("03_omitted_apps", "先记一下「周会纪要」，再上网搜一下北京天气，顺便算算 128 乘以 64 等于多少", "周会纪要", "北京天气", Decimal("8192")),
    ("04_inverted_ba", "先算个 144 除以 12 吧，哦对了把「构建全绿」记进记事本里，最后把 Windows DXGI 放浏览器搜一下", "构建全绿", "Windows DXGI", Decimal("12")),
    ("05_spoken_cn_math", "打开记事本写「中文算术」，去必应查一下开源协议，再帮我算一百二十八乘以六十四", "中文算术", "开源协议", Decimal("8192")),
    ("06_zero_punct", "帮我记事本写个测试完成再上网搜一下上海天气顺便算一下二十五加十七", "测试完成", "上海天气", Decimal("42")),
    ("07_search_first", "嗯先去搜搜 Python 3.12 吧，接着帮我算下九十六除以八，最后在记事本留一句「完成打卡」谢谢", "完成打卡", "Python 3.12", Decimal("12")),
    ("08_unquoted", "记事本打一句今天真顺利，浏览器查查大模型路由，计算器算下 91 减 24", "今天真顺利", "大模型路由", Decimal("67")),
    ("09_mixed_zh_en", '在 Notepad write "v3 ready", 用 Edge search "Win32 SendInput", 然后算 45*12', "v3 ready", "Win32 SendInput", Decimal("540")),
    ("10_english", 'Jot down "ship v0.3" in notepad, then search "Windows UI Automation" on Edge, and compute 250-75', "ship v0.3", "Windows UI Automation", Decimal("175")),
    ("11_spoken_parens", "记下来「括号测试」，谷歌搜一下 Rust 异步，算一下括号三加五括号乘四", "括号测试", "Rust 异步", Decimal("32")),
    ("12_spoken_neg", "帮我写个备忘「负数测试」，网上搜搜 VeriPane，再算负十五加三十等于几", "负数测试", "VeriPane", Decimal("15")),
    ("13_spoken_decimal", "记一笔「小数测试」，搜一下高速截屏，再算十二点五乘四是多少", "小数测试", "高速截屏", Decimal("50")),
    ("14_asr_homophone", "打開技術本寫「語音實測」，再用流覽器搜索深圳天氣，最後用記算器算36+64", "語音實測", "深圳天气", Decimal("100")),
    ("15_quote_first", "「倒装句测试」帮我写进记事本里，「桌面智能体」帮我搜一下，还有 19 乘 5 算一下", "倒装句测试", "桌面智能体", Decimal("95")),
    ("16_casual_particles", "哎帮我记一下明天九点开会呀，顺手查查机票价格呗，再来算个 600 除以 25 哈", "明天九点开会", "机票价格", Decimal("24")),
    ("17_telegraphic", "记事本写OK；搜一下CUDA；算88+12", "OK", "CUDA", Decimal("100")),
    ("18_comma_only", "打开记事本输入「逗号分隔」，Edge搜索MCP协议，计算器算7*8", "逗号分隔", "MCP协议", Decimal("56")),
    ("19_macro_trigger", "开始三项验收", "VeriPane v3 验收通过", "VeriPane Windows MCP", Decimal("8192")),
    ("20_macro_colloquial", "呃那个帮我跑一遍三件套验收吧", "VeriPane v3 验收通过", "VeriPane Windows MCP", Decimal("8192")),
    ("21_what_is_math", "麻烦留一句「收工啦」，上网查查上海明天下雨吗，顺便看看 15 乘 15 是多少", "收工啦", "上海明天下雨吗", Decimal("225")),
    ("22_ba_no_quotes", "把今天进度正常存进记事本，用百度搜搜显卡驱动，算三百零五减去四十八", "今天进度正常", "显卡驱动", Decimal("257")),
]


@pytest.mark.parametrize("case_id,sentence,exp_note,exp_query,exp_val", TWENTY_TWO_PHRASINGS)
def test_twenty_two_diverse_phrasings_plan_accurately(
    case_id: str, sentence: str, exp_note: str, exp_query: str, exp_val: Decimal
):
    specs = decompose_cross_app_goal(sentence)
    assert len(specs) == 3, f"{case_id}: expected 3 subtasks, got {[(s.kind, s.params) for s in specs]}"
    by_kind = {s.kind: s for s in specs}
    assert set(by_kind.keys()) == {"notepad_write", "edge_search", "calculator_eval"}, f"{case_id}: {by_kind}"
    assert by_kind["notepad_write"].params["text"] == exp_note, f"{case_id}"
    assert by_kind["edge_search"].params["query"] == exp_query, f"{case_id}"
    expr = by_kind["calculator_eval"].params["expr"]
    actual = eval_math_expression(expr)
    assert actual is not None and numbers_match_expected(str(actual), exp_val), f"{case_id}: expr={expr} -> {actual}"


def test_spoken_chinese_numerals_and_asr_normalization():
    assert parse_chinese_number("二十五") == "25"
    assert parse_chinese_number("一百二十八") == "128"
    assert parse_chinese_number("三百零五") == "305"
    assert parse_chinese_number("十二点五") == "12.5"
    assert parse_chinese_number("两千零二十六") == "2026"
    assert extract_math_expression("算一下一百二十八乘以六十四") == "128*64"
    assert extract_math_expression("计算平方根81") is None
    assert "记事本" in normalize_asr_text("打開技術本寫「保留」")


def test_f8_backup_hardware_emergency_stop():
    det = HumanOverrideDetector(mouse_threshold_px=14, double_esc_window_ms=1000)
    # Injected F8 never trips
    assert det.on_key_event(VK_F8, LLKHF_INJECTED, True, 100) is None
    # Key-up never trips
    assert det.on_key_event(VK_F8, 0, False, 120) is None
    # Single physical F8 press immediately trips
    assert det.on_key_event(VK_F8, 0, True, 150) == "f8_hotkey"


def test_voice_stop_phrase_detection_precision():
    for pos in ("停", "停！", "立刻停止操作", "别动，急停", "暂停一下", "住手别点了", "stop now", "cancel", "halt"):
        assert is_stop_phrase(pos), f"Expected stop phrase: {pos!r}"
    for neg in ("打开记事本写入停留记录", "搜索上海天气", "帮我算 25 加 17", "不要忘记保存文档"):
        assert not is_stop_phrase(neg), f"False positive stop phrase: {neg!r}"
