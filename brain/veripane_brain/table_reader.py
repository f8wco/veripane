"""17th Zero-Coordinate Semantic Primitive: `read_table` (Structured 2D Table / Grid / List Extraction).

Extracts tabular rows and header-keyed records directly from any Windows table, ListView, DataGrid,
Explorer list, System Info (`msinfo32.exe`), or zero-UIA PDF/Canvas grid with zero vision-LLM tokens:

- Clusters COM UIA cells (and/or offline `Windows.Media.Ocr` boxes when `source="ocr"` or when
  `source="auto"` detects single-column Win32 ListViews or sparse UIA) by vertical row center
  (`row_tolerance_norm`), sorting cells left-to-right within each row.
- Automatically detects column headers (`HeaderItem` or first multi-column row when `include_headers=True`)
  and emits both `rows: list[list[str]]` and `records: list[dict[str, str]]`.
- Strict privacy guarantees: Tier-3 sensitive windows are hard-blocked & redacted (`rows=[]`), and
  any individual cell matching high-confidence secret patterns is replaced with `"[REDACTED]"`.
"""

from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from veripane_brain.auth import AuthTier
from veripane_brain.clipboard_ops import contains_sensitive_secret
from veripane_brain.gatekeeper import PreActionGatekeeper
from veripane_brain.protocol import ClickAction, UiaElementInfo

_VALID_TABLE_SOURCES = frozenset({"auto", "uia", "ocr"})
_VALID_TABLE_MATCH_MODES = frozenset({"contains", "exact", "regex"})

_TABLE_CELL_TYPES = frozenset(
    {
        "DataItem",
        "ListItem",
        "TreeItem",
        "HeaderItem",
        "Text",
        "Edit",
        "Hyperlink",
        "CheckBox",
        "ComboBox",
        "Custom",
    }
)
_CHROME_SKIP_LOW = frozenset(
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


_OBJ_NEW = object.__new__


@dataclass(frozen=True, slots=True)
class ReadTableSpec:
    source: str = "auto"  # "auto" | "uia" | "ocr"
    max_rows: int = 50
    row_tolerance_norm: int = 10
    filter: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    include_headers: bool = True
    require_match: bool = False
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


_RT_S0 = ReadTableSpec.source.__set__
_RT_S1 = ReadTableSpec.max_rows.__set__
_RT_S2 = ReadTableSpec.row_tolerance_norm.__set__
_RT_S3 = ReadTableSpec.filter.__set__
_RT_S4 = ReadTableSpec.match_mode.__set__
_RT_S5 = ReadTableSpec.include_headers.__set__
_RT_S6 = ReadTableSpec.require_match.__set__
_RT_S7 = ReadTableSpec.compiled_regex.__set__


def _new_read_table_spec(
    source: str,
    max_rows: int,
    row_tolerance_norm: int,
    filter_s: str,
    match_mode: str,
    include_headers: bool,
    require_match: bool,
    compiled_regex: re.Pattern[str] | None,
    _new: Any = _OBJ_NEW,
    _cls: Any = ReadTableSpec,
    _s0: Any = _RT_S0,
    _s1: Any = _RT_S1,
    _s2: Any = _RT_S2,
    _s3: Any = _RT_S3,
    _s4: Any = _RT_S4,
    _s5: Any = _RT_S5,
    _s6: Any = _RT_S6,
    _s7: Any = _RT_S7,
) -> ReadTableSpec:
    obj = _new(_cls)
    _s0(obj, source)
    _s1(obj, max_rows)
    _s2(obj, row_tolerance_norm)
    _s3(obj, filter_s)
    _s4(obj, match_mode)
    _s5(obj, include_headers)
    _s6(obj, require_match)
    _s7(obj, compiled_regex)
    return obj


@dataclass(slots=True)
class ReadTableOutcome:
    ok: bool
    status: str  # "ok" | "no_match" | "denied" | "blocked_by_emergency_stop"
    source_used: str = ""
    headers: list[str] = field(default_factory=list)
    rows: list[list[str]] = field(default_factory=list)
    records: list[dict[str, str]] = field(default_factory=list)
    row_count: int = 0
    column_count: int = 0
    redacted: bool = False
    redacted_cells: int = 0
    error_code: str = ""
    tier: str = AuthTier.TIER_0_DEFAULT_OPEN.value
    rule_id: str = ""
    reason: str = ""
    elapsed_ms: float = 0.0
    blocked_by_emergency_stop: bool = False
    last_uia: Any = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "source_used": self.source_used,
            "headers": self.headers,
            "rows": self.rows,
            "records": self.records,
            "row_count": self.row_count,
            "column_count": self.column_count,
            "redacted": self.redacted,
            "redacted_cells": self.redacted_cells,
            "elapsed_ms": self.elapsed_ms,
        }


_READ_TABLE_ALLOWED = frozenset(
    (
        "kind",
        "source",
        "max_rows",
        "row_tolerance_norm",
        "filter",
        "match_mode",
        "include_headers",
        "require_match",
    )
)


def parse_read_table_spec(raw: dict[str, Any], *, index: int = 0) -> ReadTableSpec:
    """Strictly validates a `read_table` action item before batch step 1 executes."""
    if type(raw) is not dict and not isinstance(raw, dict):
        raise ValueError(f"Validation failed at 'actions[{index}]': expected object")

    if not (raw.keys() <= _READ_TABLE_ALLOWED):
        extra = sorted(raw.keys() - _READ_TABLE_ALLOWED)
        raise ValueError(f"Validation failed at 'actions[{index}].{extra[0]}': unknown field '{extra[0]}'")

    if len(raw) <= (1 if "kind" in raw else 0):
        return _new_read_table_spec("auto", 50, 10, "", "contains", True, False, None)

    if len(raw) == 2 and "kind" in raw and "max_rows" in raw:
        mr = raw["max_rows"]
        if (type(mr) is not int and (isinstance(mr, bool) or not isinstance(mr, int))) or mr < 1 or mr > 200:
            raise ValueError(f"Validation failed at 'actions[{index}].max_rows': integer in [1, 200] required")
        return _new_read_table_spec(
            "auto", mr if type(mr) is int else int(mr), 10, "", "contains", True, False, None
        )

    source = "auto"
    if "source" in raw:
        source = raw["source"]
        if (type(source) is not str and not isinstance(source, str)) or source not in _VALID_TABLE_SOURCES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].source': must be one of {sorted(_VALID_TABLE_SOURCES)}"
            )

    max_rows = 50
    if "max_rows" in raw:
        mr = raw["max_rows"]
        if (type(mr) is not int and (isinstance(mr, bool) or not isinstance(mr, int))) or mr < 1 or mr > 200:
            raise ValueError(f"Validation failed at 'actions[{index}].max_rows': integer in [1, 200] required")
        max_rows = mr if type(mr) is int else int(mr)

    tol = 10
    if "row_tolerance_norm" in raw:
        tv = raw["row_tolerance_norm"]
        if (type(tv) is not int and (isinstance(tv, bool) or not isinstance(tv, int))) or tv < 2 or tv > 50:
            raise ValueError(f"Validation failed at 'actions[{index}].row_tolerance_norm': integer in [2, 50] required")
        tol = tv if type(tv) is int else int(tv)

    flt = ""
    if "filter" in raw:
        flt = raw["filter"]
        if type(flt) is not str and not isinstance(flt, str):
            raise ValueError(f"Validation failed at 'actions[{index}].filter': string required")

    mm = "contains"
    compiled: re.Pattern[str] | None = None
    if "match_mode" in raw:
        mm = raw["match_mode"]
        if (type(mm) is not str and not isinstance(mm, str)) or mm not in _VALID_TABLE_MATCH_MODES:
            raise ValueError(
                f"Validation failed at 'actions[{index}].match_mode': must be one of {sorted(_VALID_TABLE_MATCH_MODES)}"
            )
        if flt and mm == "regex":
            try:
                compiled = re.compile(flt, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Validation failed at 'actions[{index}].filter': invalid regex ({exc})") from exc

    inc_hdr = True
    if "include_headers" in raw:
        inc_hdr = raw["include_headers"]
        if type(inc_hdr) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].include_headers': boolean required")

    req_match = False
    if "require_match" in raw:
        req_match = raw["require_match"]
        if type(req_match) is not bool:
            raise ValueError(f"Validation failed at 'actions[{index}].require_match': boolean required")

    return _new_read_table_spec(source, max_rows, tol, flt, mm, inc_hdr, req_match, compiled)


def _cell_text(el: UiaElementInfo) -> str:
    txt = (el.name or "").strip()
    if not txt and getattr(el, "value", None):
        txt = str(el.value).strip()
    return txt


_CHROME_FIRST_CHARS = frozenset("mMcCrRsSaA最关还系应向")


def cluster_elements_into_table(
    elements: list[UiaElementInfo],
    *,
    row_tolerance_norm: int = 10,
    include_headers: bool = True,
    max_rows: int = 50,
    filter_pattern: str = "",
    match_mode: str = "contains",
    compiled_regex: re.Pattern[str] | None = None,
) -> tuple[list[str], list[list[str]], list[dict[str, str]], int]:
    """Clusters positioned UIA/OCR elements into 2D rows & header-keyed records with secret redaction."""
    cell_types = _TABLE_CELL_TYPES
    chrome_skip = _CHROME_SKIP_LOW
    chrome_first = _CHROME_FIRST_CHARS
    cells: list[tuple[int, int, int, str, bool]] = []  # (cy, x1, idx, text, is_header)
    cells_append = cells.append
    has_long_text = False
    for idx, el in enumerate(elements):
        ct = el.control_type
        if ct not in cell_types:
            continue
        nm = el.name
        txt = nm.strip() if nm else ""
        if not txt:
            v = el.value
            if v:
                txt = str(v).strip()
            if not txt:
                continue
        n_txt = len(txt)
        if n_txt <= 12 and txt[0] in chrome_first and txt.lower() in chrome_skip:
            continue
        x1, y1, x2, y2 = el.bbox_norm
        if (x2 - x1) < 2 or (y2 - y1) < 2:
            continue
        if n_txt >= 20:
            has_long_text = True
        cells_append(((y1 + y2) >> 1, x1, idx, txt, ct == "HeaderItem"))

    if not cells:
        return ([], [], [], 0)

    # Pure-C tuple sort top-to-bottom, left-to-right (unique `idx` avoids Python key lambda!)
    cells.sort()

    # Whole-table single-call secret pre-scan: `\n` is a regex word-boundary and never matches inside
    # any secret token, so if the joined blob has no secret match, zero individual cells can match!
    sec_fn = contains_sensitive_secret
    check_secrets = bool(has_long_text and sec_fn("\n".join(c[3] for c in cells)))

    # Single-pass streaming row clustering + dedup: skips intermediate 4-tuple lists & per-row `.sort()`
    # whenever a row's cells are already in non-decreasing `x1` order (~99% of UIA tables), with exact
    # lazy sort fallback for jittered multi-y OCR rows!
    redacted_cells = 0
    clean_rows: list[tuple[bool, list[str]]] = []
    clean_append = clean_rows.append

    def _flush_unsorted(buf: list[tuple[int, int, str, bool]]) -> None:
        nonlocal redacted_cells
        buf.sort()
        is_h_row = False
        vals: list[str] = []
        v_app = vals.append
        lx = -999
        for bx1, _bidx, btxt, bh in buf:
            if bh:
                is_h_row = True
            if vals and vals[-1] == btxt and (bx1 - lx) <= 15:
                continue
            if check_secrets and len(btxt) >= 20 and sec_fn(btxt):
                btxt = "[REDACTED]"
                redacted_cells += 1
            v_app(btxt)
            lx = bx1
        if vals:
            clean_append((is_h_row, vals))

    # Seed first row from cells[0]
    c0_cy, c0_x1, c0_idx, c0_txt, c0_h = cells[0]
    row_base_cy = c0_cy
    row_is_hdr = c0_h
    row_prev_raw_x = c0_x1
    row_last_x = c0_x1
    first_txt = c0_txt
    if check_secrets and len(first_txt) >= 20 and sec_fn(first_txt):
        first_txt = "[REDACTED]"
        redacted_cells += 1
    row_vals: list[str] = [first_txt]
    row_raw_start = 0
    row_unsorted_buf: list[tuple[int, int, str, bool]] | None = None

    for pos in range(1, len(cells)):
        cy, x1, idx, txt, is_h = cells[pos]
        if (cy - row_base_cy) <= row_tolerance_norm:
            if row_unsorted_buf is not None:
                row_unsorted_buf.append((x1, idx, txt, is_h))
            elif x1 < row_prev_raw_x:
                # Rare out-of-order jittered row: materialize original cells for this row and sort on flush
                row_unsorted_buf = [
                    (cells[k][1], cells[k][2], cells[k][3], cells[k][4]) for k in range(row_raw_start, pos + 1)
                ]
            else:
                row_prev_raw_x = x1
                if is_h:
                    row_is_hdr = True
                if row_vals[-1] == txt and (x1 - row_last_x) <= 15:
                    continue
                if check_secrets and len(txt) >= 20 and sec_fn(txt):
                    txt = "[REDACTED]"
                    redacted_cells += 1
                row_vals.append(txt)
                row_last_x = x1
        else:
            if row_unsorted_buf is not None:
                _flush_unsorted(row_unsorted_buf)
                row_unsorted_buf = None
            elif row_vals:
                clean_append((row_is_hdr, row_vals))
            row_base_cy = cy
            row_is_hdr = is_h
            row_prev_raw_x = x1
            row_last_x = x1
            row_raw_start = pos
            t_cur = txt
            if check_secrets and len(t_cur) >= 20 and sec_fn(t_cur):
                t_cur = "[REDACTED]"
                redacted_cells += 1
            row_vals = [t_cur]

    if row_unsorted_buf is not None:
        _flush_unsorted(row_unsorted_buf)
    elif row_vals:
        clean_append((row_is_hdr, row_vals))

    if not clean_rows:
        return ([], [], [], redacted_cells)

    headers: list[str] = []
    data_rows: list[list[str]] = []
    if include_headers:
        explicit_hdr_idx = -1
        for i_r, (is_h, _) in enumerate(clean_rows):
            if is_h:
                explicit_hdr_idx = i_r
                break
        if explicit_hdr_idx >= 0:
            headers = clean_rows[explicit_hdr_idx][1]
            data_rows = [r for i_r, (_, r) in enumerate(clean_rows) if i_r != explicit_hdr_idx]
        elif len(clean_rows) >= 2 and len(clean_rows[0][1]) >= 2:
            headers = clean_rows[0][1]
            data_rows = [r for _, r in clean_rows[1:]]
        else:
            data_rows = [r for _, r in clean_rows]
    else:
        data_rows = [r for _, r in clean_rows]

    # Optional row-level filter
    if filter_pattern:
        flt_low = filter_pattern.lower()
        if match_mode == "exact":
            data_rows = [
                r for r in data_rows if any(c.lower() == flt_low for c in r) or " ".join(r).lower() == flt_low
            ]
        elif match_mode == "regex" and compiled_regex is not None:
            _rx_search = compiled_regex.search
            data_rows = [r for r in data_rows if _rx_search(" ".join(r)) is not None]
        else:
            data_rows = [r for r in data_rows if flt_low in " ".join(r).lower()]

    if len(data_rows) > max_rows:
        data_rows = data_rows[:max_rows]

    # Build header-keyed records (C-level `max(map(len, ...))` + `dict(zip(...))` fast path!)
    max_cols = max(map(len, data_rows)) if data_rows else 0
    if len(headers) > max_cols:
        max_cols = len(headers)
    eff_headers = [
        (headers[i] if i < len(headers) and headers[i] else f"col_{i + 1}")
        for i in range(max_cols)
    ]
    n_hdr = len(eff_headers)
    _dict = dict
    _zip = zip
    records = [
        _dict(_zip(eff_headers, r))
        if len(r) == n_hdr
        else {eff_headers[i]: (r[i] if i < len(r) else "") for i in range(n_hdr)}
        for r in data_rows
    ]

    return (headers, data_rows, records, redacted_cells)


def _finalize_table(
    raw_headers: list[str],
    raw_rows: list[list[str]],
    *,
    include_headers: bool = True,
    max_rows: int = 50,
    filter_pattern: str = "",
    match_mode: str = "contains",
    compiled_regex: re.Pattern[str] | None = None,
) -> tuple[list[str], list[list[str]], list[dict[str, str]], int]:
    """Redacts secret cells, filters rows, caps `max_rows`, and builds header-keyed `records`."""
    redacted_cells = 0
    sec_fn = contains_sensitive_secret

    _strip = str.strip
    _list = list
    _map = map
    if include_headers and raw_headers:
        try:
            headers: list[str] = _list(_map(_strip, raw_headers))
        except TypeError:
            headers = [c.strip() if type(c) is str else str(c).strip() for c in raw_headers]
    else:
        headers = []
    data_rows: list[list[str]] = []
    d_append = data_rows.append
    for r in raw_rows:
        try:
            rr = _list(_map(_strip, r))
        except TypeError:
            rr = [c.strip() if type(c) is str else str(c).strip() for c in r]
        if any(rr):
            d_append(rr)

    # Whole-table single-call secret pre-scan eliminates per-cell Python overhead on clean tables (~3x faster!)
    all_blob_parts: list[str] = []
    if headers:
        all_blob_parts.append("\n".join(headers))
    if data_rows:
        _j = "\n".join
        all_blob_parts.extend(_j(r) for r in data_rows)
    if all_blob_parts and sec_fn("\n".join(all_blob_parts)):
        for i, txt in enumerate(headers):
            if len(txt) >= 20 and sec_fn(txt):
                headers[i] = "[REDACTED]"
                redacted_cells += 1
        for r in data_rows:
            for i, txt in enumerate(r):
                if len(txt) >= 20 and sec_fn(txt):
                    r[i] = "[REDACTED]"
                    redacted_cells += 1

    if filter_pattern:
        flt_low = filter_pattern.lower()
        if match_mode == "exact":
            data_rows = [
                r for r in data_rows if any(c.lower() == flt_low for c in r) or " ".join(r).lower() == flt_low
            ]
        elif match_mode == "regex" and compiled_regex is not None:
            _rx_search = compiled_regex.search
            data_rows = [r for r in data_rows if _rx_search(" ".join(r)) is not None]
        else:
            data_rows = [r for r in data_rows if flt_low in " ".join(r).lower()]

    if len(data_rows) > max_rows:
        data_rows = data_rows[:max_rows]

    max_cols = max(map(len, data_rows)) if data_rows else 0
    if len(headers) > max_cols:
        max_cols = len(headers)
    eff_headers = [
        (headers[i] if i < len(headers) and headers[i] else f"col_{i + 1}")
        for i in range(max_cols)
    ]
    n_hdr = len(eff_headers)
    _dict = dict
    _zip = zip
    records = [
        _dict(_zip(eff_headers, r))
        if len(r) == n_hdr
        else {eff_headers[i]: (r[i] if i < len(r) else "") for i in range(n_hdr)}
        for r in data_rows
    ]

    return (headers, data_rows, records, redacted_cells)


def _default_native_table_extractor(hwnd: int, max_rows: int) -> tuple[list[str], list[list[str]]] | None:
    try:
        from veripane_core_py.uia import extract_com_uia_table_rows

        return extract_com_uia_table_rows(hwnd, max_rows=max_rows)
    except Exception:
        return None


async def execute_read_table(
    spec: ReadTableSpec,
    *,
    ipc: Any,
    gatekeeper: PreActionGatekeeper,
    is_emergency_stopped: Callable[[], bool],
    ocr_fn: Callable[[str, int, Any], Any] | None = None,
    table_extractor_fn: Callable[[int, int], tuple[list[str], list[list[str]]] | None] | None = None,
) -> ReadTableOutcome:
    """Extracts a structured 2D table from foreground COM UIA (native List/DataGrid/Table or
    2D element clustering) and/or offline Windows OCR."""
    t0 = time.perf_counter()
    if is_emergency_stopped():
        return ReadTableOutcome(
            ok=False,
            status="blocked_by_emergency_stop",
            error_code="emergency_stop_active",
            reason="Blocked read_table: EMERGENCY_STOP is active",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            blocked_by_emergency_stop=True,
        )

    uia = await ipc.request_uia(max_elements=180)
    fg = uia.foreground if uia is not None else None
    fg_dec = gatekeeper.evaluate(action=ClickAction(x=500, y=500), foreground=fg, session_id="")
    if fg_dec.tier == AuthTier.TIER_3_NEVER_TOUCH:
        return ReadTableOutcome(
            ok=False,
            status="denied",
            error_code=fg_dec.rule_id or "tier3_table_redacted",
            tier=AuthTier.TIER_3_NEVER_TOUCH.value,
            rule_id=fg_dec.rule_id,
            redacted=True,
            reason=f"Redacted read_table on Tier-3 sensitive window: {fg_dec.reason}",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 1),
            last_uia=uia,
        )

    uia_els = list(uia.elements) if uia is not None else []
    headers: list[str] = []
    rows: list[list[str]] = []
    records: list[dict[str, str]] = []
    redacted_cells = 0
    source_used = "com_uia"

    if spec.source in ("auto", "uia"):
        # Fast-path: lossless native COM UIA List/DataGrid/Table deep sub-item extraction
        # (~50-75 ms single-IPC for all columns & HeaderItems on SysListView32 / Explorer / msinfo32).
        native_used = False
        fg_hwnd = int(fg.hwnd) if (fg is not None and getattr(fg, "hwnd", 0)) else 0
        ext_fn = table_extractor_fn if table_extractor_fn is not None else _default_native_table_extractor
        if fg_hwnd > 0:
            scan_limit = max(spec.max_rows, 120) if spec.filter else spec.max_rows
            native_res = await asyncio.to_thread(ext_fn, fg_hwnd, scan_limit)
            if native_res is not None:
                n_hdr, n_rows = native_res
                if n_rows:
                    headers, rows, records, redacted_cells = _finalize_table(
                        n_hdr,
                        n_rows,
                        include_headers=spec.include_headers,
                        max_rows=spec.max_rows,
                        filter_pattern=spec.filter,
                        match_mode=spec.match_mode,
                        compiled_regex=spec.compiled_regex,
                    )
                    source_used = "com_uia_table"
                    native_used = True

        if not native_used:
            headers, rows, records, redacted_cells = cluster_elements_into_table(
                uia_els,
                row_tolerance_norm=spec.row_tolerance_norm,
                include_headers=spec.include_headers,
                max_rows=spec.max_rows,
                filter_pattern=spec.filter,
                match_mode=spec.match_mode,
                compiled_regex=spec.compiled_regex,
            )

    max_cols_uia = max((len(r) for r in rows), default=0)
    # In `auto` mode, enrich with offline Windows.Media.Ocr when UIA yielded <2 columns or <2 rows
    # (e.g., Canvas/PDF/remote desktop tables without UIA containers).
    need_ocr = ocr_fn is not None and (
        spec.source == "ocr"
        or (spec.source == "auto" and (len(rows) == 0 or max_cols_uia < 2))
    )
    if need_ocr and ocr_fn is not None:
        from veripane_brain.win_ocr import ocr_boxes_to_uia_elements

        frame = ipc.frames.peek()
        if frame is None or not getattr(frame, "image_base64", ""):
            await ipc.request_frame()
            frame = await ipc.frames.wait_next(timeout=1.5)
        if frame is not None and getattr(frame, "image_base64", ""):
            fg_h = int(fg.hwnd) if fg else 0
            mon_i = ipc.hello.monitor if ipc.hello else None
            ocr_res = await asyncio.to_thread(ocr_fn, frame.image_base64, fg_h, mon_i)
            if getattr(ocr_res, "ok", False) and getattr(ocr_res, "boxes", None):
                ocr_els = ocr_boxes_to_uia_elements(ocr_res.boxes)
                # Normalize OCR boxes' control_type to Text so clustering includes them cleanly
                ocr_cells = [
                    UiaElementInfo(
                        name=e.name,
                        control_type="Text",
                        automation_id=e.automation_id,
                        bbox_norm=e.bbox_norm,
                        bbox_px=e.bbox_px,
                        is_enabled=True,
                    )
                    for e in ocr_els
                ]
                o_hdr, o_rows, o_recs, o_red = cluster_elements_into_table(
                    ocr_cells,
                    row_tolerance_norm=spec.row_tolerance_norm,
                    include_headers=spec.include_headers,
                    max_rows=spec.max_rows,
                    filter_pattern=spec.filter,
                    match_mode=spec.match_mode,
                    compiled_regex=spec.compiled_regex,
                )
                o_max_cols = max((len(r) for r in o_rows), default=0)
                if spec.source == "ocr" or o_max_cols > max_cols_uia or (len(o_rows) > len(rows) and max_cols_uia < 2):
                    headers, rows, records, redacted_cells = o_hdr, o_rows, o_recs, o_red
                    source_used = "win_ocr" if spec.source == "ocr" else "com_uia+win_ocr"

    elapsed = round((time.perf_counter() - t0) * 1000.0, 1)
    col_cnt = max([len(headers)] + [len(r) for r in rows]) if (rows or headers) else 0
    if spec.require_match and not rows:
        return ReadTableOutcome(
            ok=False,
            status="no_match",
            source_used=source_used,
            headers=headers,
            rows=[],
            records=[],
            row_count=0,
            column_count=col_cnt,
            redacted_cells=redacted_cells,
            error_code="read_table_no_match",
            reason=f"read_table found 0 rows matching filter {spec.filter!r} ({source_used}) in {elapsed:.1f} ms",
            elapsed_ms=elapsed,
            last_uia=uia,
        )
    return ReadTableOutcome(
        ok=True,
        status="ok",
        source_used=source_used,
        headers=headers,
        rows=rows,
        records=records,
        row_count=len(rows),
        column_count=col_cnt,
        redacted_cells=redacted_cells,
        reason=f"Extracted {len(rows)} row(s) x {col_cnt} col(s) via {source_used} in {elapsed:.1f} ms",
        elapsed_ms=elapsed,
        last_uia=uia,
    )
