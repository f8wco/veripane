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


@dataclass(frozen=True)
class ReadTableSpec:
    source: str = "auto"  # "auto" | "uia" | "ocr"
    max_rows: int = 50
    row_tolerance_norm: int = 10
    filter: str = ""
    match_mode: str = "contains"  # "contains" | "exact" | "regex"
    include_headers: bool = True
    require_match: bool = False
    compiled_regex: re.Pattern[str] | None = field(default=None, repr=False, compare=False)


@dataclass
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


def parse_read_table_spec(raw: dict[str, Any], *, index: int = 0) -> ReadTableSpec:
    """Strictly validates a `read_table` action item before batch step 1 executes."""
    prefix = f"actions[{index}]"
    if not isinstance(raw, dict):
        raise ValueError(f"Validation failed at '{prefix}': expected object")

    allowed = {
        "kind",
        "source",
        "max_rows",
        "row_tolerance_norm",
        "filter",
        "match_mode",
        "include_headers",
        "require_match",
    }
    extra = sorted(set(raw.keys()) - allowed)
    if extra:
        raise ValueError(f"Validation failed at '{prefix}.{extra[0]}': unknown field '{extra[0]}'")

    source = raw.get("source", "auto")
    if not isinstance(source, str) or source not in _VALID_TABLE_SOURCES:
        raise ValueError(f"Validation failed at '{prefix}.source': must be one of {sorted(_VALID_TABLE_SOURCES)}")

    max_rows = raw.get("max_rows", 50)
    if not isinstance(max_rows, int) or isinstance(max_rows, bool) or max_rows < 1 or max_rows > 200:
        raise ValueError(f"Validation failed at '{prefix}.max_rows': integer in [1, 200] required")

    tol = raw.get("row_tolerance_norm", 10)
    if not isinstance(tol, int) or isinstance(tol, bool) or tol < 2 or tol > 50:
        raise ValueError(f"Validation failed at '{prefix}.row_tolerance_norm': integer in [2, 50] required")

    flt = raw.get("filter", "")
    if not isinstance(flt, str):
        raise ValueError(f"Validation failed at '{prefix}.filter': string required")

    mm = raw.get("match_mode", "contains")
    if not isinstance(mm, str) or mm not in _VALID_TABLE_MATCH_MODES:
        raise ValueError(
            f"Validation failed at '{prefix}.match_mode': must be one of {sorted(_VALID_TABLE_MATCH_MODES)}"
        )

    inc_hdr = raw.get("include_headers", True)
    if not isinstance(inc_hdr, bool):
        raise ValueError(f"Validation failed at '{prefix}.include_headers': boolean required")

    req_match = raw.get("require_match", False)
    if not isinstance(req_match, bool):
        raise ValueError(f"Validation failed at '{prefix}.require_match': boolean required")

    compiled: re.Pattern[str] | None = None
    if flt and mm == "regex":
        try:
            compiled = re.compile(flt, re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"Validation failed at '{prefix}.filter': invalid regex ({exc})") from exc

    return ReadTableSpec(
        source=source,
        max_rows=int(max_rows),
        row_tolerance_norm=int(tol),
        filter=flt,
        match_mode=mm,
        include_headers=inc_hdr,
        require_match=req_match,
        compiled_regex=compiled,
    )


def _cell_text(el: UiaElementInfo) -> str:
    txt = (el.name or "").strip()
    if not txt and getattr(el, "value", None):
        txt = str(el.value).strip()
    return txt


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
    cells: list[tuple[int, int, int, str, bool]] = []  # (cy, x1, idx, text, is_header)
    cells_append = cells.append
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
        if len(txt) <= 12 and txt.lower() in chrome_skip:
            continue
        x1, y1, x2, y2 = el.bbox_norm
        if (x2 - x1) < 2 or (y2 - y1) < 2:
            continue
        cells_append(((y1 + y2) >> 1, x1, idx, txt, ct == "HeaderItem"))

    if not cells:
        return ([], [], [], 0)

    # Pure-C tuple sort top-to-bottom, left-to-right (unique `idx` avoids Python key lambda!)
    cells.sort()

    # Cluster into visual rows within `row_tolerance_norm`
    raw_rows: list[tuple[int, list[tuple[int, int, str, bool]]]] = []
    last_cy = -10_000
    cur_items: list[tuple[int, int, str, bool]] | None = None
    for cy, x1, idx, txt, is_h in cells:
        if cur_items is not None and (cy - last_cy) <= row_tolerance_norm:
            cur_items.append((x1, idx, txt, is_h))
        else:
            cur_items = [(x1, idx, txt, is_h)]
            raw_rows.append((cy, cur_items))
            last_cy = cy

    redacted_cells = 0
    clean_rows: list[tuple[bool, list[str]]] = []
    sec_fn = contains_sensitive_secret
    for _cy, items in raw_rows:
        if len(items) > 1:
            items.sort()
        is_hdr = False
        row_vals: list[str] = []
        last_x = -999
        for x1, _idx, txt, is_h in items:
            if is_h:
                is_hdr = True
            # Deduplicate identical overlapping cells (e.g. ListItem + overlaid Text at same x)
            if row_vals and row_vals[-1] == txt and (x1 - last_x) <= 15:
                continue
            if len(txt) >= 20 and sec_fn(txt):
                txt = "[REDACTED]"
                redacted_cells += 1
            row_vals.append(txt)
            last_x = x1
        if row_vals:
            clean_rows.append((is_hdr, row_vals))

    if not clean_rows:
        return ([], [], [], redacted_cells)

    headers: list[str] = []
    data_rows: list[list[str]] = []
    if include_headers:
        explicit_hdr_idx = next((i for i, (is_h, _) in enumerate(clean_rows) if is_h), None)
        if explicit_hdr_idx is not None:
            headers = clean_rows[explicit_hdr_idx][1]
            data_rows = [r for i, (_, r) in enumerate(clean_rows) if i != explicit_hdr_idx]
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
        filtered: list[list[str]] = []
        for r in data_rows:
            joined = " ".join(r)
            if match_mode == "exact":
                ok_m = any(c.lower() == flt_low for c in r) or joined.lower() == flt_low
            elif match_mode == "regex" and compiled_regex is not None:
                ok_m = bool(compiled_regex.search(joined))
            else:
                ok_m = flt_low in joined.lower()
            if ok_m:
                filtered.append(r)
        data_rows = filtered

    data_rows = data_rows[:max_rows]

    # Build header-keyed records (C-level `dict(zip(...))` fast path for full-width rows!)
    max_cols = max((len(r) for r in data_rows), default=0)
    if len(headers) > max_cols:
        max_cols = len(headers)
    eff_headers = [
        (headers[i] if i < len(headers) and headers[i] else f"col_{i + 1}")
        for i in range(max_cols)
    ]
    n_hdr = len(eff_headers)
    records = [
        dict(zip(eff_headers, r))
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

    def _redact_row(r: list[str]) -> list[str]:
        nonlocal redacted_cells
        out: list[str] = []
        for cell in r:
            txt = cell.strip() if type(cell) is str else str(cell).strip()
            if len(txt) >= 20 and sec_fn(txt):
                out.append("[REDACTED]")
                redacted_cells += 1
            else:
                out.append(txt)
        return out

    headers = _redact_row(raw_headers) if (include_headers and raw_headers) else []
    data_rows: list[list[str]] = []
    for r in raw_rows:
        rr = _redact_row(r)
        if any(rr):
            data_rows.append(rr)

    if filter_pattern:
        flt_low = filter_pattern.lower()
        filtered: list[list[str]] = []
        for r in data_rows:
            joined = " ".join(r)
            if match_mode == "exact":
                ok_m = any(c.lower() == flt_low for c in r) or joined.lower() == flt_low
            elif match_mode == "regex" and compiled_regex is not None:
                ok_m = bool(compiled_regex.search(joined))
            else:
                ok_m = flt_low in joined.lower()
            if ok_m:
                filtered.append(r)
        data_rows = filtered

    data_rows = data_rows[:max_rows]

    max_cols = max((len(r) for r in data_rows), default=0)
    if len(headers) > max_cols:
        max_cols = len(headers)
    eff_headers = [
        (headers[i] if i < len(headers) and headers[i] else f"col_{i + 1}")
        for i in range(max_cols)
    ]
    n_hdr = len(eff_headers)
    records = [
        dict(zip(eff_headers, r))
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
