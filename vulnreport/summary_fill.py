"""서버별 시트 양식의 집계 시트 보정.

1) 통계 시트의 '대상 별' 표: 행마다 서버 시트 이름 칸을 INDIRECT("'"&$C35&"'!E6:E77") 로 읽는 행 묶음.
   양식에는 샘플 수(1행, 11행 등)만큼만 있으므로 서버 수에 맞춰 행을 늘리거나(아래 합계 행은 밀고 합계 범위는 넓힘)
   남는 행을 비우고, 이름 칸에는 서버 시트 이름을 넣는다. 서버 시트 범위가 항목 수보다 짧으면(예: 24항목 시절 E6:E29) 넓힌다.
2) 요약 시트의 주소 보조 열: INDIRECT("'"&G$1&"'!"&$A26) 의 A 열(서버 시트 결과 칸 주소)이 비어 있는 항목 행은
   항목 코드로 서버 시트 행을 찾아 채운다.
"""
import re

from .xlsx_patch import NS, split_ref

_REF = re.compile(r"(?<![A-Za-z_.\d$!'])(\$?)([A-Z]{1,3})(\$?)(\d+)(?![\d(A-Za-z_!])")


def _shift_rows_in_formula(f: str, after: int, k: int, block=None) -> str:
    """이 시트 안 참조 중 after 행 아래를 k 만큼 내린다(따옴표 안, 다른 시트 참조 제외).
    block=(첫 행, after): 끝이 after 이고 시작이 묶음 안인 범위(합계의 SUM(D34:D34))는 끝을 늘린다."""
    def seg(s):
        out = []
        pos = 0
        # 범위 A1:B2 먼저: 끝 행 확장 규칙 적용
        for m in re.finditer(r"(?<![A-Za-z_.\d$!'])(\$?[A-Z]{1,3}\$?)(\d+):(\$?[A-Z]{1,3}\$?)(\d+)(?![\d(A-Za-z_!])", s):
            out.append(_single(s[pos:m.start()]))
            ra, rb = int(m.group(2)), int(m.group(4))
            na = ra + k if ra > after else ra
            if rb > after:
                nb = rb + k
            elif block and rb == after and block[0] <= ra <= after:
                nb = rb + k
            else:
                nb = rb
            out.append(f"{m.group(1)}{na}:{m.group(3)}{nb}")
            pos = m.end()
        out.append(_single(s[pos:]))
        return "".join(out)

    def _single(s):
        return _REF.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(3)}{int(m.group(4)) + k}" if int(m.group(4)) > after else m.group(0), s)
    parts = re.split(r'("(?:[^"]|"")*")', f)
    return "".join(p if p.startswith('"') else seg(p) for p in parts)


def _shift_sqref(sq: str, after: int, k: int) -> str:
    def one(x):
        c, r = split_ref(x)
        return f"{c}{r + k}" if r > after else x
    return " ".join(":".join(one(x) for x in rng.split(":")) for rng in sq.split())


def _grow(x: str, i: int, rng: str, after: int, k: int, block_first: int) -> str:
    """범위의 한쪽 끝 x(i=0 시작, 1 끝): after 아래면 민다. 끝이 after 이고 시작이 묶음 안이면 묶음과 함께 늘린다."""
    c, r = split_ref(x)
    if r > after:
        return f"{c}{r + k}"
    if i == 1 and r == after and block_first <= split_ref(rng.split(":")[0])[1] <= after:
        return f"{c}{r + k}"
    return x


def _drawing_rows(p, sheet: str) -> list:
    """시트에 붙은 그림/차트의 시작 행(0부터) 목록."""
    part = p._sheet_parts[sheet]
    rels = part.replace("worksheets/", "worksheets/_rels/") + ".rels"
    if not p._exists(rels):
        return []
    rows = []
    for tgt in re.findall(r'Target="([^"]*drawings/[^"]+)"', p._tget(rels)):
        dpart = "xl/drawings/" + tgt.split("/")[-1]
        if p._exists(dpart):
            rows += [int(x) for x in re.findall(r"<xdr:from>.*?<xdr:row>(\d+)</xdr:row>", p._read(dpart).decode("utf-8"), re.S)]
    return rows


def insert_rows(p, sheet: str, after: int, k: int, src_row: int, block_first: int):
    """after 행 아래에 k 행을 끼워 넣고 src_row 를 서식·수식째 복제한다(엑셀의 행 삽입과 같게 아래 내용을 민다)."""
    root = p._tree(sheet).getroot()
    sd = root.find(f"{{{NS}}}sheetData")
    for row in sd:                                   # 1) 아래 행 이동 + 이 시트 수식의 행 참조 이동
        r = int(row.get("r"))
        for c in row:
            f = c.find(f"{{{NS}}}f")
            if f is not None and f.text:
                f.text = _shift_rows_in_formula(f.text, after, k, (block_first, after))
            if f is not None and f.get("ref"):
                f.set("ref", _shift_sqref(f.get("ref"), after, k))
        if r > after:
            row.set("r", str(r + k))
            for c in row:
                cc, _ = split_ref(c.get("r"))
                c.set("r", f"{cc}{r + k}")
    for mc in root.iter(f"{{{NS}}}mergeCell"):       # 2) 병합, 조건부서식, 데이터 유효성
        mc.set("ref", _shift_sqref(mc.get("ref"), after, k))
    grow = lambda sq: " ".join(":".join(_grow(x, i, rng, after, k, block_first) for i, x in enumerate(rng.split(":")))
                               for rng in sq.split())
    for tag in ("conditionalFormatting", "dataValidation"):     # 묶음 끝에서 끝나는 범위는 늘리고, 아래 범위는 민다
        for e in root.iter(f"{{{NS}}}{tag}"):
            e.set("sqref", grow(e.get("sqref")))
    from .combined_fill import _x14_sqref          # 확장(x14) 조건부서식
    _x14_sqref(root, grow)
    dim = root.find(f"{{{NS}}}dimension")            # 사용 범위: 복제 전 끝 행 기준(clone_row 도 끝 행을 늘리므로 먼저 계산)
    new_dim = None
    if dim is not None and ":" in dim.get("ref", ""):
        a, b = dim.get("ref").split(":")
        cb, rb = split_ref(b)
        new_dim = f"{a}:{cb}{rb + k if rb > after else max(rb, after + k)}"
    for i in range(k):                               # 3) 복제
        p.clone_row(sheet, src_row, after + 1 + i)
    if new_dim:
        dim.set("ref", new_dim)
    q = re.escape(sheet)                             # 4) 인쇄 영역 등 이름 범위
    p.replace_defined_names(rf"('?{q}'?!\$[A-Z]{{1,3}}\$\d+:\$[A-Z]{{1,3}}\$)(\d+)",
                            lambda m: m.group(1) + str(int(m.group(2)) + k) if int(m.group(2)) > after else m.group(0))
    p._drop_calc_chain()


def _force_value(p, sheet: str, ref: str, value):
    """수식 칸이어도 값으로 바꾼다(서식 유지)."""
    from .report_fill import _clear_cells
    c, r = split_ref(ref)
    _clear_cells(p, sheet, {c}, r, r)
    p.set_value(sheet, ref, value)


_NAME_ROW = r"INDIRECT\(\s*\"'\"\s*&\s*\$?([A-Z]{{1,3}})\$?{r}\s*&\s*\"'!"


def fill_per_server_stats(p, ref_wb, names: list, tmpl, report: dict, exclude=()):
    """통계 시트의 '대상 별' 행 묶음을 서버 수에 맞춘다."""
    from .report_fill import _clear_cells
    last_item = tmpl.first_row + max((off for off, _c, _n in tmpl.items), default=0)
    res = tmpl.result_col
    for ws in ref_wb:
        if ws.title in exclude or ws.title not in p.sheet_names:
            continue
        rows = []                                    # (행, 이름 열)
        for r in range(1, ws.max_row + 1):
            for c in ws[r]:
                v = getattr(c.value, "text", c.value)
                if isinstance(v, str) and v.startswith("="):
                    m = re.search(_NAME_ROW.format(r=r), v)
                    if m:
                        rows.append((r, m.group(1)))
                        break
        if not rows:
            continue
        first, col = rows[0]
        block = [first]
        for r, c in rows[1:]:
            if r == block[-1] + 1 and c == col:
                block.append(r)
            else:
                break
        last = block[-1]
        n, slots = len(names), len(block)
        if n > slots:
            if any(dr + 1 > last for dr in _drawing_rows(p, ws.title)):
                report["warnings"].append(f"'{ws.title}' 의 대상 별 표 아래에 그림/차트가 있어 행을 늘리지 않았습니다(서버 {slots}대만 표시)")
                n = slots
            else:
                insert_rows(p, ws.title, last, n - slots, last, first)
        for i in range(min(n, len(names))):
            _force_value(p, ws.title, f"{col}{first + i}", names[i])
        if n < slots:                                # 남는 행은 비운다(서식 유지)
            from openpyxl.utils import get_column_letter
            cols = {get_column_letter(c.column) for c in ws[first]}     # 병합 칸(MergedCell)도 포함
            _clear_cells(p, ws.title, cols, first + n, last)
        # 서버 시트 범위가 항목 수보다 짧으면 넓힌다(예: '!E6:E29" → '!E6:E31"). 결과 열과 함께 쓰는 위험도 열(D6:D29) 등
        # 같은 행에서 시작하는 범위는 모두 같은 길이여야 SUMPRODUCT 가 #N/A 가 되지 않는다
        lit = rf"('!\$?([A-Z]{{1,3}})\$?{tmpl.first_row}:\$?\2\$?)(\d+)(\")"
        p.replace_in_sheet(ws.title, lit, lambda m: m.group(1) + (str(last_item) if int(m.group(3)) < last_item else m.group(3)) + m.group(4),
                           sqrefs=False)
        report.setdefault("per_server_stats", []).append({"sheet": ws.title, "rows_before": slots, "rows_after": n})


def repair_summary_addresses(p, ref_wb, tmpl, report: dict, exclude=()):
    """요약 시트의 서버 열 수식이 읽는 주소 보조 칸(예: A26)이 빈 항목 행에, 항목 코드로 찾은 서버 시트 결과 칸 주소를 넣는다."""
    from .report_fill import _own_header_ref
    by_code = {str(c).strip(): tmpl.first_row + off for off, c, _n in tmpl.items if c}
    for ws in ref_wb:
        if ws.title in exclude or ws.title not in p.sheet_names:
            continue
        hr = next((h for h in range(1, 6) if any(_own_header_ref(ws, h, c) for c in range(1, ws.max_column + 1))), None)
        if hr is None:
            continue
        fixed = 0
        for r in range(hr + 1, ws.max_row + 1):
            addr_col = None
            for c in ws[r]:
                v = c.value
                m = re.search(rf"&\s*\$([A-Z]{{1,3}}){r}\s*\)", v) if isinstance(v, str) and "INDIRECT" in v.upper() else None
                if m:
                    addr_col = m.group(1)
                    break
            if not addr_col or ws[f"{addr_col}{r}"].value not in (None, ""):
                continue
            code = next((str(c.value).strip() for c in ws[r] if isinstance(c.value, str) and str(c.value).strip() in by_code), None)
            if code:
                p.set_value(ws.title, f"{addr_col}{r}", f"{tmpl.result_col.lower()}{by_code[code]}")
                fixed += 1
        if fixed:
            report.setdefault("summary_addresses_filled", []).append({"sheet": ws.title, "rows": fixed})
