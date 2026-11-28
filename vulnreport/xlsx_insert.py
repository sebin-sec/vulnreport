"""xlsx 패처의 열/행 삽입과 공유 수식 해석.

엑셀의 '열 삽입'과 같은 의미로 셀, 병합, 조건부서식, 열 너비, 이름 범위, 다른 시트의 참조 수식까지 함께 옮긴다.
"""
import re

from lxml import etree

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"

_TOK = re.compile(
    r"""(?<![\w.'!$])
        (?P<q>(?:'(?:[^']|'')+'|[A-Za-z0-9_.]+)!)?
        (?P<a>\$?[A-Z]{1,3}(?:\$?\d+)?)
        (?::(?P<b>\$?[A-Z]{1,3}(?:\$?\d+)?))?
        (?![\w(])""",
    re.X,
)
_PART = re.compile(r"^(\$?)([A-Z]{1,3})(\$?\d+)?$")


def col_num(col: str) -> int:
    n = 0
    for ch in col:
        n = n * 26 + ord(ch) - 64
    return n


def col_letter(n: int) -> str:
    out = ""
    while n:
        n, r = divmod(n - 1, 26)
        out = chr(65 + r) + out
    return out


def _unq(q: str) -> str:
    q = q[:-1]
    return q[1:-1].replace("''", "'") if q.startswith("'") else q


def _shift_part(part: str, at: int, k: int) -> str:
    m = _PART.match(part)
    if not m:
        return part
    n = col_num(m.group(2))
    if n >= at:
        n += k
    return f"{m.group(1)}{col_letter(n)}{m.group(3) or ''}"


def shift_formula_insert(f: str, target: str, at: int, k: int, own: str | None) -> str:
    """target 시트의 at(열 번호) 이상 열에 대한 참조를 k만큼 이동.
    own: 이 수식이 들어 있는 시트 이름(같으면 따옴표 없는 참조도 target 시트 참조로 본다)."""
    def shift(seg):
        def rep(m):
            q = m.group("q")
            if q:
                if _unq(q) != target:
                    return m.group(0)
            elif own != target:
                return m.group(0)
            a = _shift_part(m.group("a"), at, k)
            b = m.group("b")
            return (q or "") + a + (":" + _shift_part(b, at, k) if b else "")
        return _TOK.sub(rep, seg)
    parts = re.split(r'("(?:[^"]|"")*")', f)
    return "".join(p if p.startswith('"') else shift(p) for p in parts)


def shift_sqref(sqref: str, at: int, k: int) -> str:
    return " ".join(":".join(_shift_part(x, at, k) for x in rng.split(":")) for rng in sqref.split())


class InsertOpsMixin:
    # ------------------------------------------------------------ 공유 수식 해석
    def resolve_formula(self, sheet: str, ref: str):
        """셀의 수식 텍스트. 공유 수식의 자식 셀이면 마스터 수식을 그 위치로 옮겨 계산한다."""
        from .xlsx_patch import split_ref
        root = self._tree(sheet).getroot()
        sd = root.find(f"{{{NS}}}sheetData")
        cell = None
        for row in sd:
            for c in row:
                if c.get("r") == ref:
                    cell = c
                    break
            if cell is not None:
                break
        f = cell.find(f"{{{NS}}}f") if cell is not None else None
        if f is None:
            return None
        if f.text:
            return f.text
        if f.get("t") != "shared":
            return None
        si = f.get("si")
        for m in sd.iter(f"{{{NS}}}f"):
            if m.get("t") == "shared" and m.get("si") == si and m.text:
                mref = m.getparent().get("r")
                mc, mr = split_ref(mref)
                cc, cr = split_ref(ref)
                text = self.shift_formula(m.text, cr - mr)
                return self.shift_formula_cols(text, col_num(cc) - col_num(mc))
        return None

    # ------------------------------------------------------------ 열 삽입
    def insert_columns(self, sheet: str, at_col: str, k: int):
        """at_col 앞에 k개 열을 삽입한다(그 열 이상의 모든 것이 오른쪽으로 k칸 이동)."""
        from .xlsx_patch import split_ref
        at = col_num(at_col)
        root = self._tree(sheet).getroot()
        sd = root.find(f"{{{NS}}}sheetData")
        for row in sd:
            row.attrib.pop("spans", None)
            for c in reversed(list(row)):
                cc, rr = split_ref(c.get("r"))
                if col_num(cc) >= at:
                    c.set("r", f"{col_letter(col_num(cc) + k)}{rr}")
            for f in row.iter(f"{{{NS}}}f"):
                if f.text:
                    f.text = shift_formula_insert(f.text, sheet, at, k, sheet)
                if f.get("ref"):
                    f.set("ref", shift_sqref(f.get("ref"), at, k))
        for mc in root.iter(f"{{{NS}}}mergeCell"):
            mc.set("ref", shift_sqref(mc.get("ref"), at, k))
        for tag in ("conditionalFormatting", "dataValidation"):
            for e in root.iter(f"{{{NS}}}{tag}"):
                e.set("sqref", shift_sqref(e.get("sqref"), at, k))
        for fe in root.iter(f"{{{NS}}}formula"):
            if fe.text:
                fe.text = shift_formula_insert(fe.text, sheet, at, k, sheet)
        cols = root.find(f"{{{NS}}}cols")
        if cols is not None:
            for c in cols:
                lo, hi = int(c.get("min")), int(c.get("max"))
                if lo >= at:
                    c.set("min", str(lo + k)); c.set("max", str(hi + k))
                elif hi == at - 1:      # 삽입 지점 바로 앞에서 끝나는 열 정의는 새 열까지 이어서 같은 너비를 쓴다
                    c.set("max", str(hi + k))
        dim = root.find(f"{{{NS}}}dimension")
        if dim is not None:
            dim.set("ref", shift_sqref(dim.get("ref"), at, k))
        # 이름 범위, 다른 시트의 수식에서 이 시트를 가리키는 참조
        wb = self._tget("xl/workbook.xml")
        wb = re.sub(r"(<definedName [^>]*>)([^<]*)(</definedName>)",
                    lambda m: m.group(1) + shift_formula_insert(m.group(2).replace("&amp;", "&"), sheet, at, k, None).replace("&", "&amp;")
                    + m.group(3), wb)
        self._tset("xl/workbook.xml", wb)
        for name, part in list(self._sheet_parts.items()):
            if name == sheet:
                continue
            if part in self._trees:
                for f in self._trees[part].getroot().iter(f"{{{NS}}}f"):
                    if f.text:
                        f.text = shift_formula_insert(f.text, sheet, at, k, name)
            else:
                raw = self._read(part).decode("utf-8")
                if sheet.replace("'", "''") not in raw:
                    continue
                raw2 = re.sub(r"(<f[^>]*>)([^<]*)(</f>)",
                              lambda m: m.group(1) + shift_formula_insert(
                                  m.group(2).replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"'),
                                  sheet, at, k, name).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") + m.group(3), raw)
                if raw2 != raw:
                    self._modified[part] = raw2.encode("utf-8")
        self._drop_calc_chain()
        self._structure_changed = True

    # ------------------------------------------------------------ 행 삽입(뒤쪽 행만 아래로 이동)
    def shift_rows_down(self, sheet: str, from_row: int, count: int):
        """from_row 이상의 행(서식/값만 있는 꼬리 행)을 count만큼 아래로 이동. 수식 참조는 갱신하지 않는다(꼬리 행 전용)."""
        from .xlsx_patch import split_ref
        root = self._tree(sheet).getroot()
        sd = root.find(f"{{{NS}}}sheetData")
        for row in sd:
            r = int(row.get("r"))
            if r >= from_row:
                row.set("r", str(r + count))
                for c in row:
                    cc, _ = split_ref(c.get("r"))
                    c.set("r", f"{cc}{r + count}")
        dim = root.find(f"{{{NS}}}dimension")
        if dim is not None and ":" in dim.get("ref", ""):
            a, b = dim.get("ref").split(":")
            cb, rb = split_ref(b)
            dim.set("ref", f"{a}:{cb}{rb + count}")
        self._drop_calc_chain()

    # ------------------------------------------------------------ 범위 확장
    def replace_in_sheet(self, sheet: str, pattern: str, repl: str, formulas=True, sqrefs=True):
        """시트의 수식 텍스트, 조건부서식/데이터 유효성 범위(sqref)에서 정규식 치환."""
        root = self._tree(sheet).getroot()
        n = 0
        if formulas:
            for f in list(root.iter(f"{{{NS}}}f")) + list(root.iter(f"{{{NS}}}formula")):
                if f.text:
                    new = re.sub(pattern, repl, f.text)
                    if new != f.text:
                        f.text = new
                        n += 1
        if sqrefs:
            for tag in ("conditionalFormatting", "dataValidation"):
                for e in root.iter(f"{{{NS}}}{tag}"):
                    new = re.sub(pattern, repl, e.get("sqref"))
                    if new != e.get("sqref"):
                        e.set("sqref", new)
                        n += 1
        return n

    def replace_defined_names(self, pattern: str, repl: str):
        wb = self._tget("xl/workbook.xml")
        wb2 = re.sub(r"(<definedName [^>]*>)([^<]*)(</definedName>)",
                     lambda m: m.group(1) + re.sub(pattern, repl, m.group(2)) + m.group(3), wb)
        self._tset("xl/workbook.xml", wb2)
        return wb2 != wb
