"""서식 보존형 xlsx 셀 패처.

openpyxl로 저장하면 조건부서식 확장, 일부 스타일/확장 요소가 유실된다.
여기서는 zip 안의 시트 XML에서 대상 셀만 수정하고 나머지 파트는 바이트 그대로 복사한다.
"""
import copy
import re
import zipfile

_XML_BAD = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]")

from lxml import etree

from .xlsx_insert import InsertOpsMixin
from .xlsx_sheets import SheetOpsMixin

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
RNS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


def col_to_num(col: str) -> int:
    n = 0
    for ch in col:
        n = n * 26 + ord(ch) - 64
    return n


def split_ref(ref: str):
    m = re.fullmatch(r"([A-Z]+)(\d+)", ref)
    return m.group(1), int(m.group(2))


class XlsxPatcher(SheetOpsMixin, InsertOpsMixin):
    def __init__(self, path: str):
        self._zin = zipfile.ZipFile(path)
        self._infos = self._zin.infolist()
        self._modified: dict[str, bytes] = {}
        self._trees: dict[str, etree._ElementTree] = {}
        self._extra: dict[str, bytes] = {}     # 새로 만든 파트
        self._removed: set[str] = set()        # 삭제한 파트
        self._text: dict[str, str] = {}        # 텍스트로 편집 중인 파트(workbook.xml 등)
        self._structure_changed = False
        self._sheet_parts = self._map_sheets()

    def _map_sheets(self):
        wb = etree.fromstring(self._zin.read("xl/workbook.xml"))
        rels = etree.fromstring(self._zin.read("xl/_rels/workbook.xml.rels"))
        rid_target = {r.get("Id"): r.get("Target") for r in rels}
        out = {}
        for s in wb.find(f"{{{NS}}}sheets"):
            target = rid_target[s.get(f"{{{RNS}}}id")].lstrip("/")
            out[s.get("name")] = target if target.startswith("xl/") else "xl/" + target
        return out

    @property
    def sheet_names(self):
        return list(self._sheet_parts)

    def _tree(self, sheet: str):
        part = self._sheet_parts[sheet]
        if part not in self._trees:
            self._trees[part] = etree.ElementTree(etree.fromstring(self._read(part)))
        return self._trees[part]

    def _row(self, sd, r: int, create=True):
        prev = None
        for row in sd:
            rr = int(row.get("r"))
            if rr == r:
                return row
            if rr > r:
                break
            prev = row
        if not create:
            return None
        new = etree.Element(f"{{{NS}}}row", r=str(r))
        if prev is None:
            sd.insert(0, new)
        else:
            prev.addnext(new)
        return new

    def _cell(self, row, ref: str):
        col = col_to_num(split_ref(ref)[0])
        prev = None
        for c in row:
            cc = col_to_num(split_ref(c.get("r"))[0])
            if cc == col:
                return c
            if cc > col:
                break
            prev = c
        new = etree.Element(f"{{{NS}}}c", r=ref)
        if prev is None:
            row.insert(0, new)
        else:
            prev.addnext(new)
        return new

    def set_value(self, sheet: str, ref: str, value):
        """값만 설정. 셀 스타일(s 속성)은 유지하고 수식 셀은 덮어쓰지 않는다."""
        sd = self._tree(sheet).getroot().find(f"{{{NS}}}sheetData")
        row = self._row(sd, split_ref(ref)[1])
        c = self._cell(row, ref)
        if c.find(f"{{{NS}}}f") is not None:
            raise ValueError(f"{sheet}!{ref} 는 수식 셀이라 덮어쓰지 않습니다")
        for child in list(c):
            c.remove(child)
        if "t" in c.attrib:
            del c.attrib["t"]
        if value is None or value == "":
            return
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            c.set("t", "inlineStr")
            is_ = etree.SubElement(c, f"{{{NS}}}is")
            t = etree.SubElement(is_, f"{{{NS}}}t")
            t.text = _XML_BAD.sub("", str(value))      # XML 1.0 에서 허용되지 않는 제어 문자 제거(명령 출력에 섞여 들어올 수 있음)
            t.set(XML_SPACE, "preserve")
        else:
            etree.SubElement(c, f"{{{NS}}}v").text = repr(value)


    # ---- 행 복제 (자산 수에 맞춰 양식 행 늘리기)
    @staticmethod
    def shift_formula(f: str, dr: int) -> str:
        """수식 안의 상대 행 참조를 dr만큼 이동. 따옴표 안의 문자열은 건드리지 않는다."""
        def shift(seg):
            return re.sub(
                r"(?<![A-Za-z_\.\d])(\$?[A-Z]{1,3})(\$?)(\d+)(?![\d(A-Za-z_])",
                lambda m: m.group(0) if m.group(2) == "$" else f"{m.group(1)}{int(m.group(3)) + dr}",
                seg)
        parts = re.split(r'("(?:[^"]|"")*")', f)
        return "".join(p if p.startswith('"') else shift(p) for p in parts)

    def clone_row(self, sheet: str, src_r: int, dst_r: int, seq_cols=()):
        """src_r 행을 dst_r 행으로 복제(서식, 수식 이동). seq_cols의 숫자 상수는 1 증가."""
        root = self._tree(sheet).getroot()
        sd = root.find(f"{{{NS}}}sheetData")
        src = self._row(sd, src_r, create=False)
        if src is None:
            raise ValueError(f"{sheet}: {src_r}행이 없습니다")
        if self._row(sd, dst_r, create=False) is not None:
            raise ValueError(f"{sheet}: {dst_r}행이 이미 있습니다")
        new = copy.deepcopy(src)
        new.set("r", str(dst_r))
        for c in new:
            col = split_ref(c.get("r"))[0]
            c.set("r", f"{col}{dst_r}")
            f = c.find(f"{{{NS}}}f")
            v = c.find(f"{{{NS}}}v")
            if f is not None:
                if f.get("t") == "shared":
                    si = f.get("si")
                    for m in sd.iter(f"{{{NS}}}f"):   # 마스터 수식의 적용 범위(ref) 확장
                        if m.get("t") == "shared" and m.get("si") == si and m.get("ref"):
                            a, b = m.get("ref").split(":") if ":" in m.get("ref") else (m.get("ref"),) * 2
                            ca, ra = split_ref(a); cb, rb = split_ref(b)
                            m.set("ref", f"{ca}{min(ra, dst_r)}:{cb}{max(rb, dst_r)}")
                    if f.text:  # 복제본이 마스터였다면 자식으로 전환
                        f.text = None
                        for k in ("ref",):
                            f.attrib.pop(k, None)
                elif f.text:
                    f.text = self.shift_formula(f.text, dst_r - src_r)
                if f.get("t") == "array" and f.get("ref"):   # 배열 수식 범위도 새 행으로(원래 행을 가리키면 엑셀이 손상으로 봄)
                    f.set("ref", ":".join(f"{split_ref(x)[0]}{split_ref(x)[1] + dst_r - src_r}" for x in f.get("ref").split(":")))
                if v is not None:
                    c.remove(v)   # 낡은 캐시값 제거
                c.attrib.pop("t", None)   # 캐시값 없이 형식(t="e"/"str")만 남으면 엑셀이 파일을 손상으로 본다
            elif col in seq_cols and v is not None and c.get("t") in (None, "n"):
                try:
                    v.text = str(int(float(v.text)) + (dst_r - src_r))
                except ValueError:
                    pass
        # 기존 행 뒤(번호 순서에 맞게)에 삽입
        prev = None
        for row in sd:
            if int(row.get("r")) < dst_r:
                prev = row
            else:
                break
        if prev is None:
            sd.insert(0, new)
        else:
            prev.addnext(new)
        dim = root.find(f"{{{NS}}}dimension")
        if dim is not None and ":" in dim.get("ref", ""):
            a, b = dim.get("ref").split(":")
            cb, rb = split_ref(b)
            if dst_r > rb:
                dim.set("ref", f"{a}:{cb}{dst_r}")

    # ---- 수식 입력 / 열 복제
    def set_formula(self, sheet: str, ref: str, formula: str):
        """셀에 수식을 넣는다(앞의 '='는 생략 가능). 스타일은 유지, 캐시값은 비움(열 때 재계산)."""
        sd = self._tree(sheet).getroot().find(f"{{{NS}}}sheetData")
        row = self._row(sd, split_ref(ref)[1])
        c = self._cell(row, ref)
        for child in list(c):
            c.remove(child)
        c.attrib.pop("t", None)
        etree.SubElement(c, f"{{{NS}}}f").text = formula.lstrip("=")

    @staticmethod
    def _col_letter(n: int) -> str:
        out = ""
        while n:
            n, r = divmod(n - 1, 26)
            out = chr(65 + r) + out
        return out

    @classmethod
    def shift_formula_cols(cls, f: str, dc: int) -> str:
        """수식 안의 상대 열 참조를 dc만큼 이동(따옴표 안 문자열 제외). 열 절대참조($H)는 유지."""
        def shift(seg):
            return re.sub(
                r"(?<![A-Za-z_.\d$])(\$?)([A-Z]{1,3})(\$?\d+)(?![\d(A-Za-z_])",
                lambda m: m.group(0) if m.group(1) == "$" else f"{cls._col_letter(col_to_num(m.group(2)) + dc)}{m.group(3)}",
                seg)
        parts = re.split(r'("(?:[^"]|"")*")', f)
        return "".join(p if p.startswith('"') else shift(p) for p in parts)

    def clone_column(self, sheet: str, src_col: str, dst_col: str, copy_values: bool = False):
        """src_col의 모든 셀(스타일, 수식)을 dst_col로 복제하고 열 너비도 복사한다.
        공유 수식의 자식 셀은 마스터 수식을 해석해 일반 수식으로 복사한다. copy_values=True면 상수 값(머리글 글자 등)도 복사."""
        root = self._tree(sheet).getroot()
        sd = root.find(f"{{{NS}}}sheetData")
        dc = col_to_num(dst_col) - col_to_num(src_col)
        for row in sd:
            r = int(row.get("r"))
            src = next((c for c in row if split_ref(c.get("r"))[0] == src_col), None)
            if src is None:
                continue
            ref = f"{dst_col}{r}"
            f = src.find(f"{{{NS}}}f")
            text = self.resolve_formula(sheet, src.get("r")) if f is not None else None
            new = self._cell(row, ref)
            new.attrib.clear()
            new.set("r", ref)
            if src.get("s"):
                new.set("s", src.get("s"))
            for ch in list(new):
                new.remove(ch)
            if text:
                nf = etree.SubElement(new, f"{{{NS}}}f")
                nf.text = self.shift_formula_cols(text, dc)
                if f.get("ca"):
                    nf.set("ca", f.get("ca"))
            elif copy_values and f is None:
                for k in ("t",):
                    if src.get(k):
                        new.set(k, src.get(k))
                for ch in src:
                    new.append(__import__("copy").deepcopy(ch))
        cols = root.find(f"{{{NS}}}cols")      # 열 너비
        if cols is not None:
            sn, dn = col_to_num(src_col), col_to_num(dst_col)
            for c in list(cols):
                if int(c.get("min")) <= sn <= int(c.get("max")) and not (int(c.get("min")) <= dn <= int(c.get("max"))):
                    n = etree.SubElement(cols, f"{{{NS}}}col")
                    for k, v in c.attrib.items():
                        n.set(k, v)
                    n.set("min", str(dn)); n.set("max", str(dn))
                    break
        dim = root.find(f"{{{NS}}}dimension")
        if dim is not None and ":" in dim.get("ref", ""):
            a, b = dim.get("ref").split(":")
            cb, rb = split_ref(b)
            if col_to_num(dst_col) > col_to_num(cb):
                dim.set("ref", f"{a}:{dst_col}{rb}")

    def has_formula(self, sheet: str, ref: str) -> bool:
        sd = self._tree(sheet).getroot().find(f"{{{NS}}}sheetData")
        row = self._row(sd, split_ref(ref)[1], create=False)
        if row is None:
            return False
        c = next((c for c in row if c.get("r") == ref), None)
        return c is not None and c.find(f"{{{NS}}}f") is not None

