"""xlsx 패처의 시트 단위 작업: 복제 / 이름 변경 / 삭제 / 저장.

모든 변경은 zip 안의 XML 파트를 직접 수정하므로 다른 시트의 서식·조건부서식·수식은 바이트 그대로 유지된다.
"""
import posixpath
import re
import zipfile
from xml.sax.saxutils import quoteattr

from lxml import etree

NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
WS_TYPE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet"
WS_CT = "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"
_BAD = re.compile(r"[\[\]:*?/\\]")


def valid_sheet_name(name: str) -> str:
    """엑셀 시트 이름 규칙: 31자 이하, []:*?/\\ 불가, 앞뒤 작은따옴표 불가."""
    n = _BAD.sub("_", str(name)).strip().strip("'")
    return (n or "sheet")[:31]


def qname(name: str) -> str:
    return "'" + name.replace("'", "''") + "'"


class SheetOpsMixin:
    # ------------------------------------------------------------ 파트 접근
    def _all_parts(self):
        base = [i.filename for i in self._infos if i.filename not in self._removed]
        return base + [p for p in self._extra if p not in base]

    def _exists(self, part: str) -> bool:
        return part in self._extra or (part not in self._removed and part in {i.filename for i in self._infos})

    def _read(self, part: str) -> bytes:
        if part in self._extra:
            return self._extra[part]
        if part in self._modified:
            return self._modified[part]
        return self._zin.read(part)

    def _tget(self, part: str) -> str:
        if part not in self._text:
            self._text[part] = self._read(part).decode("utf-8")
        return self._text[part]

    def _tset(self, part: str, text: str):
        self._text[part] = text

    def _copy_part(self, abs_part: str) -> str:
        """같은 폴더·이름 규칙의 새 번호로 파트를 복사하고 새 경로를 돌려준다."""
        d, base = posixpath.split(abs_part)
        m = re.match(r"^(.*?)(\d+)(\.[^.]+)$", base)
        prefix, ext = (m.group(1), m.group(3)) if m else (base, "")
        nums = [int(x.group(1)) for p in self._all_parts()
                for x in [re.match(rf"^{re.escape(d)}/{re.escape(prefix)}(\d+){re.escape(ext)}$", p)] if x]
        new = f"{d}/{prefix}{max(nums + [0]) + 1}{ext}"
        self._extra[new] = self._read(abs_part)
        return new

    # ------------------------------------------------------------ 워크북 정보
    def _sheet_order(self):
        wb = self._tget("xl/workbook.xml")
        return [self._unescape(n) for n in re.findall(r"<sheet [^>]*?name=\"([^\"]*)\"", wb)]

    @staticmethod
    def _unescape(s):
        return s.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", '"').replace("&apos;", "'").replace("&amp;", "&")

    def _sync_app_xml(self):
        part = "docProps/app.xml"
        if not self._exists(part):
            return
        t = self._tget(part)
        m_h = re.search(r"<HeadingPairs>.*?</HeadingPairs>", t, re.S)
        m_t = re.search(r"<TitlesOfParts>.*?</TitlesOfParts>", t, re.S)
        if not (m_h and m_t):
            return
        sheets = self._sheet_order()
        wb = self._tget("xl/workbook.xml")
        ranges = []
        for m in re.finditer(r"<definedName ([^>]*)>([^<]*)</definedName>", wb):
            attrs = m.group(1)
            if 'hidden="1"' in attrs:
                continue
            nm = re.search(r'name="([^"]+)"', attrs).group(1)
            ls = re.search(r'localSheetId="(\d+)"', attrs)
            title = nm.replace("_xlnm.", "")
            ranges.append(f"{sheets[int(ls.group(1))]}!{title}" if ls and int(ls.group(1)) < len(sheets) else title)
        labels = re.findall(r"<vt:lpstr>([^<]*)</vt:lpstr>", m_h.group(0))
        lab_sheet = labels[0] if labels else "Worksheets"
        lab_range = labels[1] if len(labels) > 1 else "Named Ranges"
        pairs = (f"<HeadingPairs><vt:vector size=\"{4 if ranges else 2}\" baseType=\"variant\">"
                 f"<vt:variant><vt:lpstr>{lab_sheet}</vt:lpstr></vt:variant><vt:variant><vt:i4>{len(sheets)}</vt:i4></vt:variant>"
                 + (f"<vt:variant><vt:lpstr>{lab_range}</vt:lpstr></vt:variant><vt:variant><vt:i4>{len(ranges)}</vt:i4></vt:variant>" if ranges else "")
                 + "</vt:vector></HeadingPairs>")
        esc = lambda x: x.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        titles = ("<TitlesOfParts><vt:vector size=\"%d\" baseType=\"lpstr\">" % (len(sheets) + len(ranges))
                  + "".join(f"<vt:lpstr>{esc(x)}</vt:lpstr>" for x in sheets + ranges) + "</vt:vector></TitlesOfParts>")
        t = t.replace(m_h.group(0), pairs).replace(m_t.group(0), titles)
        self._tset(part, t)

    # ------------------------------------------------------------ 복제
    def clone_sheet(self, src: str, new_name: str) -> str:
        new_name = valid_sheet_name(new_name)
        if new_name in self._sheet_parts:
            raise ValueError(f"이미 있는 시트 이름: {new_name}")
        src_part = self._sheet_parts[src]
        if src_part in self._trees:
            data = etree.tostring(self._trees[src_part], xml_declaration=True, encoding="UTF-8", standalone=True)
        else:
            data = self._read(src_part)
        root = etree.fromstring(data)
        for sv in root.iter(f"{{{NS}}}sheetView"):
            sv.attrib.pop("tabSelected", None)      # 여러 시트가 선택되면 엑셀에서 '그룹 편집'이 되어 버린다
        nums = [int(m.group(1)) for p in self._all_parts() for m in [re.match(r"^xl/worksheets/sheet(\d+)\.xml$", p)] if m]
        n = max(nums) + 1
        new_part = f"xl/worksheets/sheet{n}.xml"
        self._extra[new_part] = etree.tostring(root, xml_declaration=True, encoding="UTF-8", standalone=True)

        src_rels = f"xl/worksheets/_rels/{posixpath.basename(src_part)}.rels"
        if self._exists(src_rels):
            rr = etree.fromstring(self._read(src_rels))
            for rel in list(rr):
                tgt, typ = rel.get("Target"), rel.get("Type", "")
                if rel.get("TargetMode") == "External":
                    continue
                abs_t = posixpath.normpath(posixpath.join("xl/worksheets", tgt))
                if typ.endswith("/printerSettings"):
                    new_abs = self._copy_part(abs_t)
                elif typ.endswith("/vmlDrawing"):
                    new_abs = self._copy_part(abs_t)
                    vr = f"xl/drawings/_rels/{posixpath.basename(abs_t)}.rels"
                    if self._exists(vr):   # 머리글 그림 등은 같은 이미지 파트를 가리켜도 된다
                        self._extra[f"xl/drawings/_rels/{posixpath.basename(new_abs)}.rels"] = self._read(vr)
                else:
                    raise NotImplementedError(f"'{typ.rsplit('/', 1)[-1]}' 를 포함한 시트는 복제를 지원하지 않습니다")
                rel.set("Target", posixpath.relpath(new_abs, "xl/worksheets"))
            self._extra[f"xl/worksheets/_rels/sheet{n}.xml.rels"] = etree.tostring(
                rr, xml_declaration=True, encoding="UTF-8", standalone=True)

        wb = self._tget("xl/workbook.xml")
        order = self._sheet_order()
        src_idx, new_idx = order.index(src), len(order)
        sid = max(int(x) for x in re.findall(r'<sheet [^>]*sheetId="(\d+)"', wb)) + 1
        rels = self._tget("xl/_rels/workbook.xml.rels")
        last_rid = max(int(x) for x in re.findall(r'Id=.rId(\d+)', rels))     # f-string 안에 역슬래시를 두지 않는다(Python 3.10/3.11)
        rid = f"rId{last_rid + 1}"
        wb = wb.replace("</sheets>", f'<sheet name={quoteattr(new_name)} sheetId="{sid}" r:id="{rid}"/></sheets>', 1)
        rels = rels.replace("</Relationships>", f'<Relationship Id="{rid}" Type="{WS_TYPE}" Target="worksheets/sheet{n}.xml"/></Relationships>')
        ct = self._tget("[Content_Types].xml").replace(
            "</Types>", f'<Override PartName="/{new_part}" ContentType="{WS_CT}"/></Types>')
        # 인쇄 영역 등 시트 범위 이름(_xlnm.*)도 새 시트용으로 복제
        added = []
        for m in re.finditer(r"<definedName ([^>]*)>([^<]*)</definedName>", wb):
            attrs, text = m.group(1), m.group(2)
            if f'localSheetId="{src_idx}"' in attrs and 'name="_xlnm.' in attrs:
                text2 = re.sub(rf"(?<![\w'])(?:'{re.escape(src)}'|{re.escape(src)})!", qname(new_name).replace("\\", "\\\\") + "!", text)
                attrs2 = attrs.replace(f'localSheetId="{src_idx}"', f'localSheetId="{new_idx}"')
                added.append(f"<definedName {attrs2}>{text2}</definedName>")
        if added and "</definedNames>" in wb:
            wb = wb.replace("</definedNames>", "".join(added) + "</definedNames>", 1)
        self._tset("xl/workbook.xml", wb)
        self._tset("xl/_rels/workbook.xml.rels", rels)
        self._tset("[Content_Types].xml", ct)
        self._sheet_parts[new_name] = new_part
        self._structure_changed = True
        return new_name

    # ------------------------------------------------------------ 이름 변경
    def rename_sheet(self, old: str, new: str) -> str:
        new = valid_sheet_name(new)
        if new == old:
            return new
        if new in self._sheet_parts:
            raise ValueError(f"이미 있는 시트 이름: {new}")
        wb = self._tget("xl/workbook.xml")
        wb, n = re.subn(rf"(<sheet [^>]*?name=){re.escape(quoteattr(old))}", lambda m: m.group(1) + quoteattr(new), wb, count=1)
        if n != 1:
            raise ValueError(f"시트를 찾지 못했습니다: {old}")
        pat = re.compile(rf"(?<![\w'])(?:'{re.escape(old)}'|{re.escape(old)})!")
        rep = qname(new) + "!"
        wb = re.sub(r"(<definedName [^>]*>)([^<]*)(</definedName>)", lambda m: m.group(1) + pat.sub(lambda _: rep, m.group(2)) + m.group(3), wb)
        self._tset("xl/workbook.xml", wb)
        # 다른 시트의 수식에 있는 직접 참조도 갱신
        for part in list(self._all_parts()):
            if not re.match(r"^xl/worksheets/sheet\d+\.xml$", part):
                continue
            if part in self._trees:
                for f in self._trees[part].getroot().iter(f"{{{NS}}}f"):
                    if f.text and pat.search(f.text):
                        f.text = pat.sub(lambda _: rep, f.text)
            else:
                raw = self._read(part).decode("utf-8")
                if pat.search(raw):
                    raw2 = re.sub(r"(<f[^>]*>)([^<]*)(</f>)", lambda m: m.group(1) + pat.sub(lambda _: rep, m.group(2)) + m.group(3), raw)
                    if raw2 != raw:
                        self._modified[part] = raw2.encode("utf-8")
        self._sheet_parts[new] = self._sheet_parts.pop(old)
        self._structure_changed = True
        return new

    def _drop_calc_chain(self):
        """calcChain.xml(수식 계산 순서 목록)은 시트 구성이 바뀌면 엑셀이 파일을 손상으로 보므로 제거한다(엑셀이 다시 만든다)."""
        part = "xl/calcChain.xml"
        if not self._exists(part):
            return
        self._removed.add(part)
        self._extra.pop(part, None)
        rels = re.sub(r'<Relationship [^>]*?calcChain[^>]*?/>', "", self._tget("xl/_rels/workbook.xml.rels"))
        ct = re.sub(r'<Override PartName="/xl/calcChain.xml"[^>]*?/>', "", self._tget("[Content_Types].xml"))
        self._tset("xl/_rels/workbook.xml.rels", rels)
        self._tset("[Content_Types].xml", ct)

    # ------------------------------------------------------------ 삭제
    def delete_sheet(self, name: str):
        self._drop_calc_chain()
        order = self._sheet_order()
        idx = order.index(name)
        part = self._sheet_parts[name]
        wb = self._tget("xl/workbook.xml")
        rid = re.search(rf'<sheet [^>]*?name={re.escape(quoteattr(name))}[^>]*?r:id="(rId\d+)"', wb).group(1)
        wb = re.sub(rf'<sheet [^>]*?name={re.escape(quoteattr(name))}[^>]*?/>', "", wb, count=1)

        def fix_names(m):
            attrs = m.group(1)
            ls = re.search(r'localSheetId="(\d+)"', attrs)
            if not ls:
                return m.group(0)
            i = int(ls.group(1))
            if i == idx:
                return ""
            return m.group(0).replace(f'localSheetId="{i}"', f'localSheetId="{i - 1}"', 1) if i > idx else m.group(0)
        wb = re.sub(r"<definedName ([^>]*)>[^<]*</definedName>", fix_names, wb)
        rels = self._tget("xl/_rels/workbook.xml.rels")
        rels = re.sub(rf'<Relationship [^>]*?Id="{rid}"[^>]*?/>', "", rels)
        ct = re.sub(rf'<Override PartName="/{re.escape(part)}"[^>]*?/>', "", self._tget("[Content_Types].xml"))
        self._tset("xl/workbook.xml", wb)
        self._tset("xl/_rels/workbook.xml.rels", rels)
        self._tset("[Content_Types].xml", ct)
        # 시트 파트와 그 전용 관계 파트 제거(다른 곳에서 참조하지 않는 인쇄설정/vml만)
        gone = {part}
        rp = f"xl/worksheets/_rels/{posixpath.basename(part)}.rels"
        if self._exists(rp):
            rr = etree.fromstring(self._read(rp))
            gone.add(rp)
            for rel in rr:
                if rel.get("TargetMode") != "External":
                    tgt = posixpath.normpath(posixpath.join("xl/worksheets", rel.get("Target")))
                    gone.add(tgt)
                    gone.add(f"xl/drawings/_rels/{posixpath.basename(tgt)}.rels")
        still = set()
        for p in self._all_parts():
            if p.endswith(".rels") and p not in gone:
                base = posixpath.dirname(posixpath.dirname(p))
                for rel in etree.fromstring(self._read(p)):
                    if rel.get("TargetMode") != "External":
                        still.add(posixpath.normpath(posixpath.join(base, rel.get("Target"))))
        for g in gone:
            if g not in still and self._exists(g):
                self._removed.add(g)
                self._extra.pop(g, None)
        self._trees.pop(part, None)
        self._sheet_parts.pop(name)
        self._structure_changed = True

    # ------------------------------------------------------------ 순서 변경
    def reorder_sheets(self, order: list):
        """시트 탭 순서를 order 대로 바꾼다. 시트별 이름 범위(localSheetId)와 활성 탭 번호도 함께 옮긴다."""
        cur = self._sheet_order()
        if sorted(order) != sorted(cur):
            raise ValueError("reorder_sheets: 시트 이름 목록이 현재 시트와 다릅니다")
        wb = self._tget("xl/workbook.xml")
        elems = dict(zip(cur, re.findall(r"<sheet [^>]*/>", wb)))
        wb = re.sub(r"(<sheets>)(.*?)(</sheets>)", lambda m: m.group(1) + "".join(elems[n] for n in order) + m.group(3),
                    wb, count=1, flags=re.S)
        idx = {cur.index(n): i for i, n in enumerate(order)}
        wb = re.sub(r'localSheetId="(\d+)"', lambda m: f'localSheetId="{idx[int(m.group(1))]}"', wb)
        wb = re.sub(r'(activeTab|firstSheet)="(\d+)"', lambda m: f'{m.group(1)}="{idx.get(int(m.group(2)), 0)}"', wb)
        self._tset("xl/workbook.xml", wb)
        self._structure_changed = True

    # ------------------------------------------------------------ 저장
    def save(self, out_path: str):
        for part, tree in self._trees.items():
            data = etree.tostring(tree, xml_declaration=True, encoding="UTF-8", standalone=True)
            (self._extra if part in self._extra else self._modified)[part] = data
        if getattr(self, "_structure_changed", False):
            self._sync_app_xml()
        wb = self._tget("xl/workbook.xml")        # 수식 캐시값 갱신을 위해 열 때 전체 재계산
        if "fullCalcOnLoad" not in wb:
            if re.search(r"<calcPr\b", wb):
                wb = re.sub(r"<calcPr\b", '<calcPr fullCalcOnLoad="1"', wb, count=1)
            else:
                wb = wb.replace("</workbook>", '<calcPr fullCalcOnLoad="1"/></workbook>')
            self._tset("xl/workbook.xml", wb)
        for part, text in self._text.items():
            (self._extra if part in self._extra else self._modified)[part] = text.encode("utf-8")
        removed = self._removed - set(self._extra)      # 삭제 후 같은 이름으로 새로 만든 파트는 되살린다
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as zout:
            for info in self._infos:
                if info.filename in removed:
                    continue
                data = self._extra.get(info.filename)
                if data is None:
                    data = self._modified.get(info.filename)
                if data is None:
                    data = self._zin.read(info.filename)
                zout.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
            existing = {i.filename for i in self._infos}
            for part, data in self._extra.items():
                if part not in existing:
                    zout.writestr(part, data, compress_type=zipfile.ZIP_DEFLATED)
        self._zin.close()
