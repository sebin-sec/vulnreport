"""서버별 시트 양식의 통합표 시트(행마다 Hostname 이 있는 서버 x 항목 표) 채우기.

통합표는 행마다 Hostname 이 있는 '서버 x 점검항목' 긴 표다. 양식마다 구성이 제각각이라(샘플 1대가 값으로 적혀 있거나,
ROW() 계산의 항목 수가 실제 항목 수와 다르거나, 결과 칸이 비어 있는 등) 양식 수식을 늘려 쓰지 않고 머리글 이름으로
열 역할을 정해 표를 새로 만든다.
- 자산 정보(Hostname/IP/업무명/OS ...): 자산 시트의 같은 이름 머리글 값
- 항목 정보(영역/코드/항목명/위험도): 서버 시트 원본(template)의 값
- 1차 결과/내용: 서버 시트의 해당 칸을 가리키는 수식(서버 시트를 고치면 통합표도 따라감), 캐시값 함께 기록
- 그 밖의 열(이행점검, 조치예정일, 비고 등): 비움(이어쓰기에서는 기존 서버 행의 값 유지)
"""
import re

from lxml import etree

from .xlsx_patch import NS, XML_SPACE, _XML_BAD, col_to_num, split_ref

_HOST = re.compile(r"^(hostname|호스트\s*명)$", re.I)
_NO = re.compile(r"^(no\.?|번호|순번|연번)$", re.I)
_AREA = re.compile(r"^(점검\s*영역|진단\s*영역|영역|세부\s*항목|분류|구분)$")
_RISK = re.compile(r"^(위험도|중요도)$")


def _h(v) -> str:
    return re.sub(r"\s+", " ", str(v).replace("\n", " ").replace("\xa0", " ")).strip() if v is not None else ""


def _n(s) -> str:
    return re.sub(r"[\s_\-\.\(\)/]", "", str(s).lower())


def find_combined(wb, exclude=()) -> list:
    """머리글 행에 Hostname, 항목 코드, 1차 결과 열이 함께 있는 시트(통합표)."""
    from .report_fill import CODE_HDR, DESC_HDR, RESULT_HDR, SKIP_HDR
    out = []
    for ws in wb:
        if ws.title in exclude:
            continue
        for hr in range(1, 11):
            cells = {c.column_letter: _h(c.value) for c in ws[hr] if c.value is not None and not str(c.value).startswith("=")}
            host = next((k for k, v in cells.items() if _HOST.match(v)), None)
            code = next((k for k, v in cells.items() if CODE_HDR.match(v)), None)
            res = next((k for k, v in cells.items() if RESULT_HDR.search(v) and not SKIP_HDR.search(v)), None)
            if host and code and res:
                desc = next((k for k, v in cells.items() if DESC_HDR.search(v) and not SKIP_HDR.search(v) and k != res), None)
                out.append({"sheet": ws.title, "header_row": hr, "headers": cells, "res": res, "desc": desc})
                break
    return out


def _roles(comb: dict, asset_hdr: dict) -> dict:
    """열 문자 -> 역할 ('no' | 'host' | 'code' | 'name' | 'area' | 'risk' | 'res' | 'desc' | ('asset', 자산 시트 열) | ('field', 필드))."""
    from .asset_fill import header_field
    from .report_fill import CODE_HDR, NAME_HDR
    out = {}
    for col, text in comb["headers"].items():
        if col == comb["res"]:
            out[col] = "res"
        elif col == comb["desc"]:
            out[col] = "desc"
        elif _NO.match(text):
            out[col] = "no"
        elif _HOST.match(text):
            out[col] = "host"
        elif CODE_HDR.match(text):
            out[col] = "code"
        elif NAME_HDR.match(text):
            out[col] = "name"
        elif _AREA.match(text):
            out[col] = "area"
        elif _RISK.match(text):
            out[col] = "risk"
        elif _n(text) in asset_hdr:
            out[col] = ("asset", asset_hdr[_n(text)])
        elif header_field(text):
            out[col] = ("field", header_field(text))
    return out


def _cell(ref: str, style, value=None, formula=None, cache=None):
    c = etree.Element(f"{{{NS}}}c", r=ref)
    if style:
        c.set("s", style)
    if formula is not None:
        etree.SubElement(c, f"{{{NS}}}f").text = formula
        if cache not in (None, ""):
            if isinstance(cache, (int, float)) and not isinstance(cache, bool):
                etree.SubElement(c, f"{{{NS}}}v").text = repr(cache)
            else:
                c.set("t", "str")
                etree.SubElement(c, f"{{{NS}}}v").text = _XML_BAD.sub("", str(cache))
    elif value not in (None, ""):
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            etree.SubElement(c, f"{{{NS}}}v").text = repr(value)
        else:
            c.set("t", "inlineStr")
            t = etree.SubElement(etree.SubElement(c, f"{{{NS}}}is"), f"{{{NS}}}t")
            t.text = _XML_BAD.sub("", str(value))
            t.set(XML_SPACE, "preserve")
    return c


_XM = "http://schemas.microsoft.com/office/excel/2006/main"


def _x14_sqref(root, fn):
    """확장(x14) 조건부서식/데이터 유효성의 범위(<xm:sqref>)도 함께 고친다."""
    for e in root.iter(f"{{{_XM}}}sqref"):
        if e.text:
            e.text = fn(e.text)


def _qs(name: str) -> str:
    return "'" + name.replace("'", "''") + "'"


def fill_combined(p, wb, comb: dict, assets: list, names: list, tmpl, asset_info: dict, cached, keep_old: bool = False) -> dict:
    """통합표 한 시트를 서버 수 x 항목 수 행으로 다시 만든다.
    wb: 자산이 입력된 양식(openpyxl, 수식 그대로). tmpl: 서버 시트 원본 DetailLayout. names: 자산별 서버 시트 이름.
    cached(idx, row) -> (결과, 내용): 서버 시트 칸의 값(캐시값용). keep_old: 이어쓰기 - 기존 서버 행의 기타 열 값을 유지."""
    sheet, hr = comb["sheet"], comb["header_row"]
    ws = wb[sheet]
    # 자산 시트 머리글 -> 열
    aws = wb[asset_info["sheet"]]
    asset_hdr = {}
    for c in aws[asset_info["header_row"]]:
        if c.value is not None and _n(_h(c.value)) not in asset_hdr:
            asset_hdr[_n(_h(c.value))] = c.column_letter
    roles = _roles(comb, asset_hdr)
    # 서버 시트 원본의 항목 정보 열
    tws = wb[tmpl.sheet]
    thead = {c.column_letter: _h(c.value) for c in tws[tmpl.header_row] if c.value is not None}
    tcol = {"code": tmpl.code_col, "name": tmpl.name_col,
            "area": next((k for k, v in thead.items() if _AREA.match(v)), None),
            "risk": next((k for k, v in thead.items() if _RISK.match(v)), None)}
    items = [(off, tmpl.first_row + off) for off, _c, _n2 in tmpl.items]
    # 기존 표의 범위와 (이어쓰기용) 기타 열 값
    code_col = next(k for k, v in roles.items() if v == "code")
    host_col = next(k for k, v in roles.items() if v == "host")
    old_last = hr
    for r in range(hr + 1, ws.max_row + 1):
        if ws[f"{code_col}{r}"].value not in (None, "") or ws[f"{host_col}{r}"].value not in (None, ""):
            old_last = r
    # 사람이 적어 넣을 수 있는 열: 역할이 없거나 자산 정보 열(비고 등) → 이어쓰기에서 자산 값이 비어 있으면 기존 값을 유지
    other_cols = [c for c in comb["headers"] if c not in roles or isinstance(roles[c], tuple)]
    kept = {}
    if keep_old:
        for r in range(hr + 1, old_last + 1):
            key = (str(ws[f"{host_col}{r}"].value or "").lower(), str(ws[f"{code_col}{r}"].value or ""))
            vals = {c: ws[f"{c}{r}"].value for c in other_cols
                    if ws[f"{c}{r}"].value not in (None, "") and not str(ws[f"{c}{r}"].value).startswith("=")}
            if vals:
                kept[key] = vals
    # XML: 첫 데이터 행을 서식 원본으로 쓰고, 기존 데이터 행은 지운다
    root = p._tree(sheet).getroot()
    sd = root.find(f"{{{NS}}}sheetData")
    rows = {int(r.get("r")): r for r in sd}
    src = rows.get(hr + 1)
    styles = {split_ref(c.get("r"))[0]: c.get("s") for c in src} if src is not None else {}
    row_attr = {k: v for k, v in (src.attrib.items() if src is not None else []) if k != "r"}
    all_cols = sorted(set(styles) | set(comb["headers"]), key=col_to_num)
    n_items = len(items)
    new_last = hr + len(assets) * n_items
    delta = new_last - old_last
    new_rows = []                     # 새 행을 모두 만든 뒤에 시트를 고친다(도중 실패 시 양식이 반쯤 바뀌지 않도록)
    for idx, a in enumerate(assets):
        q = _qs(names[idx])
        arow = asset_info["first"] + idx
        for j, (off, drow) in enumerate(items):
            r = hr + 1 + idx * n_items + j
            el = etree.Element(f"{{{NS}}}row", attrib={**row_attr, "r": str(r)})
            res_v, desc_v = cached(idx, drow)
            host = a.get("hostname") or names[idx]
            for col in all_cols:
                ref, st, role = f"{col}{r}", styles.get(col), roles.get(col)
                if role == "no":
                    el.append(_cell(ref, st, idx + 1))
                elif role == "host":
                    el.append(_cell(ref, st, host))
                elif role in ("code", "name", "area", "risk"):
                    sc = tcol.get(role)
                    v = tws[f"{sc}{drow}"].value if sc else None
                    if isinstance(v, str) and v.startswith("="):
                        el.append(_cell(ref, st, formula=f"{q}!{sc}{drow}"))
                    else:
                        el.append(_cell(ref, st, _h(v) if isinstance(v, str) else v))
                elif role in ("res", "desc"):
                    sc = tmpl.result_col if role == "res" else tmpl.desc_col
                    el.append(_cell(ref, st, formula=f'IF({q}!{sc}{drow}="","",{q}!{sc}{drow})',
                                    cache=res_v if role == "res" else desc_v))
                else:
                    v = None
                    if isinstance(role, tuple):
                        v = aws[f"{role[1]}{arow}"].value if role[0] == "asset" else a.get(role[1])
                        if role[0] == "asset" and (v in (None, "") or str(v).startswith("=")):
                            v = None
                    if v in (None, "") and col in other_cols and tcol["code"]:
                        v = kept.get((str(host).lower(), str(tws[f"{tcol['code']}{drow}"].value or "")), {}).get(col)
                    el.append(_cell(ref, st, v))
            new_rows.append(el)
    for r, el in rows.items():
        if hr < r <= old_last:
            sd.remove(el)
    if delta:                         # 표 아래 다른 행(메모 등)이 있으면 함께 옮긴다
        for el in sd:
            r = int(el.get("r"))
            if r > old_last:
                el.set("r", str(r + delta))
                for c in el:
                    cc, _ = split_ref(c.get("r"))
                    c.set("r", f"{cc}{r + delta}")
    anchor = None
    for el in sd:
        if int(el.get("r")) <= hr:
            anchor = el
    for el in reversed(new_rows):
        if anchor is None:
            sd.insert(0, el)
        else:
            anchor.addnext(el)
    # 표 범위를 쓰는 곳: dimension, 자동 필터, 조건부서식/데이터 유효성, 인쇄 영역/필터 이름
    dim = root.find(f"{{{NS}}}dimension")
    if dim is not None and ":" in dim.get("ref", ""):
        a0, b0 = dim.get("ref").split(":")
        cb, rb = split_ref(b0)
        dim.set("ref", f"{a0}:{cb}{max(rb + delta, new_last)}")
    af = root.find(f"{{{NS}}}autoFilter")
    if af is not None and ":" in af.get("ref", ""):
        a0, b0 = af.get("ref").split(":")
        af.set("ref", f"{a0}:{split_ref(b0)[0]}{new_last}")

    def _end(m):                      # 인쇄 영역/필터 이름의 끝 행이 기존 표 안이면 새 마지막 행으로
        return m.group(1) + str(new_last) if hr < int(m.group(2)) <= old_last else m.group(0)
    for tag in ("conditionalFormatting", "dataValidation"):
        for e in root.iter(f"{{{NS}}}{tag}"):
            e.set("sqref", re.sub(rf"(\b[A-Z]{{1,3}}{hr + 1}:[A-Z]{{1,3}})(\d+)\b",
                                  lambda m: m.group(1) + str(new_last), e.get("sqref")))
    p.replace_defined_names(rf"('?{re.escape(sheet)}'?!\$[A-Z]{{1,3}}\${hr}:\$[A-Z]{{1,3}}\$)(\d+)", _end)
    _x14_sqref(root, lambda sq: re.sub(rf"(\b[A-Z]{{1,3}}{hr + 1}:[A-Z]{{1,3}})(\d+)\b", lambda m: m.group(1) + str(new_last), sq))
    p._drop_calc_chain()
    return {"sheet": sheet, "servers": len(assets), "items": n_items, "rows": len(new_rows)}
