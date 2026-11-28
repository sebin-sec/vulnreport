"""자산목록 파일 -> 결과보고서 엑셀의 자산목록 시트 자동 입력."""
import csv
import re
import warnings
from dataclasses import dataclass, field

import openpyxl

from .classify import classify, classify_all, infer_template_type, label_of, matches_spec
from .xlsx_patch import XlsxPatcher

warnings.filterwarnings("ignore")

# 표준 필드 -> 헤더 동의어
SYNONYMS = {  # 리스트 앞쪽일수록 우선순위 높음
    "hostname": ["hostname", "host명", "호스트명", "호스트", "서버명", "자산명", "host"],
    "ip": ["ip", "ip주소", "ipaddress", "아이피"],
    "purpose": ["업무명", "대상명", "장비명", "시스템명", "서비스명", "용도", "업무", "업무내용"],
    "os": ["os", "osversion", "os버전", "운영체제", "버전", "version"],
    "platform": ["platform", "플랫폼", "dbms", "dbms종류", "db종류", "데이터베이스종류"],
    "location": ["위치", "설치위치", "장비설치위치", "장소", "센터", "설치장소"],
    "dept": ["업무팀", "관리부서", "부서", "팀", "담당부서"],
    "owner": ["담당자", "담당자명", "취급자또는관리자성명", "관리자", "운영담당자"],
    "category": ["대분류", "분류"],
    "subcategory": ["소분류"],
    "group": ["구분"],
    "asset_id": ["자산식별코드", "자산번호", "자산id", "자산코드"],
    "note": ["비고", "기타", "remark", "note"],
}


def norm(s) -> str:
    return re.sub(r"[\s_\-\.\(\)/]", "", str(s).lower()) if s is not None else ""


_LOOKUP = {norm(w): f for f, ws in SYNONYMS.items() for w in ws}
_RANK = {norm(w): i for ws in SYNONYMS.values() for i, w in enumerate(ws)}


def header_field(v):
    return _LOOKUP.get(norm(v))


def find_header_row(rows, max_scan=15):
    """상위 max_scan행 중 표준 필드로 인식되는 셀이 가장 많은 행(최소 2종)."""
    best, best_n = None, 1
    for idx, row in enumerate(rows[:max_scan]):
        fs = {header_field(v) for v in row if header_field(v)}
        n = len(fs)
        if n > best_n and ({"hostname", "ip"} & fs):
            best, best_n = idx, n
    return best


@dataclass
class AssetList:
    assets: list = field(default_factory=list)
    mapping: dict = field(default_factory=dict)   # 시트명 -> {표준필드: 원본 헤더명}
    per_sheet: dict = field(default_factory=dict)  # 시트명 -> 읽은 건수(필터 전/후)
    skipped_sheets: list = field(default_factory=list)
    type_counts: dict = field(default_factory=dict)  # 유형 -> 건수(필터 전 전체)


def _sheets(path: str):
    """[(시트명, rows)] ; csv는 단일 시트."""
    if path.lower().endswith(".csv"):
        for enc in ("utf-8-sig", "cp949"):
            try:
                with open(path, encoding=enc, newline="") as f:
                    return [("csv", [list(r) for r in csv.reader(f)])]
            except UnicodeDecodeError:
                continue
        raise ValueError("CSV 인코딩을 인식하지 못했습니다")
    wb = openpyxl.load_workbook(path, data_only=True)  # 병합 범위 확인을 위해 일반 모드
    out = []
    for ws in wb:
        rows = [list(r) for r in ws.iter_rows(values_only=True)]
        out.append((ws.title, rows))
    return out


def _parse_sheet(rows):
    h = find_header_row(rows)
    if h is None:
        return None
    best = {}
    for i, v in enumerate(rows[h]):
        f = header_field(v)
        if f and (f not in best or _RANK[norm(v)] < _RANK[norm(rows[h][best[f]])]):
            best[f] = i
    mapping = {f: str(rows[h][i]) for f, i in best.items()}
    items, last_group = [], None
    for row in rows[h + 1:]:
        a = {f: (row[i] if i < len(row) else None) for f, i in best.items()}
        a = {f: (v.strip() if isinstance(v, str) else v) for f, v in a.items()}
        if a.get("group"):           # 병합 셀로 첫 행에만 있는 구분 값 채우기
            last_group = a["group"]
        elif a.get("hostname") or a.get("ip"):
            a["group"] = last_group
        if not a.get("hostname") and not a.get("ip"):
            continue                 # 총계/빈 행
        if a.get("ip") is not None:
            ip = a["ip"]
            a["ip"] = str(int(ip)) if isinstance(ip, float) and ip.is_integer() else str(ip).strip()
        for f in ("hostname", "purpose", "os", "location"):
            if isinstance(a.get(f), str):
                a[f] = a[f].replace(" ", " ").strip()
        items.append(a)
    return mapping, items


def read_asset_list(path: str, asset_type: str | None = None, sheets: list | None = None) -> AssetList:
    """자산목록을 읽어 유형별로 분류한다. asset_type을 주면 해당 유형만 반환."""
    res = AssetList()
    seen = set()
    for name, rows in _sheets(path):
        if sheets and not any(k in name for k in sheets):
            res.skipped_sheets.append(name)
            continue
        parsed = _parse_sheet(rows)
        if parsed is None:
            res.skipped_sheets.append(name)
            continue
        mapping, items = parsed
        res.mapping[name] = mapping
        stat = {"읽음": len(items), "반영": 0}
        for a in items:
            a["_types"] = classify_all(a, name)
            a["_type"], a["_type_label"] = a["_types"][0]
            a["_sheet"] = name
            res.type_counts[a["_type_label"]] = res.type_counts.get(a["_type_label"], 0) + 1
            if asset_type and not matches_spec(a, asset_type):
                continue
            key = (str(a.get("hostname") or "").lower(), a.get("ip"))
            if key in seen:      # 시트 간 중복((Hostname, IP) 동일)은 처음 것만 사용
                continue
            seen.add(key)
            res.assets.append(a)
            stat["반영"] += 1
        res.per_sheet[name] = stat
    if not res.mapping:
        raise ValueError("자산목록에서 Hostname/IP 헤더를 가진 시트를 찾지 못했습니다")
    return res


ASSET_SHEET_HINTS = ["진단대상", "점검대상", "자산목록", "자산"]


def _asset_sheet_info(ws, wb):
    rows = [[c.value for c in r] for r in ws.iter_rows(min_row=1, max_row=15)]
    h = find_header_row(rows)
    if h is None:
        return None
    cols = {}
    for c in ws[h + 1]:
        f = header_field(c.value)
        if f and f not in cols:
            cols[f] = c.column_letter
    prefilled = [c.value for r in ws.iter_rows(min_row=h + 2, max_row=h + 6) for c in r
                 if isinstance(c.value, str) and not c.value.startswith("=")]
    return {
        "sheet": ws.title, "header_row": h + 1, "cols": cols, "first": h + 2,
        "capacity": ws.max_row - (h + 1), "last_row": ws.max_row,
        "all_sheets": wb.sheetnames, "prefilled": prefilled,
    }


_DETAIL_HDR = re.compile(r"점검\s*항목|항목\s*코드|항목명|점검\s*결과|진단\s*결과")


def find_asset_sheet(xlsx_path: str):
    """보고서 양식의 자산시트 정보를 dict로 반환. 시트명에 힌트(진단대상/점검대상/자산목록/자산)가 있는 시트를 먼저 보고,
    없으면 머리글에 Hostname/IP 열이 있고 점검 항목 열이 없는 시트를 자산시트로 본다."""
    wb = openpyxl.load_workbook(xlsx_path, data_only=False)
    for ws in wb:
        if any(h in ws.title for h in ASSET_SHEET_HINTS):
            info = _asset_sheet_info(ws, wb)
            if info:
                return info
    for ws in wb:
        head = " ".join(str(c.value) for r in ws.iter_rows(min_row=1, max_row=15) for c in r if c.value is not None)
        if _DETAIL_HDR.search(head):
            continue
        info = _asset_sheet_info(ws, wb)
        if info and ({"hostname", "ip"} & set(info["cols"])):
            return info
    raise ValueError("보고서 양식에서 자산목록 시트를 찾지 못했습니다(시트명에 진단대상/점검대상/자산목록 등이 있거나, 머리글에 Hostname/IP 열이 있어야 합니다)")


def existing_assets(template: str) -> list:
    """이미 자산이 입력된 보고서의 자산 시트에서 위에서부터 연속된 자산 행들을 [{'hostname','ip'}] 로 읽는다(이어쓰기용)."""
    info = find_asset_sheet(template)
    ws = openpyxl.load_workbook(template, data_only=False)[info["sheet"]]
    cols = info["cols"]
    out = []
    for r in range(info["first"], ws.max_row + 1):
        h = ws[f"{cols['hostname']}{r}"].value if "hostname" in cols else None
        i = ws[f"{cols['ip']}{r}"].value if "ip" in cols else None
        if h in (None, "") and i in (None, ""):
            break
        out.append({"hostname": str(h).strip() if h not in (None, "") else None,
                    "ip": str(i).strip() if i not in (None, "") else None})
    return out


def fill_assets(template: str, asset_file: str | None, out: str, asset_type: str | None = None,
                sheets: list | None = None, assets_override: list | None = None, skip: int = 0):
    """assets_override: 자산 순서를 직접 지정(이어쓰기). skip: 앞에서 skip개 자산 행은 건드리지 않는다."""
    import os
    info = find_asset_sheet(template)
    detected = infer_template_type(os.path.basename(template), info["all_sheets"], info["prefilled"])
    asset_type = asset_type or detected
    if asset_type is None and asset_file is None:
        asset_type = "unix_server"      # 자산목록 없이 결과 파일에서 만든 자산: 판정 엔진이 Unix/Linux 서버용이므로
    if asset_type is None:
        found = sorted(read_asset_list(asset_file, None, sheets).type_counts.items(), key=lambda kv: -kv[1])
        raise ValueError("보고서 양식의 자산 유형을 판별하지 못했습니다. 대상 유형을 지정해 주세요. "
                         "자산목록에서 발견된 유형: " + ", ".join(f"{k}({v})" for k, v in found))
    al = read_asset_list(asset_file, asset_type, sheets) if asset_file else None
    sheet, cols, first = info["sheet"], info["cols"], info["first"]
    assets = assets_override if assets_override is not None else al.assets
    p = XlsxPatcher(template)
    need_last = first + len(assets) - 1
    expanded = 0
    if need_last > info["last_row"]:  # 자산 수에 맞춰 양식 행 확장 (마지막 행의 서식/수식 복제)
        seq = {cols["asset_id"]} if "asset_id" in cols else set()
        for r in range(info["last_row"] + 1, need_last + 1):
            p.clone_row(sheet, info["last_row"], r, seq_cols=seq)
            expanded += 1
    ws_t = openpyxl.load_workbook(template)[sheet]
    for i, a in enumerate(assets):
        if i < skip:
            continue          # 이미 입력된 자산 행은 건드리지 않는다
        for f, col in cols.items():
            v = a.get(f)
            if v in (None, ""):
                t0 = ws_t[f"{col}{first}"].value
                if f == "category" and ws_t[f"{col}{first + i}"].value in (None, "") and t0 not in (None, "") and not str(t0).startswith("="):
                    v = t0        # 양식의 분류 고정값(예: '서버(Windows)')을 새 행에도 이어서 쓴다
                else:
                    continue  # 자산목록에 없는 필드는 양식의 기존 값 유지
            p.set_value(sheet, f"{col}{first + i}", v)
    # 양식에 미리 적혀 있던 샘플 행이 자산 수보다 많으면, 남는 샘플 행의 값(호스트명/IP 등)을 비운다(순번·분류 같은 양식 고정값은 유지)
    keep_fixed = {"asset_id", "category", "subcategory", "group"}
    wsx0 = openpyxl.load_workbook(template)[sheet]
    for r in range(first + len(assets), wsx0.max_row + 1):
        for f, col in cols.items():
            v0 = wsx0[f"{col}{r}"].value
            if f not in keep_fixed and v0 not in (None, "") and not (isinstance(v0, str) and v0.startswith("=")):
                p.set_value(sheet, f"{col}{r}", "")
    # 양식이 순번 보조 열(예: =ROW()-1)을 첫 데이터 행에만 두었다면 자산 행마다 같은 수식을 채운다
    # (다른 시트가 이 열로 자산 번호를 조회한다)
    wsx = openpyxl.load_workbook(template)[sheet]
    for c in wsx[first]:
        if isinstance(c.value, str) and re.match(r"^=ROW\(\)", c.value):
            for r in range(first, first + len(assets)):
                if not p.has_formula(sheet, f"{c.column_letter}{r}"):   # 공유 수식 등 기존 수식은 건드리지 않는다
                    p.set_formula(sheet, f"{c.column_letter}{r}", c.value)
    # 일련번호 칸(No.)이 샘플 행에만 상수로 있으면 자산 수만큼 이어서 채운다(다른 시트가 No. 로 자산을 조회한다)
    num_col = _numbering_col(wsx, info["header_row"], first, cols)
    if num_col:
        for i in range(skip, len(assets)):
            if not p.has_formula(sheet, f"{num_col}{first + i}"):
                p.set_value(sheet, f"{num_col}{first + i}", i + 1)
    if assets:
        _extend_asset_ranges(p, template, sheet, info["header_row"], first + len(assets) - 1)
    p.save(out)
    return {
        "report_type": asset_type, "report_type_label": label_of(asset_type),
        "auto_detected": asset_type == detected,
        "sheet": sheet, "header_row": info["header_row"], "filled": len(assets) - skip, "kept_existing": skip,
        "expanded_rows": expanded, "type_counts": al.type_counts if al else {label_of(asset_type): len(assets)},
        "sheets": al.per_sheet if al else {}, "skipped_sheets": al.skipped_sheets if al else [],
        "source_mapping": al.mapping if al else {}, "template_columns": cols,
    }


_NUM_HDR = re.compile(r"^(no\.?|번호|순번|연번)$", re.I)


def _numbering_col(wsx, header_row: int, first: int, mapped_cols: dict):
    """자산 시트의 일련번호 칸(머리글이 No./번호/순번)이고, 첫 데이터 행에 정수 상수가 있으며 이미 매핑된 필드 열이 아니면 그 열 문자."""
    used = set(mapped_cols.values())
    for c in wsx[header_row]:
        if isinstance(c.value, str) and _NUM_HDR.match(c.value.strip()) and c.column_letter not in used:
            v = wsx[f"{c.column_letter}{first}"].value
            if isinstance(v, (int, float)) or (isinstance(v, str) and v.strip().isdigit()):
                return c.column_letter
    return None


def _extend_asset_ranges(p, template: str, sheet: str, header_row: int, need_last: int) -> int:
    """다른 시트의 조회 수식이 자산 시트의 고정 범위(예: 'Assets'!$C$4:$K$6 = 샘플 2대)를 참조하면, 자산 수만큼 끝 행을 늘린다."""
    head = r"'?" + re.escape(sheet) + r"'?!\$?[A-Z]{1,3}\$?" + str(header_row) + r":\$?[A-Z]{1,3}\$?"
    ends = set()
    for ws in openpyxl.load_workbook(template):
        for row in ws.iter_rows():
            for c in row:
                v = c.value
                if isinstance(v, str) and v.startswith("=") and sheet in v:
                    ends.update(int(m.group(1)) for m in re.finditer(head + r"(\d+)", v))
    n = 0
    for e in sorted(x for x in ends if x < need_last):
        for name in p.sheet_names:
            n += p.replace_in_sheet(name, "(" + head + ")" + str(e) + r"(?!\d)", r"\g<1>" + str(need_last), sqrefs=False)
    return n
