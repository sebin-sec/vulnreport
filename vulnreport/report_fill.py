"""진단 결과(txt) 판정 -> 보고서 양식의 '결과(판정)' 열과 '현황(점검내용)' 열 자동 입력.

레이아웃 두 가지를 지원한다.
  stacked        : 한 시트에 자산별 항목 블록이 세로로 반복(예: 상세 시트)
  sheet_per_asset: 자산마다 시트가 하나씩(호스트명 시트)
열은 헤더 이름으로 탐지하고, 수식이 들어 있는 집계용 열/시트는 건드리지 않는다.
"""
import os
import re
import warnings
from dataclasses import dataclass, field

import openpyxl

from .asset_fill import fill_assets, read_asset_list
from .data.kisa_unix import resolve_item
from .data.kisa_windows import NAMES_W, resolve_item as resolve_item_w
from .judge.linux_kisa import judge_for_report
from .judge.windows_kisa import judge_for_report as judge_for_report_w
from .judge.db_kisa import judge_for_report as judge_for_report_d
from .judge.pc_kisa import judge_for_report as judge_for_report_pc
from .judge.web_kisa import judge_for_report as judge_for_report_web
from .judge.hv_kisa import judge_for_report as judge_for_report_hv
from .data.kisa_hv import NAMES_HV, resolve_item as resolve_item_hv
from .judge.net_kisa import judge_for_report as judge_for_report_net
from .data.kisa_net import NAMES_NET, resolve_item as resolve_item_net
from .data.kisa_web import NAMES_WEB, resolve_item as resolve_item_web
from .data.kisa_pc import NAMES_PC, resolve_item as resolve_item_pc
from .data.kisa_db import NAMES_D, resolve_item as resolve_item_d
from .judge.status import compose, status_text
from .parsers.detect import detect_platform, parse_any
from .parsers.linux_kisa import UnsupportedFormat
from .xlsx_patch import XlsxPatcher

warnings.filterwarnings("ignore")

RESULT_HDR = re.compile(r"(최초\s*결과|1차\s*(점검\s*)?결과|^1차\s*점검$|^진단$|^판정$|^결과$|점검\s*결과|진단\s*결과|판정\s*결과)")
DESC_HDR = re.compile(r"(최초\s*점검\s*내용|1차\s*(점검\s*)?(내용|설정)|현재\s*설정|현재\s*상태|^현황$|점검\s*현황|진단\s*현황|점검\s*내용|진단\s*내용|상세\s*내용)")
SKIP_HDR = re.compile(r"(이행|조치|재점검)")
CODE_HDR = re.compile(r"^(항목\s*코드|CODE|코드)$", re.I)
NAME_HDR = re.compile(r"^(점검\s*항목|진단\s*항목|항목명|항목)$")


def _h(v):
    return re.sub(r"\s+", " ", str(v).replace("\n", " ")).strip() if v is not None else ""


@dataclass
class DetailLayout:
    sheet: str
    header_row: int
    first_row: int
    last_row: int
    result_col: str
    desc_col: str
    code_col: str | None
    name_col: str | None
    kind: str = "stacked"                 # stacked | sheet_per_asset
    key_formula: bool = False             # 항목코드/이름 열이 수식이면 집계용 시트
    items: list = field(default_factory=list)   # [(row_offset, 코드, 이름)] 블록 하나


def _find_layouts(template: str):
    """결과/현황 열이 있고 그 열이 수식이 아닌(입력용) 시트들을 모두 찾는다."""
    wb = openpyxl.load_workbook(template, data_only=False)
    out = []
    for ws in wb:
        for hr in range(1, 16):
            cells = {c.column_letter: _h(c.value) for c in ws[hr] if c.value is not None}
            res = next((k for k, v in cells.items() if RESULT_HDR.search(v) and not SKIP_HDR.search(v)), None)
            desc = next((k for k, v in cells.items() if DESC_HDR.search(v) and not SKIP_HDR.search(v) and k != res), None)
            code = next((k for k, v in cells.items() if CODE_HDR.match(v)), None)
            name = next((k for k, v in cells.items() if NAME_HDR.match(v)), None)
            if not (res and desc and (code or name)):
                continue
            first = hr + 1
            # 입력용인지: 결과/현황 열의 첫 데이터 행들에 수식이 없어야 한다
            probe = [ws[f"{res}{r}"].value for r in range(first, min(first + 5, ws.max_row + 1))] + \
                    [ws[f"{desc}{r}"].value for r in range(first, min(first + 5, ws.max_row + 1))]
            if any(isinstance(v, str) and v.startswith("=") for v in probe):
                break
            kf = any(isinstance(ws[f"{c}{r}"].value, str) and str(ws[f"{c}{r}"].value).startswith("=")
                     for c in (code, name) if c for r in range(first, min(first + 3, ws.max_row + 1)))
            out.append(DetailLayout(ws.title, hr, first, ws.max_row, res, desc, code, name, key_formula=kf))
            break
    return out, wb


def _load_items(layout: DetailLayout, wb_values):
    """블록 하나의 항목(코드, 이름) 목록. 첫 항목 이름이 다시 나올 때까지가 한 블록."""
    ws = wb_values[layout.sheet]
    rows = []
    for r in range(layout.first_row, ws.max_row + 1):
        code = ws[f"{layout.code_col}{r}"].value if layout.code_col else None
        name = ws[f"{layout.name_col}{r}"].value if layout.name_col else None
        if code is None and name is None:
            break
        rows.append((r, code, name))
    if not rows:
        return []
    first_name = rows[0][2]
    block = []
    for i, (r, c, n) in enumerate(rows):
        if i > 0 and n == first_name and c == rows[0][1]:
            break
        block.append((r - layout.first_row, c, n))
    return block


def _has_host_column(ws, header_row: int) -> bool:
    return any(c.value is not None and re.match(r"^\s*(Hostname|호스트\s*명)\s*$", str(c.value).replace("\xa0", " "), re.I) for c in ws[header_row])


def detect_detail_layout(template: str):
    layouts, _ = _find_layouts(template)
    wbv = openpyxl.load_workbook(template, data_only=True)
    for ly in layouts:
        ly.items = _load_items(ly, wbv)
        ly.kind = "stacked" if len(ly.items) and (ly.last_row - ly.first_row + 1) >= 2 * len(ly.items) else "sheet_per_asset"
        if ly.kind == "sheet_per_asset" and len(ly.items) and ly.key_formula and _has_host_column(wbv[ly.sheet], ly.header_row):
            ly.kind = "stacked"          # 서버 블록이 하나뿐이어도 행마다 Hostname 열이 있는 표는 서버 수만큼 블록을 늘려 쓰는 양식이다
    if any(l.kind == "sheet_per_asset" and not l.key_formula for l in layouts):       # 서버별 시트가 따로 있으면 Hostname 열이 있는 시트는 집계용이다
        for ly in layouts:
            if ly.kind == "stacked" and ly.key_formula and (ly.last_row - ly.first_row + 1) < 2 * len(ly.items):
                ly.kind = "sheet_per_asset"
    # 항목명이 수식으로 계산되는 작은 시트(예: 통합 시트)는 서버별 시트가 아니라 집계용이므로 제외
    layouts = [ly for ly in layouts if not (ly.kind == "sheet_per_asset" and ly.key_formula)]
    # 값으로 채워진 통합표(행마다 Hostname 열이 있는 통합 시트)도 서버별 시트가 따로 있으면 서버 시트 원본으로 쓰지 않는다
    per = [ly for ly in layouts if ly.kind == "sheet_per_asset"]
    hosty = {ly.sheet for ly in per if _has_host_column(wbv[ly.sheet], ly.header_row)}
    if hosty and len(hosty) < len(per):
        layouts = [ly for ly in layouts if ly.sheet not in hosty]
    return layouts


# ------------------------------------------------------------------ 결과 파일 <-> 자산 매칭
def _host_of(path: str) -> str | None:
    from .parsers.sysinfo import sysinfo     # 머리글 'Hostname:' 또는 본문(uname/ipconfig)에서
    return sysinfo(path)["hostname"]


_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


def ips_of(text) -> set:
    """문자열 안의 IPv4 주소들(여러 개/구분자 섞여도 됨). 자리 앞 0은 무시해 비교한다(010.000.000.001 == 10.0.0.1)."""
    return {".".join(str(int(x)) for x in m.split(".")) for m in _IPV4.findall(str(text or ""))}


def _ip_of_file(path: str) -> set:
    from .parsers.sysinfo import sysinfo
    return ips_of(" ".join(sysinfo(path)["ips"]))


def _parse_key(key: str):
    """수동 지정 키: '호스트명', '호스트명@IP', 'IP' -> (호스트명 소문자|None, {IP})"""
    key = key.strip()
    if "@" in key:
        h, ip = key.split("@", 1)
        return h.strip().lower() or None, ips_of(ip)
    if ips_of(key) and re.fullmatch(r"[\d.\s,;/]+", key):
        return None, ips_of(key)
    return key.lower() or None, set()


def _norm_platform(v) -> str:
    return re.sub(r"[^0-9a-z]", "", str(v or "").lower()).replace("sqlserver", "mssql").replace("postgresql", "postgres").replace("mariadb", "mysql")


def _dbms_of(path: str):
    """결과 파일의 DBMS 키(정규화한 platform 문자열에 들어 있어야 하는 토큰). DB 결과가 아니면 None."""
    try:
        pf, R = parse_any(path)
    except Exception:
        return None
    if pf == "web":          # 웹 서비스: 한 서버에 Apache/Tomcat 등 여러 제품 -> 제품이 자산 구분 키
        return getattr(R, "product", None)
    d = getattr(R, "dbms", None) if pf == "db" else None
    return {"postgresql": "postgres"}.get(d, d)


_DATE_IN_NAME = re.compile(r"(?<!\d)(20\d{2})[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12]\d|3[01])(?:[-_.]?(\d{4,6}))?(?!\d)")


def _pick_latest(paths: list) -> tuple:
    """같은 자산의 결과 파일 여럿 중 가장 최근 것. 모든 파일 이름에 날짜(20260901, 2026-09-01, 뒤 시각 포함)가 있으면 그것으로,
    아니면 파일 수정 시각으로 비교한다(같으면 뒤에 준 파일). -> (사용할 파일, 버린 파일 목록, 비교 기준)"""
    marks = [_DATE_IN_NAME.search(os.path.basename(p)) for p in paths]
    if all(marks):
        keys, how = [tuple(m.groups(default="")) for m in marks], "파일 이름의 날짜"
    else:
        keys, how = [os.path.getmtime(p) if os.path.exists(p) else 0 for p in paths], "파일 수정 시각"
    best = max(range(len(paths)), key=lambda i: (keys[i], i))
    return paths[best], [p for i, p in enumerate(paths) if i != best], how


def match_results_ex(assets: list, results: list) -> dict:
    """결과 파일 <-> 자산 매칭. results: 파일 경로 또는 '키=경로'(키: 호스트명 / 호스트명@IP / IP).

    1) 호스트명이 같은 자산이 하나면 그 자산. 2) 여럿이면 결과 파일의 IP(머리글의 IP 또는 수동 지정)와 자산 IP로 구분.
    3) 호스트명이 자산에 없어도 IP가 하나의 자산에만 있으면 그 자산. 구분할 수 없으면 추측해서 넣지 않고 ambiguous 로 보고한다."""
    entries = []
    for r in results:
        if "=" in r and not os.path.exists(r):
            k, path = r.split("=", 1)
            h, ips = _parse_key(k)
            ips = ips or _ip_of_file(path)
        else:
            path = r
            from .parsers.sysinfo import sysinfo
            h = [x.lower() for x in (sysinfo(path)["hostname"],) if x]
            h, ips = (h if h else [None]), _ip_of_file(path)
            entries.append((h, ips, path))
            continue
        entries.append(([h], ips, path))
    a_host = [str(a.get("hostname") or "").lower() for a in assets]
    a_ips = [ips_of(a.get("ip")) for a in assets]
    matched, unmatched, ambiguous, ip_mismatch, how = {}, [], [], [], {}
    many = {}                       # 자산 인덱스 -> 그 자산에 매칭된 결과 파일들(여럿이면 최신 하나만 쓰고 알린다)
    for hs, ips, path in entries:
        h = hs[0]
        cands = []
        for h in hs:        # 파일명 호스트가 자산에 없으면 파일 내용(Hostname/uname)의 호스트로도 찾는다
            cands = [i for i, x in enumerate(a_host) if h and x == h]
            if cands:
                break
        by = "호스트명"
        if len(cands) > 1 and ips:
            narrowed = [i for i in cands if a_ips[i] & ips]
            if narrowed:
                cands, by = narrowed, "호스트명+IP"
        if not cands and ips:
            cands = [i for i, x in enumerate(a_ips) if x & ips]
            by = "IP"
        if len(cands) > 1:        # 같은 호스트/IP 에 DBMS 가 여럿이면 결과의 DBMS 로 구분한다
            dbms = _dbms_of(path)
            if dbms:
                narrowed = [i for i in cands if dbms in _norm_platform(assets[i].get("platform"))]
                if narrowed:
                    cands, by = narrowed, by + "+DBMS"
        if len(cands) == 1:
            i = cands[0]
            matched[i], how[i] = path, by
            many.setdefault(i, []).append(path)
            if ips and a_ips[i] and not (ips & a_ips[i]):
                ip_mismatch.append({"file": os.path.basename(path), "hostname": assets[i].get("hostname"),
                                    "result_ip": sorted(ips), "asset_ip": sorted(a_ips[i])})
        elif len(cands) > 1:
            ambiguous.append({"file": os.path.basename(path), "hostname": h, "result_ip": sorted(ips),
                              "candidates": [{"hostname": assets[i].get("hostname"), "ip": assets[i].get("ip")} for i in cands]})
        else:
            unmatched.append(path)
    # 결과 1개 + 자산 1개이고 아무것도 못 알아냈다면 짝지어 준다
    if len(assets) == 1 and not matched and len(results) == 1:
        matched[0] = results[0].split("=", 1)[-1]
        unmatched, ambiguous = [], []
    duplicates = []
    for i, ps in many.items():
        if len(ps) > 1:
            use, skip, basis = _pick_latest(ps)
            matched[i] = use
            duplicates.append({"hostname": assets[i].get("hostname"), "ip": assets[i].get("ip"), "used": os.path.basename(use),
                               "skipped": [os.path.basename(p) for p in skip], "by": basis})
    return {"matched": matched, "unmatched": unmatched, "ambiguous": ambiguous, "ip_mismatch": ip_mismatch, "how": how,
            "duplicates": duplicates}


def match_results(assets: list, results: list):
    """results: 파일 경로 또는 '키=경로'. -> ({자산 인덱스: 경로}, [매칭 못한 결과파일])"""
    m = match_results_ex(assets, results)
    return m["matched"], m["unmatched"] + [x["file"] for x in m["ambiguous"]]


# ------------------------------------------------------------------ 입력
def _judged(cache: dict, path: str, report: dict):
    """결과 파일을 판정한다. 지원하지 않는 형식이면 None을 돌려주고 오류를 report에 남긴다."""
    if path not in cache:
        try:
            pf, R = parse_any(path)
            vs = {"windows": judge_for_report_w, "db": judge_for_report_d, "pc": judge_for_report_pc, "web": judge_for_report_web, "hv": judge_for_report_hv, "net": judge_for_report_net}.get(pf, judge_for_report)(R)
            for k, v in vs.items():          # 현황 칸용: 결과 파일에 있던 해당 항목의 현황 원문
                v.status = status_text(R, k)
            nogap = [k for k, v in vs.items() if v.reason.startswith("결과 파일에서 해당 항목 증거를 찾지 못함")]
            if len(nogap) >= 5:       # 증거 블록이 없는 항목이 여럿이면 결과 파일이 중간에 끊긴 것일 수 있다
                report.setdefault("warnings", []).append(
                    f"{os.path.basename(path)}: 점검 항목 {len(nogap)}개의 증거가 결과 파일에 없습니다(결과 파일이 중간에 끊겼을 수 있음). 해당 항목은 인터뷰로 남깁니다.")
            cache[path] = vs
        except UnsupportedFormat as e:
            cache[path] = None
            report.setdefault("errors", []).append({"file": os.path.basename(path), "error": str(e)})
    return cache[path]


def _write_block(p: XlsxPatcher, sheet: str, layout: DetailLayout, base_row: int, verdicts: dict, stats: dict, sink=None):
    """sink(dict)를 주면 쓴 값을 {행: (결과, 내용)} 으로 남긴다(통합표 캐시값용)."""
    pre = next((str(k).split("-")[0] + "-" for k in verdicts), "U-")      # 판정 키 접두(W-/D-/U-)로 항목 이름 대응표를 고른다
    resolver = {"W-": resolve_item_w, "D-": resolve_item_d, "PC-": resolve_item_pc, "WEB-": resolve_item_web, "HV-": resolve_item_hv, "N-": resolve_item_net}.get(pre, resolve_item)
    for off, code, name in layout.items:
        key, how = resolver(name or "")
        if key is None and pre != "N-" and str(code or "").strip() in verdicts:      # 항목명이 수식이라 값이 없는 양식은 항목 코드로 짝짓는다
            key, how = str(code).strip(), "항목 코드"
        row = base_row + off
        if key is None or key not in verdicts:
            stats["skipped"].append((name, how))
            continue
        v = verdicts[key]
        text = compose(v.reason, v.status)
        p.set_value(sheet, f"{layout.result_col}{row}", v.result)
        p.set_value(sheet, f"{layout.desc_col}{row}", text)
        if sink is not None:
            sink[row] = (v.result, text)
        stats["filled"] += 1
        stats["counts"][v.result] = stats["counts"].get(v.result, 0) + 1


def _fill_per_asset(template_with_assets: str, assets: list, matched: dict, out: str, layouts: list):
    """자산마다 시트를 하나씩 쓰는 양식: 샘플 시트는 재사용(이름 변경), 모자라면 template 시트를 복제, 남으면 삭제."""
    from .xlsx_sheets import valid_sheet_name
    from .data.kisa_unix import NAMES_2026, norm
    is_tmpl_name = lambda l: bool(re.search(r"template|템플릿|양식", l.sheet, re.I))
    pre = "N-" if any(re.match(r"N-\d", str(c)) for _, c, _ in layouts[0].items) else "HV-" if any(str(c).startswith("HV-") for _, c, _ in layouts[0].items) else "WEB-" if any(str(c).startswith("WEB-") for _, c, _ in layouts[0].items) else "PC-" if any(str(c).startswith("PC-") for _, c, _ in layouts[0].items) else "W-" if any(str(c).startswith("W-") for _, c, _ in layouts[0].items) else ("D-" if any(str(c).startswith("D-") for _, c, _ in layouts[0].items) else "U-")
    cur = {norm(n) for n in {"W-": NAMES_W, "D-": NAMES_D, "PC-": NAMES_PC, "WEB-": NAMES_WEB, "HV-": NAMES_HV, "N-": NAMES_NET}.get(pre, NAMES_2026).values()}
    # 복제 원본: 현행(2026판) 항목명과 가장 많이 일치하는 시트. 동점이면 이름이 template 인 시트.
    # (template 시트가 구판이고 샘플 시트가 최신 구성인 양식이 있어서 이름만으로 고르지 않는다)
    score = lambda l: sum(norm(n) in cur for _, _, n in l.items) / max(len(l.items), 1)
    tmpl = max(layouts, key=lambda l: (round(score(l), 3), is_tmpl_name(l)))
    sig = lambda l: [(c, n) for _, c, n in l.items]
    others = [l for l in layouts if l.sheet != tmpl.sheet]
    # 샘플 시트는 원본과 항목 구성이 같을 때만 재사용한다. 구성이 다른 샘플은 제거해 모든 서버 시트를 원본 구조로 통일한다
    # (이름이 template 인 시트는 사용자의 양식이므로 지우지 않는다)
    slots = ([] if is_tmpl_name(tmpl) else [tmpl.sheet]) + [l.sheet for l in others if sig(l) == sig(tmpl) and not is_tmpl_name(l)]
    foreign = [l.sheet for l in others if sig(l) != sig(tmpl) and not is_tmpl_name(l)]
    keep_other = [l.sheet for l in others if is_tmpl_name(l) and sig(l) != sig(tmpl)]
    report = {"layout": {"kind": "sheet_per_asset", "template_sheet": tmpl.sheet, "result_col": tmpl.result_col,
                         "desc_col": tmpl.desc_col, "items_per_asset": len(tmpl.items), "reused_sample_sheets": len(slots)},
              "filled_assets": [], "warnings": [], "sheet_names": {}}
    if foreign:
        report["warnings"].append(f"샘플 시트 {', '.join(foreign)} 는 template 과 항목 구성이 달라 제거하고 template 구조로 통일했습니다")
    if keep_other:
        report["warnings"].append(f"구판 항목 구성의 {', '.join(keep_other)} 시트를 현행 {len(tmpl.items)}개 항목 구성으로 교체했습니다(서식 유지)")
    existing = {l.sheet.lower() for l in layouts if l.sheet not in slots}   # 재사용하는 샘플 시트 이름은 비워도 되는 이름
    p = XlsxPatcher(template_with_assets)
    orig_order = list(p.sheet_names)
    all_names = {n.lower() for n in p.sheet_names if n not in slots}
    names = []
    for i, a in enumerate(assets):
        base = valid_sheet_name(a.get("hostname") or f"asset{i + 1}")
        n, k = base, 2
        while n.lower() in {x.lower() for x in names} | all_names:
            suffix = f"_{k}"
            n, k = base[: 31 - len(suffix)] + suffix, k + 1
        if n != base:
            report["warnings"].append(f"Hostname '{base}' 중복 또는 기존 시트 이름과 충돌: 시트 이름을 '{n}'로 만들었습니다"
                                      "(시트 안의 Hostname 칸은 호스트명 값으로 고정)")
        names.append(n)
    old_slot_names = list(slots)
    for s in foreign:
        p.delete_sheet(s)
    for i, s in enumerate(slots):                     # 이름 충돌을 피하려고 임시 이름을 거친다(샘플 시트 이름과 같은 자산이 있을 수 있음)
        p.rename_sheet(s, f"__slot{i}")
    src = f"__slot{slots.index(tmpl.sheet)}" if tmpl.sheet in slots else tmpl.sheet
    for n in names[len(slots):]:                      # 원본이 깨끗한 상태일 때(값 입력 전) 먼저 복제한다
        p.clone_sheet(src, n)
    if keep_other:                                    # 구판 template 시트를 현행 구성의 빈 시트로 교체
        old_t = keep_other[0]
        p.clone_sheet(src, "__newtmpl")
        p.delete_sheet(old_t)
        p.rename_sheet("__newtmpl", old_t)
    for i, s in enumerate(slots):
        if i < len(names):
            p.rename_sheet(f"__slot{i}", names[i])
        else:
            p.delete_sheet(f"__slot{i}")              # 자산보다 샘플 시트가 많으면 남는 시트 제거
    # 시트 순서: 원래 순서를 유지하고, 서버 시트는 template 바로 뒤에 둔다(없으면 맨 뒤)
    tname = keep_other[0] if keep_other else (tmpl.sheet if is_tmpl_name(tmpl) else None)
    base = [n for n in orig_order if n in p.sheet_names and n not in names]   # 샘플 시트와 이름이 같은 서버 시트도 서버 시트 자리로
    pos = base.index(tname) + 1 if tname in base else len(base)
    final = base[:pos] + [n for n in names if n not in base] + base[pos:]
    if sorted(final) == sorted(p.sheet_names):
        p.reorder_sheets(final)
    from .asset_fill import find_asset_sheet
    _sync_summary_headers(p, old_slot_names + foreign, names, report, exclude={find_asset_sheet(template_with_assets)["sheet"]})
    _fix_summaries(p, template_with_assets, names, tmpl, report)
    cache, sinks = {}, {}
    host_cells = _sheetname_cells(template_with_assets, tmpl.sheet)
    for idx, a in enumerate(assets):
        report["sheet_names"][a.get("hostname")] = names[idx]
        if a.get("hostname") and names[idx] != a.get("hostname"):
            # 시트 이름이 호스트명과 다르면(중복으로 _2 등) 시트 이름을 호스트명으로 읽는 칸을 호스트명 값으로 고정해 자산 조회가 맞게 한다
            for ref in host_cells:
                from .summary_fill import _force_value
                _force_value(p, names[idx], ref, a.get("hostname"))
        if idx not in matched:
            continue
        path = matched[idx]
        verdicts = _judged(cache, path, report)
        if verdicts is None:      # 지원하지 않는 형식: 가짜 값을 넣지 않고 건너뛴다(오류는 report['errors']에 기록)
            continue
        stats = {"filled": 0, "counts": {}, "skipped": []}
        _write_block(p, names[idx], tmpl, tmpl.first_row, verdicts, stats, sink=sinks.setdefault(idx, {}))
        report["filled_assets"].append({"hostname": a.get("hostname"), "ip": a.get("ip"), "result_file": os.path.basename(path),
                                        "items": stats["filled"], "counts": stats["counts"],
                                        "not_in_scope": sorted({n for n, how in stats["skipped"] if how == "범위 밖"}),
                                        "unmatched_items": sorted({n for n, how in stats["skipped"] if how != "범위 밖"})})
    _fill_combined_sheets(p, template_with_assets, assets, names, tmpl, report,
                          lambda i, r: sinks.get(i, {}).get(r, ("", "")))
    p.save(out)
    return report


def _sheetname_cells(path: str, sheet: str) -> list:
    """서버 시트 원본에서 시트 이름을 호스트명으로 읽는 칸(=MID(CELL("filename",A1),...) 등)의 주소."""
    ws = openpyxl.load_workbook(path, data_only=False)[sheet]
    return [c.coordinate for row in ws.iter_rows(max_row=min(ws.max_row, 10)) for c in row
            if isinstance(c.value, str) and c.value.startswith("=") and 'CELL("filename"' in c.value.replace(" ", "")]


def _fix_summaries(p: XlsxPatcher, path: str, names: list, tmpl: "DetailLayout", report: dict):
    """통계 시트의 대상 별 표를 서버 수에 맞추고, 요약 시트의 빈 주소 보조 칸을 채운다."""
    from .asset_fill import find_asset_sheet
    from .summary_fill import fill_per_server_stats, repair_summary_addresses
    from .combined_fill import find_combined
    wb = openpyxl.load_workbook(path, data_only=False)
    skip = {find_asset_sheet(path)["sheet"], tmpl.sheet, *names}
    skip |= {c["sheet"] for c in find_combined(wb, exclude=skip)}      # 통합표는 따로 다시 만든다
    fill_per_server_stats(p, wb, names, tmpl, report, exclude=skip)
    repair_summary_addresses(p, wb, tmpl, report, exclude=skip)


def _fill_combined_sheets(p: XlsxPatcher, path: str, assets: list, names: list, tmpl: "DetailLayout", report: dict,
                          cached, keep_old: bool = False):
    """서버별 시트 양식에 통합표 시트(행마다 Hostname 이 있는 서버 x 항목 표)가 있으면 서버 수만큼 새로 채운다."""
    from .asset_fill import find_asset_sheet
    from .combined_fill import fill_combined, find_combined
    wb = openpyxl.load_workbook(path, data_only=False)
    info = find_asset_sheet(path)
    for comb in find_combined(wb, exclude={info["sheet"], tmpl.sheet, *names}):
        if comb["sheet"] not in p.sheet_names:
            continue
        try:
            r = fill_combined(p, wb, comb, assets, names, tmpl, info, cached, keep_old=keep_old)
        except Exception as e:      # 처음 보는 구성의 통합표: 서버 시트 입력은 그대로 두고 이 시트만 양식대로 남긴다
            report["warnings"].append(f"통합표 시트 '{comb['sheet']}' 를 채우지 못해 양식 그대로 두었습니다({type(e).__name__}: {e})")
            continue
        report.setdefault("combined_sheets", []).append(r)


def _append_per_asset(path: str, assets: list, matched: dict, out: str, layouts: list, overwrite_hosts, n_existing: int):
    """서버별 시트 양식의 이어쓰기: 기존 서버 시트는 그대로 두고, 새 자산만 template 시트를 복제해 뒤에 추가한다."""
    from .xlsx_sheets import valid_sheet_name
    is_tmpl_name = lambda l: bool(re.search(r"template|템플릿|양식", l.sheet, re.I))
    servers = [l for l in layouts if not is_tmpl_name(l)]
    tmpls = [l for l in layouts if is_tmpl_name(l)]
    report = {"layout": {"kind": "sheet_per_asset", "result_col": layouts[0].result_col, "desc_col": layouts[0].desc_col,
                         "items_per_asset": len(layouts[0].items)},
              "filled_assets": [], "warnings": [], "sheet_names": {}, "skipped_existing": []}
    if len(servers) != n_existing:
        raise ValueError(f"이어쓰기 불가: 이전 보고서의 자산 {n_existing}건과 서버 시트 {len(servers)}개가 맞지 않습니다. "
                         "처음부터 새로 생성해 주세요.")
    new_assets = assets[n_existing:]
    if new_assets and not tmpls:
        raise ValueError("이어쓰기 불가: 새 서버 시트를 만들 template 시트가 보고서에 없습니다.")
    p = XlsxPatcher(path)
    old_names = [l.sheet for l in servers]
    taken = {n.lower() for n in p.sheet_names}
    names = list(old_names)
    for i, a in enumerate(new_assets):
        base = valid_sheet_name(a.get("hostname") or f"asset{n_existing + i + 1}")
        n, k = base, 2
        while n.lower() in taken:
            suffix = f"_{k}"
            n, k = base[: 31 - len(suffix)] + suffix, k + 1
        if n != base:
            report["warnings"].append(f"Hostname '{base}' 중복 또는 기존 시트 이름과 충돌: 시트 이름을 '{n}'로 만들었습니다")
        taken.add(n.lower())
        names.append(n)
        p.clone_sheet(tmpls[0].sheet, n)
    if new_assets:        # 새 서버 시트는 마지막 서버 시트(없으면 template) 바로 뒤에
        order = [n for n in p.sheet_names if n not in names[n_existing:]]
        anchor = old_names[-1] if old_names else tmpls[0].sheet
        pos = order.index(anchor) + 1
        p.reorder_sheets(order[:pos] + names[n_existing:] + order[pos:])
        from .asset_fill import find_asset_sheet
        _sync_summary_headers(p, old_names, names, report, exact=True,
                              exclude={find_asset_sheet(path)["sheet"], *names, *(l.sheet for l in tmpls)})
    tmpl = tmpls[0] if tmpls else servers[0]
    if new_assets:
        _fix_summaries(p, path, names, tmpl, report)
    ws_old = openpyxl.load_workbook(path, data_only=False)
    cache, ow, sinks = {}, {str(h).lower() for h in overwrite_hosts}, {}
    for idx, a in enumerate(assets):
        report["sheet_names"][a.get("hostname")] = names[idx]
        if idx not in matched:
            continue
        pth = matched[idx]
        if idx < n_existing and str(a.get("hostname") or "").lower() not in ow and \
                _block_filled(ws_old[names[idx]], servers[idx], servers[idx].first_row):
            report["skipped_existing"].append({"hostname": a.get("hostname"), "ip": a.get("ip"), "result_file": os.path.basename(pth)})
            continue
        verdicts = _judged(cache, pth, report)
        if verdicts is None:
            continue
        stats = {"filled": 0, "counts": {}, "skipped": []}
        _write_block(p, names[idx], tmpl, tmpl.first_row, verdicts, stats, sink=sinks.setdefault(idx, {}))
        report["filled_assets"].append({"hostname": a.get("hostname"), "ip": a.get("ip"), "result_file": os.path.basename(pth),
                                        "items": stats["filled"], "counts": stats["counts"],
                                        "not_in_scope": sorted({n for n, how in stats["skipped"] if how == "범위 밖"}),
                                        "unmatched_items": sorted({n for n, how in stats["skipped"] if how != "범위 밖"})})

    def _cached(i, r):                # 새로 쓴 칸은 쓴 값, 기존 서버 시트는 이전 보고서의 값
        if r in sinks.get(i, {}):
            return sinks[i][r]
        if i < n_existing:
            w = ws_old[names[i]]
            return w[f"{tmpl.result_col}{r}"].value, w[f"{tmpl.desc_col}{r}"].value
        return "", ""
    _fill_combined_sheets(p, path, assets, names, tmpl, report, _cached, keep_old=True)
    p.save(out)
    return report


def _server_header_run(ws, hr: int, first: int):
    """first 열부터 오른쪽으로, 머리글이 글자이고 바로 아래 행 수식이 first 열과 같은 모양(자기 열 문자만 다름)인 열들.
    아래 행이 수식이 아니면 None(판단 근거 없음)."""
    from openpyxl.utils import get_column_letter as _L

    def sig(c):
        v = ws.cell(row=hr + 1, column=c).value
        if not (isinstance(v, str) and v.startswith("=")):
            return None
        return re.sub(rf"(?<![A-Z$]){_L(c)}(?=\$?\d)", "#", v)
    s0 = sig(first)
    if s0 is None or "#" not in s0:
        return None
    run, c = [first], first + 1
    while c <= ws.max_column:
        h = ws.cell(row=hr, column=c).value
        if not (isinstance(h, str) and h.strip() and not h.startswith("=")) or sig(c) != s0:
            break
        run.append(c)
        c += 1
    return run


def _own_header_ref(ws, hr: int, c: int) -> bool:
    """hr+1 행 c 열 수식이 자기 열의 hr 행 머리글(상대 열, 절대 행: 예 G$1)을 시트 이름으로 써서 INDIRECT 로 읽는지
    (예: INDIRECT("'"&G$1&"'!"&$A2)). 머리글을 값 비교에만 쓰는 통계 수식(…=E$5)은 해당하지 않는다."""
    from openpyxl.utils import get_column_letter as _L
    v = ws.cell(row=hr + 1, column=c).value
    return isinstance(v, str) and v.startswith("=") and "INDIRECT" in v.upper() and \
        re.search(rf"(?<![A-Z$]){_L(c)}\${hr}\s*&\s*\"'?!", v) is not None


def _clear_cells(p: XlsxPatcher, sheet: str, cols: set, r1: int, r2: int):
    """지정 열·행 범위 셀의 값/수식을 지운다(셀 서식은 유지)."""
    from .xlsx_patch import NS, split_ref
    sd = p._tree(sheet).getroot().find(f"{{{NS}}}sheetData")
    inside = lambda c: split_ref(c.get("r"))[0] in cols and r1 <= split_ref(c.get("r"))[1] <= r2
    # 지울 칸이 공유 수식의 원본이면, 남는 칸 중 그 공유 수식을 쓰는 칸을 일반 수식으로 바꿔 둔다
    gone = {f.get("si") for row in sd for c in row if inside(c)
            for f in [c.find(f"{{{NS}}}f")] if f is not None and f.get("t") == "shared" and f.text}
    if gone:
        keep = [(c, f) for row in sd for c in row if not inside(c)
                for f in [c.find(f"{{{NS}}}f")] if f is not None and f.get("t") == "shared" and f.get("si") in gone]
        resolved = [(f, p.resolve_formula(sheet, c.get("r"))) for c, f in keep]
        for f, text in resolved:
            for k in ("t", "si", "ref"):
                f.attrib.pop(k, None)
            f.text = text
    for row in sd:
        if r1 <= int(row.get("r")) <= r2:
            for c in row:
                if split_ref(c.get("r"))[0] in cols:
                    for ch in list(c):
                        c.remove(ch)
                    c.attrib.pop("t", None)
    p._drop_calc_chain()


def _sync_summary_headers(p: XlsxPatcher, old_names: list, names: list, report: dict, exclude=(), exact: bool = False):
    """집계 시트(서버별 1차 요약 등)의 서버 열 머리글(서버 시트 이름)을 새 시트 이름으로 바꾸고, 서버가 더 많으면 열을 복제한다.

    머리글 행(1~5행)에서 기존 서버 시트 이름과 같은 글자를 가진 셀을 서버 열로 본다."""
    import openpyxl as _ox
    from .xlsx_patch import col_to_num
    ref_wb = _ox.load_workbook(p._zin.filename, data_only=False) if getattr(p._zin, "filename", None) else None
    if ref_wb is None:
        return
    old = {n.lower() for n in old_names}
    skip = set(exclude)
    for ws in ref_wb:
        if ws.title not in p.sheet_names or ws.title in skip:
            continue
        for hr in range(1, 6):
            # 1) 아래 행 수식이 자기 열 머리글(예: INDIRECT("'"&G$1&"'!"&$A2))을 시트 이름으로 쓰는 열 = 서버 열.
            #    머리글이 비어 있거나 다른 샘플 이름이어도 알아본다(이어쓰기는 기존 이름 순서 일치 확인을 위해 2)만 사용)
            own = [] if exact else [c for c in range(1, ws.max_column + 1) if _own_header_ref(ws, hr, c)]
            by_formula = bool(own)
            if own:
                run = [own[0]]
                while run[-1] + 1 in own:
                    run.append(run[-1] + 1)
                cols = [ws.cell(row=hr, column=c) for c in run]
            else:
                # 2) 머리글에 기존 서버 시트 이름이 적힌 열
                cols = [c for c in ws[hr] if isinstance(c.value, str) and c.value.strip().lower() in old]
                if not cols:
                    continue
                if not exact:
                    run = _server_header_run(ws, hr, cols[0].column)
                    if run:      # 샘플 서버 이름이 여러 개(또는 중복) 적힌 머리글: 아래 행 수식 모양이 같은 열까지 서버 열로 본다
                        cols = [ws.cell(row=hr, column=c) for c in run]
            first, last = cols[0].column, cols[-1].column
            if [c.column for c in cols] != list(range(first, last + 1)):
                continue   # 서버 열이 연속이 아니면 건드리지 않는다
            if any(re.match(r"^\s*(hostname|호스트\s*명|서버\s*명)\s*$", str(ws.cell(row=r, column=first).value or ""), re.I) for r in range(1, hr)):
                break      # 위 칸이 'Hostname' 머리글이면 세로 표(통합표)의 데이터 값이지 서버 열 머리글이 아니다
            if exact and [c.value.strip().lower() for c in cols] != [o.lower() for o in old_names]:
                continue   # 이어쓰기: 머리글이 기존 서버 시트 이름과 순서까지 같을 때만 서버 열로 본다
            letters = [c.column_letter for c in cols]
            max_row = ws.max_row
            for i, n in enumerate(names):
                col = p._col_letter(first + i)
                if i >= len(letters):
                    p.clone_column(ws.title, letters[-1], col)
                p.set_value(ws.title, f"{col}{hr}", n)
            for i in range(len(names), len(letters)):   # 자산이 더 적으면 남는 서버 열 머리글을 비운다
                p.set_value(ws.title, f"{letters[i]}{hr}", "")
            if by_formula and len(letters) > len(names):  # 빈 머리글을 시트 이름으로 읽는 수식은 #REF! 가 되므로 함께 비운다(서식 유지)
                _clear_cells(p, ws.title, set(letters[len(names):]), hr + 1, max_row)
            last_col = p._col_letter(first + max(len(names), 1) - 1)
            fcol = ws.cell(row=hr + 1, column=1).column  # noqa
            # 취약률 같은 행 집계 수식의 범위를 서버 열 전체로 넓힌다 (예: COUNTIF(G2:G2,...) -> COUNTIF(G2:K2,...))
            for r in range(hr + 1, max_row + 1):
                for c in ws[r]:
                    if isinstance(c.value, str) and c.value.startswith("=") and c.column < first and \
                            re.search(rf"\b{letters[0]}{r}:\$?[A-Z]+\$?{r}\b", c.value):
                        new = re.sub(rf"\b{letters[0]}{r}:\$?[A-Z]+\$?{r}\b", f"{letters[0]}{r}:{last_col}{r}", c.value)
                        p.set_formula(ws.title, c.coordinate, new)
            # 통계 시트가 따옴표 안 문자열로 서버 열 범위를 적어 INDIRECT 로 읽는 경우(예: INDIRECT($AB$10&"!G2:U39")):
            # 첫 서버 칸에서 시작하는 문자열 범위의 끝 열을 새 마지막 서버 열까지 넓힌다
            last_n = col_to_num(last_col)

            def _widen(m, _last=last_col, _ln=last_n):
                return m.group(1) + (_last if first <= col_to_num(m.group(2)) < _ln else m.group(2)) + m.group(3)
            lit = rf'(!\$?{letters[0]}\$?{hr + 1}:\$?)([A-Z]{{1,3}})(\$?\d+")'
            for name in p.sheet_names:
                p.replace_in_sheet(name, lit, _widen, sqrefs=False)
            report.setdefault("summary_sheets_updated", []).append(
                {"sheet": ws.title, "header_row": hr, "server_columns": len(names)})
            break


def _find_server_matrices(path: str, detail_sheet: str):
    """상세 시트의 값을 서버 번호로 끌어오는 '서버 열 매트릭스'가 있는 시트를 찾는다.
    -> [(시트명, 서버 열 시작 번호, 서버 열 끝 번호)] (상세 시트 이름을 따옴표 문자열로 쓰는 수식이 연속된 열)"""
    import openpyxl as _ox
    wb = _ox.load_workbook(path, data_only=False)
    out = []
    needle = f'"{detail_sheet}"'
    for ws in wb:
        if ws.title == detail_sheet:
            continue
        for row in ws.iter_rows(min_row=1, max_row=min(ws.max_row, 40)):
            cells = [c for c in row if isinstance(c.value, str) and c.value.startswith("=") and needle in c.value]
            cols = [c.column for c in cells]
            if not cols or cols != list(range(cols[0], cols[-1] + 1)):
                continue
            # 서버 열이 적게(예: 샘플 1대) 만들어진 양식: 각 수식이 자기 열의 서버 번호 칸(예: H$3)을 참조하면 매트릭스로 본다
            own_col = all(re.search(rf"(?<![A-Z$]){c.column_letter}\$\d+(?!\d)", c.value) for c in cells)
            if len(cols) >= 8 or own_col:
                out.append((ws.title, cols[0], cols[-1]))
                break
    return out


def _expand_stacked(p: XlsxPatcher, ly: "DetailLayout", capacity: int, n_assets: int, report: dict):
    """서버가 양식에 미리 만들어 둔 수(capacity)보다 많을 때 상세 행과 요약 시트의 서버 열을 늘린다."""
    from .xlsx_insert import col_letter
    items = len(ly.items)
    extra_servers = n_assets - capacity
    data_last = ly.first_row + capacity * items - 1
    extra_rows = extra_servers * items
    new_last = data_last + extra_rows
    sheet = ly.sheet
    # 1) 꼬리 행(표 아래 서식/문구)을 아래로 이동하고, 같은 항목 위치의 행을 서식째 복제한다
    p.shift_rows_down(sheet, data_last + 1, extra_rows)
    src_block = ly.first_row + max(capacity - 2, 0) * items      # 맨 처음/끝 블록은 특수 서식일 수 있어 안쪽 블록을 복제 원본으로 쓴다
    for r in range(data_last + 1, new_last + 1):
        i = (r - ly.first_row) % items
        p.clone_row(sheet, src_block + i, r)
    # 2) 데이터 유효성, 조건부서식, 인쇄 영역 범위 확장
    p.replace_in_sheet(sheet, rf"([A-Z]+){data_last + 1}\b", rf"\g<1>{new_last + 1}", formulas=False)
    p.replace_in_sheet(sheet, rf"([A-Z]+){data_last}\b", rf"\g<1>{new_last}", formulas=False)
    p.replace_defined_names(rf"(\$[A-Z]+\$){data_last + 1}\b", rf"\g<1>{new_last + 1}")
    info = {"detail_sheet": sheet, "servers_before": capacity, "servers_after": n_assets,
            "rows_added": extra_rows, "summary_sheets": []}
    # 3) 요약 시트의 서버 열 늘리기
    for name, c1, c2 in _find_server_matrices(p._zin.filename, sheet):
        ncols = c2 - c1 + 1
        if n_assets <= ncols:
            continue
        k = n_assets - ncols
        p.insert_columns(name, col_letter(c2 + 1), k)
        for j in range(k):
            p.clone_column(name, col_letter(c2), col_letter(c2 + 1 + j), copy_values=True)
        first_l, old_l, new_l = col_letter(c1), col_letter(c2), col_letter(c2 + k)
        # 통계표의 서버 범위 수식(예: COUNTIF(H8:AM8,...)) 과 조건부서식 범위를 새 마지막 열까지
        p.replace_in_sheet(name, rf"(?<![A-Z$])(\$?{first_l}\$?\d+):(\$?){old_l}(\$?\d+)", rf"\g<1>:\g<2>{new_l}\g<3>")
        info["summary_sheets"].append({"sheet": name, "server_columns_before": ncols, "after": n_assets})
    report["expanded"] = info


def _block_filled(ws, layout, base_row: int) -> bool:
    """상세 한 블록(서버 1대)의 결과 열에 이미 값이 있는지."""
    return any(ws[f"{layout.result_col}{base_row + off}"].value not in (None, "") for off, _, _ in layout.items)


def fill_results(template_with_assets: str, assets: list, matched: dict, out: str,
                 append: bool = False, overwrite_hosts=(), n_existing: int = 0):
    """append=True: 이전에 만든 보고서에 이어쓰기. 이미 판정이 적힌 서버 블록/시트는 건드리지 않는다
    (overwrite_hosts 에 호스트명을 준 서버만 다시 쓴다)."""
    layouts = detect_detail_layout(template_with_assets)
    stacked = [ly for ly in layouts if ly.kind == "stacked"]
    if not stacked:
        per_asset = [ly for ly in layouts if ly.kind == "sheet_per_asset"]
        if not per_asset:
            raise ValueError("보고서 양식에서 결과/현황 입력 열을 가진 상세 시트를 찾지 못했습니다")
        if append:
            return _append_per_asset(template_with_assets, assets, matched, out, per_asset, overwrite_hosts, n_existing)
        return _fill_per_asset(template_with_assets, assets, matched, out, per_asset)
    report = {"layout": None, "filled_assets": [], "warnings": [], "skipped_existing": []}
    ly = stacked[0]
    report["layout"] = {"kind": ly.kind, "sheet": ly.sheet, "result_col": ly.result_col, "desc_col": ly.desc_col,
                        "items_per_asset": len(ly.items), "header_row": ly.header_row}
    capacity = (ly.last_row - ly.first_row + 1) // max(len(ly.items), 1)
    p = XlsxPatcher(template_with_assets)
    ws_old = openpyxl.load_workbook(template_with_assets, data_only=False)[ly.sheet] if append else None
    if len(assets) > capacity:         # 양식이 미리 만들어 둔 서버 수보다 많으면 양식을 늘린다
        old_last = ly.first_row + capacity * len(ly.items) - 1
        _expand_stacked(p, ly, capacity, len(assets), report)
        if append:       # 복제된 새 행에 앞 서버의 판정/현황이 딸려 오지 않게 비운다
            for r in range(old_last + 1, old_last + (len(assets) - capacity) * len(ly.items) + 1):
                p.set_value(ly.sheet, f"{ly.result_col}{r}", "")
                p.set_value(ly.sheet, f"{ly.desc_col}{r}", "")
    cache = {}
    ow = {str(h).lower() for h in overwrite_hosts}
    for idx in sorted(matched):
        path = matched[idx]
        base_row = ly.first_row + idx * len(ly.items)
        if append and str(assets[idx].get("hostname") or "").lower() not in ow and _block_filled(ws_old, ly, base_row):
            report["skipped_existing"].append({"hostname": assets[idx].get("hostname"), "ip": assets[idx].get("ip"),
                                               "result_file": os.path.basename(path)})
            continue
        verdicts = _judged(cache, path, report)
        if verdicts is None:
            continue
        stats = {"filled": 0, "counts": {}, "skipped": []}
        _write_block(p, ly.sheet, ly, base_row, verdicts, stats)
        report["filled_assets"].append({"hostname": assets[idx].get("hostname"), "ip": assets[idx].get("ip"), "result_file": os.path.basename(path),
                                        "items": stats["filled"], "counts": stats["counts"],
                                        "not_in_scope": sorted({n for n, how in stats["skipped"] if how == "범위 밖"}),
                                        "unmatched_items": sorted({n for n, how in stats["skipped"] if how != "범위 밖"})})
    p.save(out)
    return report


def assets_from_results(results: list, dups: list | None = None):
    """자산목록이 없을 때 결과 파일에서 자산(호스트명/IP/OS)을 뽑는다. -> (자산 목록, 자산과 1:1로 대응시킨 결과 지정 목록)
    호스트명: 수동 지정 > 파일명 > 파일 머리글/본문 > 파일 이름. 같은 (호스트명, IP, DBMS/웹 제품)은 한 자산으로 합치고
    가장 최근 결과를 쓴다(_pick_latest). 버린 결과는 dups 에 담는다."""
    from .parsers.sysinfo import sysinfo
    by, order, paths = {}, [], {}
    for r in results:
        if "=" in r and not os.path.exists(r):
            k, path = r.split("=", 1)
            kh, kips = _parse_key(k)
            if kh:       # 매칭용 키는 소문자지만 보고서에 쓰는 이름은 입력한 그대로(대소문자 유지)
                kh = k.split("@", 1)[0].strip() or kh
        else:
            path, kh, kips = r, None, set()
        info = sysinfo(path)
        host = kh or info["hostname"] or _host_of(path) or re.sub(r"\.(txt|log|result)$", "", os.path.basename(path), flags=re.I)
        ips = sorted(kips) or info["ips"]
        key = (host.lower(), ips[0] if ips else None, info.get("dbms") or info.get("dbms_label"))
        if key not in by:
            order.append(key)
        paths.setdefault(key, []).append(path)
        by[(key, path)] = ({"hostname": host, "ip": ips[0] if ips else None, "os": info["os"], "platform": info.get("dbms_label"),
                            "vendor": info.get("vendor"), "model": info.get("model")}, path)
        by[key] = by[(key, path)]
    for k in [k for k in order if k[1] is None]:      # IP 를 모르는 결과: 호스트명·제품이 같고 IP 가 있는 자산이 하나뿐이면 그 자산의 결과
        same = [o for o in order if o[1] is not None and o[0] == k[0] and o[2] == k[2]]
        if len(same) == 1:
            paths[same[0]] += paths.pop(k)
            for p in paths[same[0]]:
                by[(same[0], p)] = by.get((same[0], p)) or (dict(by[same[0]][0]), p)
            order.remove(k)
    for k in [k for k in order if k[1] is None]:      # 같은 호스트명의 다른 자산(다른 제품)에 IP 가 하나뿐이면 그 IP
        known = {o[1] for o in order if o[0] == k[0] and o[1]}
        if len(known) == 1:
            ip = known.pop()
            for p in paths[k]:
                by[(k, p)] = (dict(by[(k, p)][0], ip=ip), p)
            by[k] = (dict(by[k][0], ip=ip), by[k][1])
    for k in order:
        if len(paths[k]) > 1:
            use, skip, basis = _pick_latest(paths[k])
            by[k] = by[(k, use)]           # 자산 정보(OS 등)도 사용한 결과 파일 기준
            if dups is not None:
                dups.append({"hostname": by[k][0]["hostname"], "ip": by[k][0]["ip"], "used": os.path.basename(use),
                             "skipped": [os.path.basename(p) for p in skip], "by": basis})
    assets = [by[k][0] for k in order]
    keyed = [f"{by[k][0]['hostname']}@{by[k][0]['ip']}={by[k][1]}" if by[k][0]["ip"] else f"{by[k][0]['hostname']}={by[k][1]}" for k in order]
    return assets, keyed


def _align_assets(existing: list, listed: list):
    """이전 보고서의 자산 행(순서 고정)에 이번 자산목록을 맞춘다. -> (순서가 정해진 자산 목록, 기존 자산 수, 순서로 짝지은 호스트명)
    1) 보고서에 IP가 남아 있으면 (호스트명, IP)로, 2) 호스트명이 유일하면 호스트명으로,
    3) IP를 알 수 없고 같은 호스트명이 여럿이면 자산목록의 같은 호스트명 순서대로 짝짓는다(그 호스트명은 경고 대상).
    짝을 못 찾은 기존 행은 그대로 두고, 새 자산은 뒤에 붙인다."""
    host = lambda x: str(x.get("hostname") or "").lower()
    rest = list(range(len(listed)))
    hit = [None] * len(existing)
    for k, e in enumerate(existing):                       # 1) 호스트명 + IP
        if ips_of(e.get("ip")):
            h = next((i for i in rest if host(listed[i]) == host(e) and ips_of(listed[i].get("ip")) == ips_of(e.get("ip"))), None)
            if h is not None:
                hit[k] = h
                rest.remove(h)
    by_order = set()
    for k, e in enumerate(existing):                       # 2) 호스트명이 유일 / 3) 호스트명 순서
        if hit[k] is not None:
            continue
        same = [i for i in rest if host(listed[i]) == host(e)]
        if not same:
            continue
        if len([x for x in existing if host(x) == host(e)]) > 1:
            by_order.add(e.get("hostname"))
        hit[k] = same[0]
        rest.remove(same[0])
    ordered = [listed[h] if h is not None else dict(existing[k]) for k, h in enumerate(hit)]
    return ordered + [listed[i] for i in rest], len(existing), sorted(x for x in by_order if x)


def _build_report(template: str, asset_file: str | None, results: list, out: str, asset_type=None, sheets=None,
                 append: bool = False, overwrite_hosts=()):
    """자산목록 입력 + 결과 파일 판정 입력을 한 번에 수행.

    append=True: template 이 이전에 이 도구로 만든 보고서일 때, 이미 입력된 자산/판정은 건드리지 않고
    새 자산과 새 결과만 뒤에 이어 붙인다(overwrite_hosts 로 지정한 서버만 다시 쓴다)."""
    tmp = out + ".assets.tmp.xlsx"
    from .asset_fill import existing_assets, find_asset_sheet
    from .classify import infer_template_type, label_of
    info0 = find_asset_sheet(template)
    t0 = asset_type or infer_template_type(os.path.basename(template), info0["all_sheets"], info0["prefilled"])
    path_of = lambda r: r.split("=", 1)[1] if ("=" in r and not os.path.exists(r)) else r
    plats = {r: detect_platform(path_of(r)) for r in results}
    unsupported = []        # 형식을 알 수 없는 파일(명령 덤프, 항목 증거 없는 인벤토리 등): 사유를 알리고 보고서에는 넣지 않는다
    for r in [x for x in results if plats[x] is None]:
        try:
            parse_any(path_of(r))
            reason = "알 수 없는 결과 파일 형식"
        except UnsupportedFormat as e:
            reason = str(e)
        except Exception as e:
            reason = f"{type(e).__name__}: {e}"
        unsupported.append({"file": os.path.basename(path_of(r)), "reason": reason})
    results = [r for r in results if plats[r] is not None]
    if unsupported and not results:
        raise UnsupportedFormat("; ".join(f"{u['file']}: {u['reason']}" for u in unsupported[:2]))
    if t0 is None and not asset_file:
        t0 = next(({"linux": "unix_server", "windows": "windows_server", "db": "db", "pc": "pc", "web": "web_was", "hv": "virtualization", "net": "network"}[x] for x in plats.values() if x), None)
    want = {"unix_server": "linux", "windows_server": "windows", "db": "db", "pc": "pc", "web_was": "web", "virtualization": "hv", "network": "net"}.get(t0)
    wrong = []
    if want:
        wrong = [r for r in results if plats[r] not in (None, want)]
        results = [r for r in results if r not in wrong]
        if wrong and not results:
            names = ", ".join(os.path.basename(path_of(r)) for r in wrong[:3])
            raise ValueError(f"이 양식은 '{label_of(t0)}' 용인데 올린 결과 파일({names})은 다른 유형({ {'linux': 'Linux', 'windows': 'Windows', 'db': 'DBMS', 'pc': 'PC', 'web': '웹 서비스', 'hv': '가상화 장비', 'net': '네트워크 장비'}.get(plats[wrong[0]], '다른') })의 결과입니다. "
                             "양식과 같은 유형의 결과 파일을 올려 주세요.")
    elif t0 is not None and results:
        raise ValueError(f"이 양식은 '{label_of(t0)}' 용으로 판별되었습니다. 현재 판정 엔진은 Unix/Linux 서버, Windows 서버, DBMS, PC, 웹 서비스, 가상화 장비, 네트워크 장비 결과만 지원하므로 "
                         "이 양식에는 결과를 입력할 수 없습니다(자산목록만 채우려면 `python -m vulnreport assets ...`).")
    derived, dups = None, []
    if not asset_file:        # 자산목록이 없으면 결과 파일에서 뽑을 수 있는 만큼(호스트명/IP/OS) 자산으로 쓴다
        derived, results = assets_from_results(results, dups)
    if append:
        exist = existing_assets(template)
        lay = detect_detail_layout(template)
        if lay and lay[0].kind == "sheet_per_asset":
            n_srv = len([l for l in lay if not re.search(r"template|템플릿|양식", l.sheet, re.I)])
            if len(exist) > n_srv:      # 서버 시트가 없는 남은 샘플/잔여 행은 기존 자산으로 보지 않는다(새 자산이 그 자리를 덮어쓴다)
                exist = exist[:n_srv]
        t = t0
        if t is None:
            raise ValueError("보고서 양식의 자산 유형을 판별하지 못했습니다. 대상 유형을 지정해 주세요.")
        listed = derived if derived is not None else read_asset_list(asset_file, t, sheets).assets
        assets, n_exist, by_order = _align_assets(exist, listed)
        r_assets = fill_assets(template, asset_file, tmp, t, sheets, assets_override=assets, skip=n_exist)
    else:
        r_assets = fill_assets(template, asset_file, tmp, t0, sheets, assets_override=derived)
        assets, n_exist, by_order = (derived if derived is not None else read_asset_list(asset_file, r_assets["report_type"], sheets).assets), 0, []
    if r_assets["report_type"] not in ("unix_server", "windows_server", "db", "pc", "web_was", "virtualization", "network"):
        if os.path.exists(tmp):
            os.remove(tmp)
        raise ValueError(f"이 양식은 '{r_assets['report_type_label']}' 용으로 판별되었습니다. 현재 판정 엔진은 Unix/Linux 서버, Windows 서버, DBMS, PC, 웹 서비스, 가상화 장비, 네트워크 장비 결과만 지원하므로 "
                         "이 양식에는 결과를 입력할 수 없습니다(자산목록만 채우려면 `python -m vulnreport assets ...`).")
    m = match_results_ex(assets, results)
    matched = m["matched"]
    try:
        r_fill = fill_results(tmp, assets, matched, out, append=append, overwrite_hosts=overwrite_hosts, n_existing=n_exist)
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except PermissionError:
            pass
    no_result = [a.get("hostname") for i, a in enumerate(assets) if i not in matched]
    dups += m.get("duplicates", [])
    for d in dups:           # 버린 결과 파일은 반드시 알린다(같은 서버를 여러 번 점검한 결과 등)
        r_fill.setdefault("warnings", []).append(
            f"'{d['hostname']}' 의 결과 파일이 여러 개라 가장 최근 것({d['used']}, {d['by']} 기준)만 넣고 "
            f"{len(d['skipped'])}개는 넣지 않았습니다: {', '.join(d['skipped'])}")
    return {"assets": r_assets, "results": r_fill, "assets_without_result": no_result, "duplicate_results": dups,
            "unmatched_result_files": [os.path.basename(u) for u in m["unmatched"]],
            "ambiguous": m["ambiguous"], "ip_mismatch": m["ip_mismatch"],
            "match_how": [{"hostname": assets[i].get("hostname"), "ip": assets[i].get("ip"), "by": h} for i, h in sorted(m["how"].items())],
            "assets_from_results": derived is not None,
            "wrong_platform_files": [os.path.basename(path_of(r)) for r in wrong],
            "unsupported_files": unsupported,
            "append": append, "existing_assets": n_exist, "matched_by_order": by_order, "skipped_existing": r_fill.get("skipped_existing", []),
            "assets_hostnames": [a.get("hostname") for a in assets]}


def build_report(template: str, asset_file: str | None, results: list, out: str, asset_type=None, sheets=None,
                 append: bool = False, overwrite_hosts=()):
    """_build_report 와 같다. 양식/자산목록이 DRM(문서보안) 파일이면 Excel 로 일반 사본을 만들어 쓰고,
    결과도 Excel 로 다시 저장한다(excel_io)."""
    from .excel_io import plain_inputs, resave
    with plain_inputs(template, asset_file) as ((tpl, ast), via_excel):
        r = _build_report(tpl, ast, results, out, asset_type, sheets, append, overwrite_hosts)
    if via_excel:
        resave(out)
        r["opened_with_excel"] = True
    return r
