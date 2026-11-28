"""xlsx 패키지 구조 검사. 엑셀의 '복구' 메시지를 일으키는 흔한 문제를 미리 잡는다.

검사: XML 형식, 관계(.rels) 대상 존재, 콘텐츠 타입 등록, sheetId/r:id 중복, 시트 이름 중복·규칙,
      definedName localSheetId 범위, tabSelected 시트가 하나뿐인지.
사용: python tools/validate_xlsx.py <파일.xlsx>   (또는 validate(path) -> 문제 목록)
"""
import posixpath
import re
import sys
import zipfile

from lxml import etree

BAD_NAME = re.compile(r"[\[\]:*?/\\]")


def validate(path: str) -> list:
    problems = []
    z = zipfile.ZipFile(path)
    names = set(z.namelist())
    if len(names) != len(z.namelist()):
        problems.append("zip에 중복된 파트 이름이 있음")
    # 1) XML 형식
    for n in names:
        if n.endswith((".xml", ".rels", ".vml")):
            try:
                etree.fromstring(z.read(n))
            except etree.XMLSyntaxError as e:
                if not n.endswith(".vml"):
                    problems.append(f"XML 오류: {n}: {e}")
    # 2) 관계 대상
    for n in names:
        if not n.endswith(".rels"):
            continue
        base = posixpath.dirname(posixpath.dirname(n))
        ids = set()
        for rel in etree.fromstring(z.read(n)):
            rid = rel.get("Id")
            if rid in ids:
                problems.append(f"{n}: 관계 Id 중복 {rid}")
            ids.add(rid)
            if rel.get("TargetMode") == "External":
                continue
            tgt = rel.get("Target")
            full = tgt.lstrip("/") if tgt.startswith("/") else posixpath.normpath(posixpath.join(base, tgt))
            if full not in names:
                problems.append(f"{n}: 대상 파트 없음 -> {tgt}")
    # 3) 콘텐츠 타입
    ct = etree.fromstring(z.read("[Content_Types].xml"))
    defaults = {e.get("Extension").lower() for e in ct if e.tag.endswith("Default")}
    overrides = {e.get("PartName").lstrip("/") for e in ct if e.tag.endswith("Override")}
    for o in overrides:
        if o not in names:
            problems.append(f"콘텐츠 타입이 없는 파트를 가리킴: {o}")
    for n in names:
        if n == "[Content_Types].xml":
            continue
        ext = n.rsplit(".", 1)[-1].lower() if "." in n else ""
        if n not in overrides and ext not in defaults:
            problems.append(f"콘텐츠 타입 미등록: {n}")
    # 4) 워크북
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main",
          "r": "http://schemas.openxmlformats.org/officeDocument/2006/relationships"}
    wb = etree.fromstring(z.read("xl/workbook.xml"))
    sheets = wb.findall("m:sheets/m:sheet", ns)
    sid, rid, nm = [], [], []
    wrels = {r.get("Id"): r.get("Target") for r in etree.fromstring(z.read("xl/_rels/workbook.xml.rels"))}
    for s in sheets:
        sid.append(s.get("sheetId")); rid.append(s.get(f"{{{ns['r']}}}id")); nm.append(s.get("name"))
        if rid[-1] not in wrels:
            problems.append(f"시트 '{s.get('name')}'의 r:id가 workbook.xml.rels에 없음")
        if BAD_NAME.search(s.get("name")) or len(s.get("name")) > 31:
            problems.append(f"잘못된 시트 이름: {s.get('name')}")
    for label, arr in (("sheetId", sid), ("r:id", rid)):
        if len(set(arr)) != len(arr):
            problems.append(f"{label} 중복")
    if len({x.lower() for x in nm}) != len(nm):
        problems.append("시트 이름 중복(대소문자 무시)")
    for d in wb.findall("m:definedNames/m:definedName", ns):
        ls = d.get("localSheetId")
        if ls is not None and int(ls) >= len(sheets):
            problems.append(f"definedName {d.get('name')} localSheetId={ls} 범위 초과")
    # 5) 시트 선택 상태
    selected = []
    for s in sheets:
        tgt = wrels.get(s.get(f"{{{ns['r']}}}id"), "")
        part = tgt.lstrip("/") if tgt.startswith("/") else "xl/" + tgt
        if part in names and b'tabSelected="1"' in z.read(part):
            selected.append(s.get("name"))
    if len(selected) > 1:
        problems.append(f"여러 시트가 선택됨(그룹 편집 위험): {selected}")
    # 5-1) calcChain 이 가리키는 시트 id 가 실제 존재하는지(삭제된 시트를 가리키면 엑셀이 파일을 손상으로 본다)
    if "xl/calcChain.xml" in names:
        ids = {s.get("sheetId") for s in sheets}
        used = {c.get("i") for c in etree.fromstring(z.read("xl/calcChain.xml")) if c.get("i")}
        if used - ids:
            problems.append(f"calcChain 이 존재하지 않는 시트 id {sorted(used - ids)} 를 가리킴 -> 엑셀이 파일을 열지 못함")
    # 6) 공유 수식(shared formula) 무결성: 자식 셀은 같은 si의 마스터(ref+수식)가 있어야 하고 ref 범위 안이어야 한다
    def col_num(ref):
        c = re.match(r"([A-Z]+)(\d+)", ref)
        n = 0
        for ch in c.group(1):
            n = n * 26 + ord(ch) - 64
        return n, int(c.group(2))
    for s in sheets:
        tgt = wrels.get(s.get(f"{{{ns['r']}}}id"), "")
        part = tgt.lstrip("/") if tgt.startswith("/") else "xl/" + tgt
        if part not in names:
            continue
        masters, kids = {}, []
        for c in etree.fromstring(z.read(part)).iter("{%s}c" % ns["m"]):
            f = c.find("m:f", ns)
            if f is not None and f.get("t") == "shared":
                if f.get("ref") and f.text:
                    masters[f.get("si")] = f.get("ref")
                else:
                    kids.append((f.get("si"), c.get("r")))
        for si, ref in kids:
            if si not in masters:
                problems.append(f"'{s.get('name')}' {ref}: 공유 수식(si={si})의 마스터 셀이 없음 -> 엑셀이 파일을 열지 못함")
                continue
            a, _, b = masters[si].partition(":")
            b = b or a
            (c1, r1), (c2, r2), (cx, rx) = col_num(a), col_num(b), col_num(ref)
            if not (c1 <= cx <= c2 and r1 <= rx <= r2):
                problems.append(f"'{s.get('name')}' {ref}: 공유 수식 범위({masters[si]}) 밖")
    return problems


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    bad = validate(sys.argv[1])
    print("구조 검사: " + ("문제 없음" if not bad else f"{len(bad)}건"))
    for b in bad:
        print("  -", b)
    sys.exit(1 if bad else 0)
