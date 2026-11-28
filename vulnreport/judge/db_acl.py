"""Windows cacls/icacls 출력에서 일반 사용자 그룹의 과도한 권한을 찾는 도우미(DBMS 설정 파일 권한 점검용)."""
import re

# 경로 줄: 'C:\mysql\bin\mysqld.exe NT AUTHORITY\SYSTEM:(ID)F'  /  이어지는 줄: '   BUILTIN\Users:(ID)R'
_PATH_LINE = re.compile(r"^\s*([A-Za-z]:\\.*?\.\w+|[A-Za-z]:\\\S+)\s+(\S.*:.*)$")
_ACE = re.compile(r"^(.+?):((?:\((?:ID|OI|CI|IO|NP)\))*)\(?([A-Z,]+)\)?\s*$")
_WIDE = re.compile(r"(^|\\)(Everyone|Users|Authenticated Users)$", re.I)


def acl_findings(lines):
    """-> (취약 항목 문자열 목록, 파일 수) 또는 None(ACL 출력이 없음).
    Everyone/Users/Authenticated Users 에 F(전체)·C(변경)·M(수정)·W(쓰기)가 있으면 취약 항목이다."""
    cur, files, bad, seen = None, 0, [], False
    for l in lines:
        m = _PATH_LINE.match(l)
        if m:
            cur, rest = m.group(1), m.group(2)
            files += 1
        else:
            rest = l.strip()
        if ":" not in rest:
            continue
        mm = _ACE.match(rest)
        if not mm:
            continue
        seen = True
        who, perm = mm.group(1).strip(), mm.group(3)
        if _WIDE.search(who) and re.search(r"[FCMW]", perm.split(",")[0]):
            bad.append(f"{cur or ''} {who}:{perm}".strip())
    return (bad, files) if seen else None
