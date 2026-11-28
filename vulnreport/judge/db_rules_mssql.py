"""MSSQL 판정 룰. 증거는 osql/sqlcmd 출력(열 머리 + '----' 구분선 + 행)과 net accounts 출력이다."""
import datetime as _dt
import re

from .base import BAD, GOOD, V, ev_lines, interview
from .db_rules import drule

_DASH = re.compile(r"^\s*-{2,}(?:\s+-{2,})*\s*$")


def osql_tables(lines):
    """osql 정렬 표 -> [(헤더 소문자 리스트, 행 리스트(문자열 리스트))]. 열 경계는 구분선(----)의 위치로 정한다."""
    out = []
    i, n = 0, len(lines)
    while i + 1 < n:
        sep = lines[i + 1]
        if _DASH.match(sep) and lines[i].strip() and not _DASH.match(lines[i]):
            spans = [(m.start(), m.end()) for m in re.finditer(r"-{2,}", sep)]
            hdr = [lines[i][a:b].strip().lower() for a, b in spans]
            # 마지막 열은 구분선보다 긴 값이 올 수 있으므로 끝을 줄 끝까지 늘린다
            rows = []
            j = i + 2
            while j < n and lines[j].strip() and not re.match(r"^\(\d+ rows? affected\)", lines[j].strip()):
                row = []
                for k, (a, b) in enumerate(spans):
                    end = len(lines[j]) if k == len(spans) - 1 else b
                    row.append(lines[j][a:end].strip())
                rows.append(row)
                j += 1
            out.append((hdr, rows))
            i = j
        else:
            i += 1
    return out


def records(lines):
    out = []
    for hdr, rows in osql_tables(lines):
        for r in rows:
            out.append(dict(zip(hdr, r)))
    return out


def _zero_rows(lines):
    return any(re.match(r"^\(0 rows affected\)", l.strip()) for l in lines)


def _has_error(lines):
    return any(re.match(r"^\s*(Error:|Msg \d+|Sqlcmd:|OSQL:|HResult)", l, re.I) for l in lines)


def _kv(lines):
    """'키:   값' 줄(net accounts 출력) -> {소문자 키: 값}"""
    out = {}
    for l in lines:
        m = re.match(r"^\s*([A-Za-z][^:]{3,80}?):\s{2,}(\S.*)$", l)
        if m:
            out[m.group(1).strip().lower()] = m.group(2).strip()
    return out


def _sa_row(lines):
    for r in records(lines):
        if r.get("name", "").lower() == "sa":
            return r
    return None


@drule("mssql", "D-01")
def ms_d01(R, code):
    ev = ev_lines(R.ev(code))
    recs = [r for r in records(ev) if r.get("name", "").lower() == "sa"]
    dis = next((r["is_disabled"] for r in recs if "is_disabled" in r), None)
    pol = next((r["is_policy_checked"] for r in recs if "is_policy_checked" in r), None)
    if dis is None and pol is None:
        return interview(code, "sa 계정 상태(비활성화/비밀번호 정책)를 증거에서 확인하지 못함")
    if dis == "1":
        return V(code, GOOD, "기본 계정 sa 가 비활성화되어 있음")
    if pol == "0":
        return V(code, BAD, "기본 계정 sa 가 활성 상태이고 비밀번호 정책(is_policy_checked)이 적용되지 않음")
    return interview(code, "기본 계정 sa 가 활성 상태: 초기 비밀번호를 변경했는지 담당자 확인 필요(비밀번호 정책은 적용됨)")


@drule("mssql", "D-02")
def ms_d02(R, code):
    ev = ev_lines(R.ev(code))
    names = [r["name"] for r in records(ev) if "name" in r]
    if not names:
        return interview(code, "로그인 계정 목록을 증거에서 확인하지 못함")
    extra = [n for n in names if n.lower() != "sa" and not n.startswith("##")]
    if extra:
        return interview(code, f"sa·시스템 계정 외 로그인 {len(extra)}개: 불필요/테스트/퇴직자 계정인지 확인 필요 - " + ", ".join(extra[:8]))
    return V(code, GOOD, "sa 와 DBMS 내부(시스템) 로그인 외에 계정이 없음")


@drule("mssql", "D-03")
def ms_d03(R, code):
    ev = ev_lines(R.ev(code))
    sa = _sa_row(ev)
    if sa is None or "is_policy_checked" not in sa:
        return interview(code, "sa 계정의 비밀번호 정책/만료 설정을 증거에서 확인하지 못함")
    weak = []
    if sa.get("is_policy_checked") != "1":
        weak.append("비밀번호 복잡도 정책(CHECK_POLICY) 미적용")
    if sa.get("is_expiration_checked") != "1":
        weak.append("비밀번호 만료(CHECK_EXPIRATION) 미적용")
    if weak:
        return V(code, BAD, "sa 계정 " + ", ".join(weak))
    kv = _kv(ev)
    age = kv.get("maximum password age (days)")
    return interview(code, f"sa 계정에 정책/만료가 적용됨(최대 사용 기간 {age or '확인 불가'}일): 기관 정책과 대조 필요")


@drule("mssql", "D-04")
def ms_d04(R, code):
    rows = [r for r in records(ev_lines(R.ev(code))) if "serverrole" in r]
    if not rows:
        return interview(code, "sysadmin 멤버 조회 결과를 증거에서 확인하지 못함")
    members = [r.get("id", "") for r in rows if r["serverrole"].lower() == "sysadmin"]
    extra = [m for m in members if m.lower() != "sa" and not m.upper().startswith(("NT SERVICE\\", "NT AUTHORITY\\SYSTEM"))]
    if extra:
        return interview(code, f"sa·서비스 계정 외 sysadmin 멤버 {len(extra)}개: 권한이 꼭 필요한지 확인 필요 - " + ", ".join(extra[:6]))
    return V(code, GOOD, "sysadmin 권한이 sa 와 서비스 계정에만 있음")


@drule("mssql", "D-05")
def ms_d05(R, code):
    kv = _kv(ev_lines(R.ev(code)))
    h = kv.get("length of password history maintained")
    if h is None:
        return interview(code, "비밀번호 이력(Length of password history maintained)을 증거에서 확인하지 못함")
    if h.lower() in ("none", "0"):
        return V(code, BAD, "Windows 비밀번호 정책에 이전 비밀번호 재사용 제한(비밀번호 기억 개수)이 없음")
    return V(code, GOOD, f"비밀번호 이력 {h}개 유지(재사용 제한 적용)")


@drule("mssql", "D-06")
def ms_d06(R, code):
    names = [r["name"] for r in records(ev_lines(R.ev(code))) if "name" in r]
    if not names:
        return interview(code, "로그인 계정 목록을 증거에서 확인하지 못함")
    extra = [n for n in names if n.lower() != "sa" and not n.startswith("##")]
    return interview(code, f"사용자별 계정 분리 여부는 담당자 확인 필요(sa 외 로그인 {len(extra)}개: 공용 계정 여부 확인)")


@drule("mssql", "D-08")
def ms_d08(R, code):
    ev = ev_lines(R.ev(code))
    m = next((re.match(r"^\s*(\d+)\.(\d+)\.\d+", r["productversion"]) for r in records(ev) if "productversion" in r), None)
    if not m:
        return interview(code, "SQL Server 버전을 증거에서 확인하지 못함")
    major = int(m.group(1))
    if major >= 11:
        return V(code, GOOD, f"SQL Server {m.group(0)}: SQL 로그인 비밀번호가 SHA-512 로 저장됨(2012 이상)")
    return V(code, BAD, f"SQL Server {m.group(0)}: 2008 R2 이하는 SHA-1 로 비밀번호를 저장함")


@drule("mssql", "D-09")
def ms_d09(R, code):
    kv = _kv(ev_lines(R.ev(code)))
    t = kv.get("lockout threshold")
    if t is None:
        return interview(code, "계정 잠금 임계값(Lockout threshold)을 증거에서 확인하지 못함")
    if t.lower() == "never" or t == "0":
        return V(code, BAD, "Windows 계정 잠금 임계값이 설정되지 않음(Never): 로그인 실패 제한 없음")
    return V(code, GOOD, f"Windows 계정 잠금 임계값 {t}회가 설정됨")


@drule("mssql", "D-10")
def ms_d10(R, code):
    return interview(code, "원격 접속 제한은 방화벽/서드파티 솔루션 사용 여부를 담당자에게 확인해야 함(증거 없음)")


@drule("mssql", "D-11")
def ms_d11(R, code):
    ev = ev_lines(R.ev(code))
    if _has_error(ev):
        return interview(code, "시스템 테이블 접근 권한 조회가 오류로 실패함: 재조회 필요")
    rows = [r for r in records(ev) if "principal" in r]
    if rows:
        return V(code, BAD, f"DBA 외 계정/PUBLIC 에 시스템 테이블 접근 권한이 부여됨({len(rows)}건): " + ", ".join(r.get("principal", "") for r in rows[:5]))
    if _zero_rows(ev):
        return V(code, GOOD, "시스템 테이블 접근 권한이 DBA 에만 있음(조회 결과 0건)")
    return interview(code, "시스템 테이블 접근 권한 조회 결과를 증거에서 확인하지 못함")


@drule("mssql", "D-13")
def ms_d13(R, code):
    ev = ev_lines(R.ev(code))
    txt = " ".join(ev)
    if "DSN 없음" in txt or ("unable to find the specified registry" in txt and "REG_SZ" not in txt):
        return V(code, GOOD, "등록된 ODBC 시스템 DSN 이 없음")
    dsn = [l.strip() for l in ev if "REG_SZ" in l]
    if dsn:
        return interview(code, f"ODBC 시스템 DSN {len(dsn)}개: 사용 중인 데이터 소스인지 확인 필요")
    return interview(code, "ODBC DSN 조회 결과를 증거에서 확인하지 못함")


def _no_row_item(code, ev, what):
    if _has_error(ev):
        return interview(code, f"{what} 조회가 오류로 실패함: 재조회 필요")
    recs = [r for r in records(ev) if "objectname" in r or "ownername" in r]
    if recs:
        return V(code, BAD, f"{what} 결과가 존재함({len(recs)}건): " + ", ".join(f"{r.get('ownername', '')}.{r.get('objectname', '')}" for r in recs[:4]))
    if _zero_rows(ev):
        return V(code, GOOD, f"{what} 결과가 없음(0건)")
    return interview(code, f"{what} 조회 결과를 증거에서 확인하지 못함")


@drule("mssql", "D-18")
def ms_d18(R, code):
    return _no_row_item(code, ev_lines(R.ev(code)), "DBA/응용 계정의 Public Role 권한")


@drule("mssql", "D-20")
def ms_d20(R, code):
    ev = ev_lines(R.ev(code))
    if _has_error(ev):
        return interview(code, "Object Owner 조회가 오류로 실패함: 재조회 필요")
    recs = [r for r in records(ev) if "ownername" in r and r["ownername"].lower() not in ("dbo", "sys")]
    if recs:
        return V(code, BAD, f"dbo/sys 외 계정이 Object Owner 인 객체 {len(recs)}건: " + ", ".join(f"{r['ownername']}.{r.get('objectname', '')}" for r in recs[:4]))
    if _zero_rows(ev) or records(ev):
        return V(code, GOOD, "Object Owner 가 dbo/sys 등 관리자 계정으로 제한됨")
    return interview(code, "Object Owner 조회 결과를 증거에서 확인하지 못함")


@drule("mssql", "D-21")
def ms_d21(R, code):
    ev = ev_lines(R.ev(code))
    if _has_error(ev):
        return interview(code, "GRANT OPTION 조회가 오류로 실패함: 재조회 필요")
    recs = records(ev)
    if recs:
        return V(code, BAD, f"WITH GRANT OPTION 이 부여된 계정이 조회됨({len(recs)}건)")
    if _zero_rows(ev):
        return V(code, GOOD, "WITH GRANT OPTION 이 부여된 계정이 없음(0건)")
    return interview(code, "GRANT OPTION 조회 결과(쿼리 출력)가 증거에 없음: 재조회 필요")


@drule("mssql", "D-24")
def ms_d24(R, code):
    ev = ev_lines(R.ev(code))
    if _has_error(ev):
        return interview(code, "Registry 프로시저 권한 조회가 오류로 실패함: 재조회 필요")
    bad = [r for r in records(ev) if r.get("grantee", "").lower() in ("public", "guest") and "GRANT" in r.get("state_desc", "").upper()]
    if bad:
        return V(code, BAD, f"public/guest 에 레지스트리 확장 프로시저 EXECUTE 가 GRANT 됨({len(bad)}건)")
    if records(ev) or _zero_rows(ev):
        return V(code, GOOD, "레지스트리 확장 프로시저가 public/guest 에 부여되지 않음")
    return interview(code, "Registry 프로시저 권한 조회 결과를 증거에서 확인하지 못함")


_EOL = {10: "2019-07-09", 11: "2022-07-12", 12: "2024-07-09", 13: "2026-07-14", 14: "2027-10-12", 15: "2030-01-08", 16: "2033-01-11"}


@drule("mssql", "D-25")
def ms_d25(R, code):
    ev = ev_lines(R.ev(code))
    txt = " ".join(ev)
    m = re.search(r"\b(\d{1,2})\.(\d+)\.(\d{3,5})\.(\d+)", txt)
    if not m:
        return interview(code, "SQL Server 버전을 증거에서 확인하지 못함")
    major = int(m.group(1))
    ver = m.group(0)
    eol = _EOL.get(major)
    if eol and _dt.date.fromisoformat(eol) <= _dt.date.today():
        return V(code, BAD, f"SQL Server {ver}: 벤더 지원(Extended)이 {eol} 에 종료됨")
    if re.search(r"\(RTM\)|\bRTM\b", txt):
        return V(code, BAD, f"SQL Server {ver}: 서비스 팩/누적 업데이트가 적용되지 않은 RTM 빌드")
    return interview(code, f"SQL Server {ver}: 최신 누적 업데이트/보안 패치 적용 여부는 벤더 공지와 대조해 확인 필요")


@drule("mssql", "D-26")
def ms_d26(R, code):
    ev = ev_lines(R.ev(code))
    m = re.search(r"AuditLevel\s+REG_DWORD\s+0x(\d+)", "\n".join(ev), re.I)
    if not m:
        return interview(code, "감사 수준(AuditLevel)을 증거에서 확인하지 못함")
    lvl = int(m.group(1), 16)
    names = {0: "None", 1: "Successful logins only", 2: "Failed logins only", 3: "Both failed and successful logins"}
    if lvl == 3:
        return V(code, GOOD, "로그인 감사 수준이 성공/실패 모두 기록(AuditLevel=3)")
    return interview(code, f"로그인 감사 수준이 '{names.get(lvl, lvl)}'(AuditLevel={lvl}): 접근·변경·삭제 감사(SQL Server Audit 등)가 별도로 설정되어 있는지 확인 필요")
