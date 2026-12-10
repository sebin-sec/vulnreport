"""Altibase 판정 룰. KISA 2026 가이드의 항목별 기준과 Altibase 권고값을 따른다.

증거는 isql 결과 표(헤더 줄, '-----' 줄, 행)와 altibase.properties 의 grep 줄, ps 출력이다.
결과 파일의 판정 표기는 쓰지 않고, 조회 결과로 판단 가능한 항목만 양호/취약을 내고 나머지는 인터뷰로 남긴다.
"""
import re
from datetime import date

from .base import BAD, GOOD, V, ev_lines, interview
from .db_rules import drule

_SYS_USERS = {"SYSTEM_", "SYS", "PUBLIC"}          # Altibase 기본 계정
_AUTO_PRIV = {"CREATE SESSION", "CREATE TABLE", "CREATE SEQUENCE", "CREATE PROCEDURE", "CREATE VIEW", "CREATE TRIGGER",
              "CREATE SYNONYM", "CREATE MATERIALIZED VIEW", "CREATE LIBRARY"}      # 시스템이 자동으로 부여하는 권한


def _lines(b):
    return [l for l in ev_lines(b) if l.strip() and not re.match(r"^\s*\[(Check\d?|현황)\]", l)]


_END_ROWS = re.compile(r"rows? (are )?(selected|printed)|no rows selected", re.I)


def tbl(lines):
    """isql 결과 표 -> [ {열이름: 값} ... ]. 헤더 줄 다음 '---' 줄이 오는 구조를 찾는다(표가 여러 개면 모두)."""
    rows = []
    i = 0
    while i < len(lines) - 1:
        if re.match(r"^\s*-{3,}[\s-]*$", lines[i + 1]) and not re.match(r"^\s*-{3,}", lines[i]):
            head = re.split(r"\s{2,}", lines[i].strip())
            if not all(re.fullmatch(r"[A-Za-z_0-9$#]+", h) for h in head):       # 열 이름이 아닌 줄(안내 문구)은 표 머리가 아니다
                i += 1
                continue
            j = i + 2
            while j < len(lines) and lines[j].strip() and not re.match(r"^\s*-{3,}", lines[j]) and not _END_ROWS.search(lines[j]):
                vals = re.split(r"\s{2,}", lines[j].strip())
                if len(vals) < len(head):
                    vals += [""] * (len(head) - len(vals))
                rows.append({h.upper(): v for h, v in zip(head, vals)})
                j += 1
            i = j
        else:
            i += 1
    return rows


def _num(v):
    m = re.search(r"-?\d+", str(v or ""))
    return int(m.group(0)) if m else None


def _user_rows(R, code):
    b = R.ev(code)
    return tbl(_lines(b)) if b else []


@drule("altibase", "D-01")
def ab01(R, code):
    rows = _user_rows(R, code)
    names = [r.get("USER_NAME", "") for r in rows if r.get("USER_NAME")]
    if not names:
        return interview(code, "계정 목록(SYS_USERS_)을 증거에서 확인하지 못함")
    return interview(code, f"기본 계정(SYS, SYSTEM_)의 비밀번호는 해시로만 출력되어 변경 여부를 알 수 없음: 기본 비밀번호 변경 여부 확인 필요(계정 {len(set(names))}개)")


@drule("altibase", "D-02")
def ab02(R, code):
    rows = _user_rows(R, code)
    names = [r.get("USER_NAME", "") for r in rows if r.get("USER_NAME")]
    if not names:
        return interview(code, "계정 목록(SYS_USERS_)을 증거에서 확인하지 못함")
    extra = sorted({n for n in names if n.upper() not in _SYS_USERS})
    if extra:
        return interview(code, f"기본 계정 외 계정 {len(extra)}개({', '.join(extra[:6])}): 불필요/테스트/퇴직자 계정인지 확인 필요")
    return V(code, GOOD, "기본 계정(SYS, SYSTEM_, PUBLIC) 외에 계정이 없음")


def _props(b, name):
    """altibase.properties 의 'NAME = value' 줄(주석 제외) -> 값 목록"""
    out = []
    for l in ev_lines(b):
        m = re.match(rf"^\s*{name}\s*=\s*(\S+)", l)
        if m:
            out.append(m.group(1))
    return out


@drule("altibase", "D-03")
def ab03(R, code):
    b = R.ev(code)
    rows = [r for r in tbl(_lines(b)) if r.get("USER_NAME", "").upper() not in _SYS_USERS and "PASSWORD_LIFE_TIME" in r]
    life = _props(b, "PASSWORD_LIFE_TIME")
    if not rows and not life:
        return interview(code, "비밀번호 정책(PASSWORD_LIFE_TIME, PASSWORD_VERIFY_FUNCTION)을 증거에서 확인하지 못함")
    bad = []
    for r in rows:
        lt = _num(r.get("PASSWORD_LIFE_TIME"))
        vf = (r.get("PASSWORD_VERIFY_FUNCTION") or "").strip().upper()
        if lt is None or lt == 0 or lt > 90:
            bad.append(f"{r['USER_NAME']}(사용기간 {lt if lt is not None else '미설정'})")
        elif vf in ("", "NULL", "-"):
            bad.append(f"{r['USER_NAME']}(복잡도 검증 함수 없음)")
    if rows and not bad:
        return V(code, GOOD, f"일반 계정 {len(rows)}개 모두 비밀번호 사용기간 90일 이하와 복잡도 검증 함수가 설정됨")
    if bad:
        return V(code, BAD, f"비밀번호 정책 미흡 계정: {', '.join(bad[:5])}")
    lt = _num(life[0])
    if lt and 0 < lt <= 90:
        return interview(code, f"서버 기본 PASSWORD_LIFE_TIME={lt}일(90일 권고 충족)이나 계정별 설정과 복잡도 함수를 확인하지 못함")
    return V(code, BAD, f"서버 기본 PASSWORD_LIFE_TIME={life[0]}으로 비밀번호 사용 기간이 제한되지 않음(90일 권고)")


@drule("altibase", "D-04")
def ab04(R, code):
    b = R.ev(code)
    rows = [r for r in tbl(_lines(b)) if r.get("GRANTEE")]
    if not rows:
        return interview(code, "계정별 시스템 권한 목록을 증거에서 확인하지 못함")
    extra = [r for r in rows if r.get("GRANTEE", "").upper() not in _SYS_USERS and re.sub(r"\s+", " ", r.get("PRIV_NAME", "")).upper() not in _AUTO_PRIV]
    if extra:
        who = sorted({r["GRANTEE"] for r in extra})
        return interview(code, f"시스템이 자동 부여하는 권한 외의 시스템 권한이 부여된 계정 {len(who)}개({', '.join(who[:5])}): 권한이 꼭 필요한지 확인 필요")
    return V(code, GOOD, "일반 계정에는 시스템이 자동 부여하는 권한 외의 관리자 권한이 없음")


@drule("altibase", "D-05")
def ab05(R, code):
    b = R.ev(code)
    rows = [r for r in tbl(_lines(b)) if r.get("USER_NAME", "").upper() not in _SYS_USERS and "PASSWORD_REUSE_MAX" in r]
    props = _props(b, "PASSWORD_REUSE_TIME") + _props(b, "PASSWORD_REUSE_MAX")
    if not rows and not props:
        return interview(code, "비밀번호 재사용 제한(PASSWORD_REUSE_TIME/MAX)을 증거에서 확인하지 못함")
    if rows:
        bad = [r["USER_NAME"] for r in rows if not (_num(r.get("PASSWORD_REUSE_MAX")) or 0) and not (_num(r.get("PASSWORD_REUSE_TIME")) or 0)]
        if bad:
            return V(code, BAD, f"비밀번호 재사용 제한(REUSE_MAX/REUSE_TIME)이 없는 계정: {', '.join(bad[:5])}")
        return V(code, GOOD, f"일반 계정 {len(rows)}개 모두 비밀번호 재사용 제한이 설정됨")
    if all((_num(v) or 0) == 0 for v in props):
        return V(code, BAD, "서버 기본 PASSWORD_REUSE_TIME/MAX 가 0(재사용 제한 없음)")
    return V(code, GOOD, "서버 기본 비밀번호 재사용 제한이 설정됨(" + ", ".join(props) + ")")


@drule("altibase", "D-06")
def ab06(R, code):
    rows = _user_rows(R, code)
    names = [r.get("USER_NAME", "") for r in rows if r.get("USER_NAME")]
    extra = sorted({n for n in names if n.upper() not in _SYS_USERS})
    if not names:
        return interview(code, "계정 목록을 증거에서 확인하지 못함")
    return interview(code, f"사용자별 개별 계정 사용 여부는 인터뷰로 확인 필요(기본 계정 외 {len(extra)}개: {', '.join(extra[:6])})" if extra
                     else "기본 계정 외 계정이 없어 개별 계정 사용 여부를 확인할 수 없음")


@drule("altibase", "D-07")
def ab07(R, code):
    b = R.ev(code)
    ps = [l for l in _lines(b) if re.search(r"altibase", l, re.I)]
    if not ps:
        return interview(code, "Altibase 프로세스 정보를 증거에서 확인하지 못함")
    users = sorted({l.split()[0] for l in ps if l.split()})
    if "root" in users:
        return V(code, BAD, "Altibase 프로세스가 root 로 구동 중임")
    return V(code, GOOD, f"Altibase 프로세스가 root 가 아닌 계정({', '.join(users)})으로 구동 중임")


@drule("altibase", "D-09")
def ab09(R, code):
    b = R.ev(code)
    rows = [r for r in tbl(_lines(b)) if r.get("USER_NAME", "").upper() not in _SYS_USERS and "FAILED_LOGIN_ATTEMPTS" in r]
    props = _props(b, "FAILED_LOGIN_ATTEMPTS")
    if not rows and not props:
        return interview(code, "로그인 실패 횟수 제한(FAILED_LOGIN_ATTEMPTS)을 증거에서 확인하지 못함")
    if rows:
        bad = [f"{r['USER_NAME']}({_num(r.get('FAILED_LOGIN_ATTEMPTS')) or 0}회)" for r in rows if not (_num(r.get("FAILED_LOGIN_ATTEMPTS")) or 0)]
        if bad:
            return V(code, BAD, f"로그인 실패 횟수 제한이 설정되지 않은 계정: {', '.join(bad[:5])}")
        return V(code, GOOD, f"일반 계정 {len(rows)}개 모두 로그인 실패 횟수 제한이 설정됨")
    if all((_num(v) or 0) == 0 for v in props):
        return V(code, BAD, "서버 기본 FAILED_LOGIN_ATTEMPTS 가 0(제한 없음)")
    return V(code, GOOD, f"서버 기본 FAILED_LOGIN_ATTEMPTS={props[0]}")


@drule("altibase", "D-10")
def ab10(R, code):
    b = R.ev(code)
    acl = [l.strip() for l in ev_lines(b) if re.match(r"^\s*ACCESS_LIST\b", l, re.I) and not l.strip().startswith("#")]
    if acl:
        return V(code, GOOD, f"ACCESS_LIST 로 접속 허용 IP 가 제한됨({acl[0][:60]})")
    if any(re.search(r"\b0\s+rows\s+are\s+printed", l) for l in ev_lines(b)) or any("ACCESS_LIST" in l for l in ev_lines(b)):
        return V(code, BAD, "altibase.properties 에 ACCESS_LIST 설정이 없어 접속 허용 IP 가 제한되지 않음")
    return interview(code, "접근 통제(ACCESS_LIST) 설정을 증거에서 확인하지 못함")


def _rows_or_none(R, code):
    b = R.ev(code)
    if b is None:
        return None
    rows = tbl(_lines(b))
    if rows:
        return rows
    if any(re.search(r"no rows selected|0 rows|결과 없음", l, re.I) for l in ev_lines(b)):
        return []
    if not _lines(b):
        return []
    return None


@drule("altibase", "D-11")
def ab11(R, code):
    rows = _rows_or_none(R, code)
    if rows is None:
        return interview(code, "시스템 테이블 접근 권한 조회 결과를 증거에서 확인하지 못함")
    if rows:
        who = sorted({r.get("GRANTEE", "?") for r in rows})
        return V(code, BAD, f"DBA 외 일반 계정에 시스템 테이블 접근 권한이 부여됨: {', '.join(who[:5])}({len(rows)}건)")
    return V(code, GOOD, "시스템 테이블에 일반 계정의 접근 권한이 없음(조회 결과 없음)")


@drule("altibase", "D-17")
def ab17(R, code):
    rows = _rows_or_none(R, code)
    if rows is None:
        return interview(code, "감사 테이블 접근 권한 조회 결과를 증거에서 확인하지 못함")
    if rows:
        who = sorted({r.get("GRANTEE", "?") for r in rows})
        return V(code, BAD, f"감사 테이블(SYS_AUDIT*)에 일반 계정의 접근 권한이 있음: {', '.join(who[:5])}")
    return V(code, GOOD, "감사 테이블에 일반 계정의 접근 권한이 없음(조회 결과 없음)")


@drule("altibase", "D-18")
def ab18(R, code):
    rows = _rows_or_none(R, code)
    if rows is None:
        return interview(code, "계정별 역할 부여 현황을 증거에서 확인하지 못함")
    pub = [r for r in rows if r.get("ROLE_NAME", "").upper() == "PUBLIC"]
    if pub:
        return V(code, BAD, f"PUBLIC 역할이 계정에 부여됨: {', '.join(sorted({r.get('GRANTEE', '?') for r in pub})[:5])}")
    return V(code, GOOD, "계정의 역할에 PUBLIC 이 부여되어 있지 않음")


@drule("altibase", "D-20")
def ab20(R, code):
    rows = _rows_or_none(R, code)
    if rows is None:
        return interview(code, "Object Owner 조회 결과를 증거에서 확인하지 못함")
    if rows:
        owners = sorted({r.get("OWNER", "?") for r in rows})
        return interview(code, f"SYS 계열이 아닌 Object Owner {len(owners)}개({', '.join(owners[:5])}): 인가된 소유자인지 확인 필요")
    return V(code, GOOD, "SYS 계열이 아닌 Object Owner 가 없음(조회 결과 없음)")


@drule("altibase", "D-21")
def ab21(R, code):
    rows = _rows_or_none(R, code)
    if rows is None:
        return interview(code, "WITH GRANT OPTION 조회 결과를 증거에서 확인하지 못함")
    grant = [r for r in rows if r.get("GRANTABLE", "").upper() == "YES" and r.get("GRANTEE", "").upper() not in _SYS_USERS | {"DBA"}]
    if grant:
        who = sorted({r.get("GRANTEE", "?") for r in grant})
        return V(code, BAD, f"DBA 외 일반 계정에 WITH GRANT OPTION 이 부여됨: {', '.join(who[:5])}({len(grant)}건)")
    return V(code, GOOD, "DBA 외 일반 계정에 WITH GRANT OPTION 이 부여되어 있지 않음")


# 벤더 지원 종료일(연장지원 종료일 기준)
_EOS = (("5.5", date(2019, 12, 31)), ("6.1", date(2020, 12, 31)), ("6.3", date(2022, 12, 31)), ("6.5", date(2024, 12, 31)), ("7.1", date(2028, 12, 31)))


@drule("altibase", "D-25")
def ab25(R, code):
    b = R.ev(code)
    t = "\n".join(ev_lines(b))
    m = re.search(r"(\d+)\.(\d+)\.\d+", t)
    if not m:
        return interview(code, "Altibase 버전(V$VERSION)을 증거에서 확인하지 못함")
    ver = f"{m.group(1)}.{m.group(2)}"
    for v, eos in _EOS:
        if ver == v:
            if eos <= date.today():
                return V(code, BAD, f"Altibase {ver}: 벤더 연장지원이 {eos.isoformat()}에 종료되어 보안 패치를 받을 수 없음")
            return interview(code, f"Altibase {ver}(연장지원 {eos.isoformat()}까지): 최신 패치 적용과 패치 관리 절차 확인 필요")
    major = int(m.group(1))
    if major < 5 or (major == 5 and int(m.group(2)) < 5):
        return V(code, BAD, f"Altibase {ver}: 벤더 지원이 종료된 오래된 버전")
    return interview(code, f"Altibase {ver}: 지원 종료 여부와 최신 패치 적용은 벤더 공지와 대조해 확인 필요")


@drule("altibase", "D-26")
def ab26(R, code):
    b = R.ev(code)
    rows = tbl(_lines(b))
    t = "\n".join(ev_lines(b))
    if rows:
        return V(code, GOOD, f"감사 옵션/감사 기록이 설정되어 있음({len(rows)}건): 보관 정책은 기관 정책과 대조 필요")
    if re.search(r"no rows selected|0 rows|결과 없음", t, re.I) or not _lines(b):
        return V(code, BAD, "감사 옵션(SYS_AUDIT_OPTS_)과 감사 기록(SYS_AUDIT_)이 없어 감사 로그가 저장되지 않음")
    return interview(code, "감사 설정을 증거에서 확인하지 못함")
