"""Cubrid 판정 룰. 증거는 csql 질의 출력('=== <Result of SELECT ...> ===' 표), ps/ls 출력, 설정 파일 줄이다.
(csql 출력 형식을 근거로 한 룰이라, 확신이 없으면 인터뷰로 남긴다.)"""
import re

from .base import BAD, GOOD, V, ev_lines, interview, parse_ls
from .db_rules import drule

_BUILTIN_USERS = {"DBA", "PUBLIC"}


def csql_values(lines):
    """csql 결과 표에서 따옴표로 둘러싼 첫 열 값들(예: 'DBA')과 그 줄 전체를 [(값, 줄)] 로."""
    out = []
    for l in lines:
        m = re.match(r"^\s*'([^']*)'(.*)$", l)
        if m:
            out.append((m.group(1), l.strip()))
    return out


def _rows_selected(lines):
    for l in lines:
        m = re.search(r"(\d+)\s+rows?\s+selected", l)
        if m:
            return int(m.group(1))
    return None


@drule("cubrid", "D-02")
def cu_d02(R, code):
    vals = csql_values(ev_lines(R.ev(code)))
    if not vals:
        return interview(code, "계정 목록(db_user)을 증거에서 확인하지 못함")
    extra = [v for v, _ in vals if v.upper() not in _BUILTIN_USERS]
    if extra:
        return interview(code, f"기본 계정(DBA/PUBLIC) 외 계정 {len(extra)}개: 불필요/테스트 계정인지 확인 필요 - " + ", ".join(extra[:8]))
    return V(code, GOOD, "기본 계정(DBA, PUBLIC) 외에 계정이 없음")


@drule("cubrid", "D-03")
def cu_d03(R, code):
    rows = [(m.group(1), m.group(2)) for l in ev_lines(R.ev(code)) for m in [re.match(r"^\s*'([^']*)'\s+(\S+)", l)] if m]
    if not rows:
        return interview(code, "계정별 비밀번호 설정(db_user.password)을 증거에서 확인하지 못함")
    nopw = [n for n, p in rows if p.upper() == "NULL" and n.upper() != "PUBLIC"]
    if nopw:
        return V(code, BAD, "비밀번호가 설정되지 않은(NULL) 계정이 있음: " + ", ".join(nopw[:6]))
    return interview(code, "비밀번호는 모든 계정에 설정됨: 계정명과 같거나 추측 가능한 비밀번호인지는 확인 필요")


@drule("cubrid", "D-07")
def cu_d07(R, code):
    owners = []
    for l in ev_lines(R.ev(code)):
        m = re.match(r"^\s*(\S+)\s+\d+\s+\d+\s+.*\b(cub_master|cub_server|cub_broker|cub_manager|cub_cas)\b", l)
        if m:
            owners.append(m.group(1))
    if not owners:
        return interview(code, "DBMS 프로세스(cub_master 등) 실행 계정을 증거에서 확인하지 못함")
    if "root" in owners:
        return V(code, BAD, "Cubrid 프로세스가 root 계정으로 구동 중임")
    return V(code, GOOD, f"Cubrid 프로세스가 root 가 아닌 전용 계정({', '.join(sorted(set(owners)))})으로 구동 중임")


@drule("cubrid", "D-14")
def cu_d14(R, code):
    es = [e for e in (parse_ls(l) for l in ev_lines(R.ev(code))) if e and e["mode"][0] == "-"]
    if not es:
        return interview(code, "환경설정 파일의 권한 정보를 증거에서 확인하지 못함")
    bad = [f"{e['path']}({e['mode']})" for e in es if e["mode"][5] == "w" or e["mode"][8] == "w"]
    if bad:
        return V(code, BAD, "일반 사용자(그룹/기타)의 수정 권한이 있는 환경설정 파일: " + ", ".join(bad[:5]))
    return V(code, GOOD, f"환경설정 파일 {len(es)}개에 일반 사용자의 수정 권한이 없음")


@drule("cubrid", "D-21")
def cu_d21(R, code):
    ev = ev_lines(R.ev(code))
    n = _rows_selected(ev)
    if n == 0 or any("There are no results" in l for l in ev):
        return V(code, GOOD, "WITH GRANT OPTION 이 부여된 권한이 없음(0 rows)")
    rows = [l.strip() for l in ev if re.match(r"^\s*'[^']*'\s+", l)]
    if rows:
        return V(code, BAD, f"WITH GRANT OPTION(is_grantable=YES)이 부여된 권한 {len(rows)}건이 조회됨")
    return interview(code, "GRANT OPTION 조회 결과를 증거에서 확인하지 못함")


@drule("cubrid", "D-26")
def cu_d26(R, code):
    ev = ev_lines(R.ev(code))
    states = [(m.group(1), m.group(2).upper()) for l in ev for m in [re.match(r"^\s*(SQL_LOG|ACCESS_LOG|LOG_BACKUP)\s*=\s*(\w+)", l, re.I)] if m]
    if not states:
        return interview(code, "로그 설정(SQL_LOG 등)을 증거에서 확인하지 못함")
    off = [k for k, v in states if v == "OFF"]
    if off:
        return V(code, BAD, "로그 기능이 꺼져 있음: " + ", ".join(f"{k}=OFF" for k in off))
    return interview(code, "SQL_LOG 가 켜져 있음: 로그 보관·백업이 기관 감사 정책에 맞는지 확인 필요")
