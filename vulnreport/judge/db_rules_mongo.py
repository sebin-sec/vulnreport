"""MongoDB 판정 룰. 증거는 mongosh/mongo 셸의 printjson 출력, 설정 파일 줄, ls -al 출력이다.
(KISA 2026 가이드의 점검 대상 DBMS 목록에는 MongoDB 가 없어, 가이드 항목과 같은 성격인 점검만 판정한다.)"""
import datetime as _dt
import re

from .base import BAD, GOOD, V, ev_lines, interview, parse_ls
from .db_rules import drule

_MONGO_EOL = {"3.4": "2020-01-31", "3.6": "2021-04-30", "4.0": "2022-04-30", "4.2": "2023-04-30", "4.4": "2024-02-29",
              "5.0": "2024-10-31", "6.0": "2025-07-31", "7.0": "2026-08-31", "8.0": "2029-10-31"}


@drule("mongodb", "D-02")
def mg_d02(R, code):
    ev = ev_lines(R.ev(code))
    txt = "\n".join(ev)
    if "users:" not in txt:
        return interview(code, "계정 목록(db.getUsers 출력)을 증거에서 확인하지 못함")
    users = re.findall(r"\buser:\s*'([^']+)'", txt)
    if users:
        return interview(code, f"데이터베이스에 계정 {len(set(users))}개: 불필요/테스트/퇴직자 계정인지 확인 필요 - " + ", ".join(sorted(set(users))[:8]))
    return V(code, GOOD, "점검한 데이터베이스에 등록된 계정이 없음(불필요한 계정 없음)")


@drule("mongodb", "D-10")
def mg_d10(R, code):
    txt = "\n".join(l for l in ev_lines(R.ev(code)) if not l.strip().startswith("#"))
    m = re.search(r"bindIp\s*:\s*([^\s#]+)", txt)
    all_ip = re.search(r"bindIpAll\s*:\s*true", txt, re.I)
    if all_ip or (m and re.search(r"(^|,)(0\.0\.0\.0|::)(,|$)", m.group(1))):
        return V(code, BAD, "MongoDB 가 모든 IP(0.0.0.0/::)에서 접속을 받도록 바인딩됨")
    if m:
        return V(code, GOOD, f"MongoDB 가 지정된 주소({m.group(1)})에서만 접속을 받도록 바인딩됨")
    return interview(code, "bindIp 설정을 증거에서 확인하지 못함")


@drule("mongodb", "D-14")
def mg_d14(R, code):
    es = [e for e in (parse_ls(l) for l in ev_lines(R.ev(code))) if e and e["mode"][0] == "-"]
    if not es:
        return interview(code, "실행/설정 파일의 권한 정보를 증거에서 확인하지 못함")
    bad = [f"{e['path']}({e['mode']}, {e['owner']})" for e in es if e["mode"][5] == "w" or e["mode"][8] == "w"]
    if bad:
        return V(code, BAD, "일반 사용자(그룹/기타)의 수정 권한이 있는 파일: " + ", ".join(bad[:5]))
    return V(code, GOOD, f"실행/설정 파일 {len(es)}개에 일반 사용자의 수정 권한이 없음")


@drule("mongodb", "D-25")
def mg_d25(R, code):
    txt = " ".join(ev_lines(R.ev(code)))
    m = re.search(r"version:\s*'(\d+)\.(\d+)\.(\d+)'", txt) or re.search(r"mongodb[\w-]*?-(\d+)\.(\d+)\.(\d+)-", txt)
    if not m:
        return interview(code, "MongoDB 버전을 증거에서 확인하지 못함")
    key = f"{int(m.group(1))}.{int(m.group(2))}"
    ver = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
    eol = _MONGO_EOL.get(key)
    if eol and _dt.date.fromisoformat(eol) <= _dt.date.today():
        return V(code, BAD, f"MongoDB {ver}: 벤더 지원이 {eol} 에 종료되어 보안 패치가 제공되지 않음")
    return interview(code, f"MongoDB {ver}: 최신 보안 패치 적용 여부는 벤더 공지와 대조해 확인 필요")


@drule("mongodb", "D-26")
def mg_d26(R, code):
    txt = " ".join(ev_lines(R.ev(code)))
    m = re.search(r"auditLog\s*:\s*\n?\s*destination\s*:\s*(\w+)", txt) or re.search(r"destination\s*:\s*(file|syslog|console)", txt)
    if m:
        return V(code, GOOD, f"auditLog 가 설정됨(destination: {m.group(1)})")
    return interview(code, "감사 로그(auditLog)와 백업 정책 설정을 증거에서 확인하지 못함: 정책 문서/설정 확인 필요")
