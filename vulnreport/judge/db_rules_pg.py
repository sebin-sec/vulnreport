"""PostgreSQL 판정 룰(D-01~D-26 중 PostgreSQL 에 해당하는 항목). 증거는 psql 출력(정렬 표/설정 파일 줄)이다."""
import datetime as _dt
import re

from .base import BAD, GOOD, V, ev_lines, interview, parse_ls
from .db_rules import drule, records

PG_DEFAULT_ACCTS = {"postgres"}
_PG_EOL = {9: "2021-11-11", 10: "2022-11-10", 11: "2023-11-09", 12: "2024-11-14", 13: "2025-11-13", 14: "2026-11-12",
           15: "2027-11-11", 16: "2028-11-09", 17: "2029-11-08", 18: "2030-11-14"}


def pg_setting(lines, name):
    """psql 질의 결과(열 이름 == name 인 표의 첫 행) 우선, 없으면 설정 파일의 'name = 값' 줄(주석 제외)."""
    for r in records(lines):
        if name in r:
            return r[name]
    for i, l in enumerate(lines[:-1]):       # '이름' 다음 줄에 값만 있는 출력(테두리 없는 질의 결과)
        if l.strip().lower() == name and lines[i + 1].strip() and not re.match(r"^\(\d+ rows?\)", lines[i + 1].strip()):
            return lines[i + 1].strip()
    for l in lines:
        m = re.match(rf"^\s*{re.escape(name)}\s*=\s*'?([^'#\s]*)", l)
        if m:
            return m.group(1)
    return None


def _flag(v):
    return str(v).strip().lower() in ("t", "true", "on", "y", "yes", "1")


def _zero(lines):
    return any(re.match(r"^\(0 rows\)", l.strip()) for l in lines)


def _superusers(R):
    b = R.ev("D-04")
    if b is None:
        return []
    recs = records(ev_lines(b))
    out = [r["rolname"] for r in recs if "rolsuper" in r and "rolname" in r and _flag(r["rolsuper"])]
    out += [r["usename"] for r in recs if "usesuper" in r and "usename" in r and _flag(r["usesuper"])]
    return list(dict.fromkeys(out))


@drule("postgresql", "D-01")
def pg_d01(R, code):
    rows = [r for r in records(ev_lines(R.ev(code))) if r.get("usename") == "postgres" and "passwd" in r]
    if not rows:
        return interview(code, "기본 관리자 계정(postgres)의 비밀번호 설정 여부를 증거에서 확인하지 못함")
    if not rows[0]["passwd"].strip():
        return V(code, BAD, "기본 관리자 계정(postgres)에 비밀번호가 설정되어 있지 않음")
    return V(code, GOOD, "기본 관리자 계정(postgres)에 비밀번호가 설정되어 있음(해시 저장)")


@drule("postgresql", "D-02")
def pg_d02(R, code):
    users = [r.get("usename") or r.get("rolname") for r in records(ev_lines(R.ev(code))) if r.get("usename") or r.get("rolname")]
    users = [u for u in dict.fromkeys(users) if not u.startswith("pg_")]
    if not users:
        return interview(code, "계정 목록을 증거에서 확인하지 못함")
    extra = [u for u in users if u not in PG_DEFAULT_ACCTS]
    if extra:
        return interview(code, f"기본 계정(postgres) 외 계정 {len(extra)}개: 불필요/테스트/퇴직자 계정인지 확인 필요 - " + ", ".join(extra[:8]))
    return V(code, GOOD, "기본 관리자 계정(postgres) 외에 계정이 없음")


@drule("postgresql", "D-03")
def pg_d03(R, code):
    ev = ev_lines(R.ev(code))
    libs = [l for l in ev if re.match(r"^\s*shared_preload_libraries\s*=", l)]
    if not libs and any("shared_preload_libraries" in l for l in ev):
        return V(code, BAD, "비밀번호 복잡도 검증 모듈(passwordcheck)이 로드되어 있지 않음(shared_preload_libraries 미설정/주석 처리)")
    if not libs:
        return interview(code, "shared_preload_libraries 설정(passwordcheck 사용 여부)을 증거에서 확인하지 못함")
    if not any("passwordcheck" in l for l in libs):
        return V(code, BAD, "비밀번호 복잡도 검증 모듈(passwordcheck)이 shared_preload_libraries 에 로드되어 있지 않음")
    accts = [r for r in records(ev) if "usename" in r and "valuntil" in r]
    if accts and all(r["valuntil"].strip() for r in accts):
        return V(code, GOOD, "passwordcheck 로 복잡도를 검증하고 모든 계정에 비밀번호 만료일(valuntil)이 설정되어 있음")
    return interview(code, "passwordcheck 로 복잡도는 검증하나 비밀번호 사용 기간(valuntil)이 일부 계정에 없음: 기관 정책과 대조 필요")


@drule("postgresql", "D-04")
def pg_d04(R, code):
    ev = ev_lines(R.ev(code))
    recs = records(ev)
    supers = [r["rolname"] for r in recs if "rolsuper" in r and "rolname" in r and _flag(r["rolsuper"])]
    supers += [r["usename"] for r in recs if "usesuper" in r and "usename" in r and _flag(r["usesuper"])]
    supers = list(dict.fromkeys(supers))
    if not supers and not any(("rolsuper" in r or "usesuper" in r) for r in recs):
        return interview(code, "관리자(superuser) 권한 보유 계정 조회 결과를 증거에서 확인하지 못함")
    extra = [u for u in supers if u not in PG_DEFAULT_ACCTS]
    if extra:
        return interview(code, f"기본 관리자 계정(postgres) 외 superuser 권한 계정 {len(extra)}개: 권한이 꼭 필요한지 확인 필요 - " + ", ".join(extra[:6]))
    return V(code, GOOD, "superuser 권한이 기본 관리자 계정(postgres)에만 부여되어 있음")


@drule("postgresql", "D-06")
def pg_d06(R, code):
    users = [r.get("usename") for r in records(ev_lines(R.ev(code))) if r.get("usename")]
    if not users:
        return interview(code, "계정 목록을 증거에서 확인하지 못함")
    extra = [u for u in users if u not in PG_DEFAULT_ACCTS]
    return interview(code, f"사용자별 계정 분리 여부는 담당자 확인 필요(기본 계정 외 계정 {len(extra)}개: 공용 계정 여부 확인)")


@drule("postgresql", "D-07")
def pg_d07(R, code):
    owners = []
    for l in ev_lines(R.ev(code)):
        m = re.match(r"^\s*(\S+)\s+\d+\s+(?:\S*/)?(postgres|postmaster|postgresql)\b", l)
        if m:
            owners.append(m.group(1))
    if not owners:
        return interview(code, "DBMS 프로세스 소유자를 증거에서 확인하지 못함")
    if "root" in owners:
        return V(code, BAD, "DBMS(postgres)가 root 계정으로 구동 중임")
    return V(code, GOOD, f"DBMS(postgres)가 root 가 아닌 전용 계정({', '.join(sorted(set(owners)))})으로 구동 중임")


@drule("postgresql", "D-08")
def pg_d08(R, code):
    v = pg_setting(ev_lines(R.ev(code)), "password_encryption")
    if v is None:
        return interview(code, "비밀번호 해시 방식(password_encryption)을 증거에서 확인하지 못함: scram-sha-256 사용 여부 확인 필요")
    if v.lower().startswith("scram"):
        return V(code, GOOD, "password_encryption = scram-sha-256(SHA-256 기반)")
    return V(code, BAD, f"password_encryption = {v}(SHA-256 미만 해시 방식)")


_HBA = re.compile(r"^\s*(local|host|hostssl|hostnossl|hostgssenc|hostnogssenc)\s+(\S+)\s+(\S+)\s+(.*)$")


@drule("postgresql", "D-10")
def pg_d10(R, code):
    rules = []
    for l in ev_lines(R.ev(code)):
        s = l.strip()
        m = _HBA.match(s)
        if m and not s.startswith("#"):
            rules.append((m.group(1), m.group(4).split(), s))
    if not rules:
        return interview(code, "pg_hba.conf 접근 제어 설정을 증거에서 확인하지 못함")
    bad = []
    for typ, rest, s in rules:
        method = rest[-1].lower() if rest else ""
        addr = rest[0] if typ != "local" and rest else ""
        if method == "trust":
            bad.append(f"{s} (trust: 비밀번호 없이 접속 허용)")
        elif typ != "local" and addr in ("0.0.0.0/0", "::/0", "all"):
            bad.append(f"{s} (모든 IP 허용)")
    if bad:
        return V(code, BAD, "pg_hba.conf 접근 제어 미흡: " + "; ".join(bad[:3]))
    return V(code, GOOD, f"pg_hba.conf 가 지정된 주소/방식으로만 접속을 허용함({len(rules)}개 규칙, trust/전체 허용 없음)")


@drule("postgresql", "D-11")
def pg_d11(R, code):
    rows = [r for r in records(ev_lines(R.ev(code))) if "grantee" in r and "table_name" in r]
    if not rows:
        return interview(code, "시스템 테이블 접근 권한 조회 결과(표)를 증거에서 확인하지 못함")
    default_only = [r for r in rows if r["grantee"].upper() == "PUBLIC" and r["table_name"].lower() == "pg_settings"
                    and r.get("privilege_type", "").upper() == "UPDATE"]
    other = [r for r in rows if r not in default_only and r["grantee"].lower() != "postgres"]
    if other:
        return V(code, BAD, "DBA 외 계정/PUBLIC 에 시스템 테이블 접근 권한이 부여됨: "
                 + ", ".join(f"{r['grantee']}:{r.get('privilege_type', '')} {r['table_name']}" for r in other[:5]))
    if default_only:
        return interview(code, "PUBLIC 에 pg_catalog.pg_settings UPDATE 권한이 있음(PostgreSQL 기본값): 업무상 필요 여부 확인 필요")
    return V(code, GOOD, "시스템 테이블에는 DBA 계정만 접근 권한이 있음")


@drule("postgresql", "D-14")
def pg_d14(R, code):
    es = [e for e in (parse_ls(l) for l in ev_lines(R.ev(code))) if e]
    if not es:
        return interview(code, "주요 설정 파일의 권한 정보를 증거에서 확인하지 못함")
    bad = [f"{e['path']}({e['mode']}, {e['owner']})" for e in es if e["mode"][5] == "w" or e["mode"][8] == "w"]
    if bad:
        return V(code, BAD, "일반 사용자(그룹/기타)의 수정 권한이 있는 설정 파일: " + ", ".join(bad[:5]))
    return V(code, GOOD, f"주요 설정/중요정보 파일 {len(es)}개에 일반 사용자의 수정 권한이 없음")


@drule("postgresql", "D-18")
def pg_d18(R, code):
    ev = ev_lines(R.ev(code))
    recs = records(ev)
    pub = [r for r in recs if r.get("grantee", "").upper() == "PUBLIC"]
    if pub:
        return V(code, BAD, f"PUBLIC Role 에 부여된 객체 권한 {len(pub)}건: "
                 + ", ".join(f"{r.get('table_schema', '')}.{r.get('table_name', '')}({r.get('privilege_type', '')})" for r in pub[:4]))
    if _zero(ev) or recs:
        return V(code, GOOD, "PUBLIC Role 에 부여된 객체 권한이 없음")
    return interview(code, "PUBLIC Role 권한 조회 결과를 증거에서 확인하지 못함")


@drule("postgresql", "D-20")
def pg_d20(R, code):
    ev = ev_lines(R.ev(code))
    rows = [r for r in records(ev) if "object_name" in r]
    if rows:
        return V(code, BAD, f"시스템 스키마/superuser 외 소유의 객체가 {len(rows)}개 존재함: "
                 + ", ".join(f"{r.get('owner', '')}:{r.get('schema_name', '')}.{r.get('object_name', '')}" for r in rows[:4]))
    if _zero(ev):
        return V(code, GOOD, "시스템 스키마/superuser 외 소유의 객체가 없음")
    return interview(code, "Object Owner 조회 결과를 증거에서 확인하지 못함")


@drule("postgresql", "D-21")
def pg_d21(R, code):
    from .db_rules import _psql_tbl
    ev = ev_lines(R.ev(code))
    rows, seen = [], False
    supers_known = set(_superusers(R))        # 표에 rolsuper 열이 없는 형식은 D-04 증거의 superuser 목록으로 제외한다
    for hdr, data in _psql_tbl(ev):
        if "grantee" not in hdr or "is_grantable" not in hdr:
            continue
        seen = True
        gi, ii = hdr.index("grantee"), hdr.index("is_grantable")
        supers = [k for k, h in enumerate(hdr) if h == "rolsuper"]
        ti = hdr.index("table_name") if "table_name" in hdr else None
        for r in data:
            if len(r) != len(hdr) or r[ii].upper() not in ("YES", "T", "TRUE"):
                continue
            if len(supers) >= 2 and _flag(r[supers[1]]):      # 받는 쪽이 superuser 면 제외
                continue
            if r[gi] in supers_known:
                continue
            if "grantor" in hdr and r[hdr.index("grantor")] == r[gi]:      # 소유자가 자기 객체에 갖는 기본 권한(소유자 자신에게 부여)은 제외
                continue
            rows.append((r[gi], r[ti] if ti is not None else ""))
    if rows:
        return V(code, BAD, f"일반 계정에 WITH GRANT OPTION 이 부여된 권한 {len(rows)}건: " + ", ".join(f"{g}:{t}" for g, t in rows[:4]))
    if seen or _zero(ev):
        return V(code, GOOD, "WITH GRANT OPTION 이 부여된 일반 계정 권한이 없음")
    return interview(code, "GRANT OPTION 조회 결과를 증거에서 확인하지 못함")


@drule("postgresql", "D-25")
def pg_d25(R, code):
    ver = getattr(R, "db_version", "") or ""
    m = re.search(r"\b(\d{1,2})\.(\d+)", ver) or re.search(r"PostgreSQL\s*(\d{1,2})\.(\d+)", " ".join(ev_lines(R.ev(code))))
    if not m:
        return interview(code, "PostgreSQL 버전을 증거에서 확인하지 못함")
    major, minor = int(m.group(1)), int(m.group(2))
    eol = _PG_EOL.get(major)
    if eol and _dt.date.fromisoformat(eol) <= _dt.date.today():
        return V(code, BAD, f"PostgreSQL {major}.{minor}: 벤더 지원이 {eol} 에 종료되어 보안 패치가 제공되지 않음")
    return interview(code, f"PostgreSQL {major}.{minor}: 최신 보안 패치(마이너 버전) 적용 여부는 벤더 공지와 대조해 확인 필요")


@drule("postgresql", "D-26")
def pg_d26(R, code):
    ev = ev_lines(R.ev(code))
    coll = pg_setting(ev, "logging_collector")
    stmt = pg_setting(ev, "log_statement")
    libs = " ".join(l for l in ev if re.match(r"^\s*shared_preload_libraries\s*=", l))
    if "pgaudit" in libs:
        return V(code, GOOD, "pgaudit 확장으로 감사 로그를 수집함")
    if coll is None and stmt is None:
        return interview(code, "감사 로그 설정(logging_collector/log_statement)을 증거에서 확인하지 못함")
    if (coll or "").lower() == "on" and (stmt or "").lower() in ("ddl", "mod", "all"):
        return V(code, GOOD, f"logging_collector = on, log_statement = {stmt} 로 접근/변경 이력이 기록됨")
    return interview(code, f"logging_collector = {coll}, log_statement = {stmt}: 접근·변경 감사 기록이 충분한지(또는 별도 감사 솔루션 사용) 확인 필요")
