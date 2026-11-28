"""Oracle 판정 룰. 증거는 SQL*Plus 출력('열1||':'||열2' 형태 행, 정렬 표)과 OS 명령(ps, ls) 출력이다."""
import re

from .base import BAD, GOOD, V, ev_lines, interview, parse_ls
from .db_rules import drule

# 설치 시 생기는 Oracle 내부 계정(업무 계정이 아니므로 권한/소유 점검에서 제외)
ORA_INTERNAL = re.compile(
    r"^(SYS|SYSTEM|DBSNMP|OUTLN|SYSMAN|MGMT_VIEW|ANONYMOUS|APPQOSSYS|AUDSYS|CTXSYS|DIP|DVF|DVSYS|EXFSYS|FLOWS_\w+|APEX_\w+|GSMADMIN_INTERNAL|"
    r"GSMCATUSER|GSMUSER|LBACSYS|MDDATA|MDSYS|OJVMSYS|OLAPSYS|ORACLE_OCM|ORDDATA|ORDPLUGINS|ORDSYS|OWBSYS\w*|REMOTE_SCHEDULER_AGENT|"
    r"SI_INFORMTN_SCHEMA|SPATIAL_\w+|SYS\$UMF|SYSBACKUP|SYSDG|SYSKM|SYSRAC|WMSYS|XDB|XS\$NULL|DBSFWUSER|GGSYS|PUBLIC|\w*_DBA|"
    r"DBA|CONNECT|RESOURCE|SELECT_CATALOG_ROLE|EXP_FULL_DATABASE|IMP_FULL_DATABASE|EXECUTE_CATALOG_ROLE|AQ_\w+|OEM_\w+)$", re.I)
_DEMO = {"SCOTT", "HR", "OE", "SH", "PM", "IX", "BI", "ADAMS", "JONES", "CLARK", "BLAKE"}


def _rows(lines):
    """'a : b : c' 또는 'a||':'||b' 로 만든 콜론 구분 행 -> [필드 리스트]. 제목/구분선/요약 줄은 제외."""
    out = []
    for l in lines:
        s = l.strip()
        if not s or re.match(r"^-{5,}$", s) or "||" in s or re.match(r"^\d+ rows? selected", s) or s.lower().startswith(("no rows", "elapsed")):
            continue
        if " : " in s or re.search(r"\w:\w", s):
            out.append([f.strip() for f in re.split(r"\s+:\s+|:", s)])
    return out


def _no_rows(lines):
    return any(l.strip().lower().startswith("no rows selected") for l in lines)


def _col_values(lines, header):
    """SQL*Plus 정렬 표에서 헤더 이름이 header 인 열의 값들(다음 구분선 아래 줄들)."""
    vals = []
    for i, l in enumerate(lines[:-1]):
        if l.strip().upper() == header.upper() and re.match(r"^-{3,}", lines[i + 1].strip()):
            j = i + 2
            while j < len(lines) and lines[j].strip() and not re.match(r"^(\d+ rows? selected|no rows selected)", lines[j].strip(), re.I):
                vals.append(lines[j].strip())
                j += 1
    return vals


def _param(lines, name):
    """'name  boolean  VALUE' 형태(show parameter 출력)와 단독 값 표에서 파라미터 값."""
    for l in lines:
        m = re.match(rf"^\s*{re.escape(name)}\s+\S+\s+(\S+)\s*$", l, re.I)
        if m:
            return m.group(1)
    return None


def _profile_limits(lines):
    """'PROFILE : RESOURCE_NAME : LIMIT' 행 -> {프로필: {자원: 값}}"""
    out = {}
    for f in _rows(lines):
        if len(f) >= 3 and re.fullmatch(r"[A-Z_ ]+", f[1]):
            out.setdefault(f[0].upper(), {})[f[1].upper()] = f[2].upper()
    return out


@drule("oracle", "D-01")
def ora_d01(R, code):
    ev = ev_lines(R.ev(code))
    rows = [f for f in _rows(ev) if len(f) >= 1]
    users = [l.strip() for l in ev if re.match(r"^[A-Z][A-Z0-9_$#]{1,29}(\s+\S+)*$", l.strip()) and not re.match(r"^(no rows|elapsed|find|\d+ rows)", l.strip(), re.I)]
    if _no_rows(ev):
        return V(code, GOOD, "기본 비밀번호를 그대로 쓰는 계정이 조회되지 않음(no rows selected)")
    hits = [u.split()[0] for u in users if u.split()[0] not in ("USERNAME", "PASSWORD", "ACCOUNT_STATUS")]
    if hits:
        return V(code, BAD, "기본 비밀번호를 쓰는 계정이 조회됨: " + ", ".join(hits[:6]))
    return interview(code, "기본 계정 비밀번호 점검 결과(쿼리 출력)를 증거에서 확인하지 못함")


@drule("oracle", "D-02")
def ora_d02(R, code):
    ev = ev_lines(R.ev(code))
    accts = [(f[0].upper(), f[1].upper() if len(f) > 1 else "") for f in _rows(ev) if len(f) >= 2 and re.fullmatch(r"[A-Z][A-Z0-9_$#]*", f[0].upper())]
    if not accts:
        return interview(code, "계정 목록(상태/잠금)을 증거에서 확인하지 못함")
    open_demo = [u for u, st in accts if u in _DEMO and st.startswith("OPEN")]
    if open_demo:
        return V(code, BAD, "샘플(Demonstration) 계정이 잠기지 않고 열려 있음: " + ", ".join(open_demo))
    biz = [u for u, st in accts if not ORA_INTERNAL.match(u) and st.startswith("OPEN")]
    return interview(code, f"업무 계정 {len(biz)}개가 OPEN 상태: 불필요/테스트/퇴직자 계정인지 확인 필요 - " + ", ".join(biz[:8]))


@drule("oracle", "D-03")
def ora_d03(R, code):
    lim = _profile_limits(ev_lines(R.ev(code)))
    d = lim.get("DEFAULT")
    if not d:
        return interview(code, "DEFAULT 프로파일의 비밀번호 설정(PASSWORD_VERIFY_FUNCTION/PASSWORD_LIFE_TIME)을 증거에서 확인하지 못함")
    weak = []
    if d.get("PASSWORD_VERIFY_FUNCTION", "NULL") in ("NULL", "", "UNLIMITED"):
        weak.append("PASSWORD_VERIFY_FUNCTION 미설정(복잡도 검증 없음)")
    if d.get("PASSWORD_LIFE_TIME", "UNLIMITED") == "UNLIMITED":
        weak.append("PASSWORD_LIFE_TIME UNLIMITED(사용 기간 제한 없음)")
    if weak:
        return V(code, BAD, "DEFAULT 프로파일 비밀번호 정책 미흡: " + "; ".join(weak))
    return interview(code, f"비밀번호 검증 함수와 사용 기간(PASSWORD_LIFE_TIME={d.get('PASSWORD_LIFE_TIME')}일)은 설정되어 있음: 기관 정책과 대조 필요")


@drule("oracle", "D-04")
def ora_d04(R, code):
    ev = ev_lines(R.ev(code))
    grantees = []
    for i, l in enumerate(ev):
        m = re.match(r"^([A-Z][A-Z0-9_$#]+)\s{2,}\S", l)
        if m and not re.match(r"^(GRANTEE|USERNAME|OWNER|PRIVILEGE|ROLE|NAME|VALUE|TABLE_NAME)\s", l):
            grantees.append(m.group(1))
    biz = [g for g in dict.fromkeys(grantees) if not ORA_INTERNAL.match(g)]
    if biz:
        return interview(code, f"내부 계정 외 관리자성 권한 보유 계정 {len(biz)}개: 권한이 꼭 필요한지 확인 필요 - " + ", ".join(biz[:8]))
    if _no_rows(ev) or grantees:
        return V(code, GOOD, "관리자(SYSDBA 등) 권한이 Oracle 내부 계정에만 부여되어 있음")
    return interview(code, "관리자 권한 점검 결과를 증거에서 확인하지 못함")


@drule("oracle", "D-05")
def ora_d05(R, code):
    lim = _profile_limits(ev_lines(R.ev(code)))
    d = lim.get("DEFAULT")
    if not d or "PASSWORD_REUSE_TIME" not in d and "PASSWORD_REUSE_MAX" not in d:
        return interview(code, "PASSWORD_REUSE_TIME/PASSWORD_REUSE_MAX 설정을 증거에서 확인하지 못함")
    t, m = d.get("PASSWORD_REUSE_TIME", "UNLIMITED"), d.get("PASSWORD_REUSE_MAX", "UNLIMITED")
    if t == "UNLIMITED" and m == "UNLIMITED":
        return V(code, BAD, "DEFAULT 프로파일에 비밀번호 재사용 제한(PASSWORD_REUSE_TIME/MAX)이 설정되어 있지 않음")
    return V(code, GOOD, f"비밀번호 재사용 제한이 설정됨(PASSWORD_REUSE_TIME={t}, PASSWORD_REUSE_MAX={m})")


@drule("oracle", "D-06")
def ora_d06(R, code):
    users = _col_values(ev_lines(R.ev(code)), "USERNAME")
    if not users:
        return interview(code, "계정 목록을 증거에서 확인하지 못함")
    biz = [u for u in users if not ORA_INTERNAL.match(u)]
    return interview(code, f"사용자별 계정 분리 여부는 담당자 확인 필요(업무 계정 {len(biz)}개: 공용 계정이 없는지 확인)")


@drule("oracle", "D-07")
def ora_d07(R, code):
    owners = []
    for l in ev_lines(R.ev(code)):
        if re.search(r"grep", l):
            continue
        m = re.match(r"^\s*(\S+)\s+\d+\s+\d+\s+.*\b(ora_pmon_\w+|tnslsnr|oracle\w*)\b", l)
        if m:
            owners.append(m.group(1))
    if not owners:
        return interview(code, "DBMS 프로세스(ora_pmon/tnslsnr) 실행 계정을 증거에서 확인하지 못함")
    if "root" in owners:
        return V(code, BAD, "Oracle 프로세스가 root 계정으로 구동 중임")
    return V(code, GOOD, f"Oracle 프로세스가 root 가 아닌 전용 계정({', '.join(sorted(set(owners)))})으로 구동 중임")


@drule("oracle", "D-08")
def ora_d08(R, code):
    ev = ev_lines(R.ev(code))
    rows = []
    for l in ev:
        m = re.match(r"^([A-Z][A-Z0-9_$#]+)\s+((?:\d+[GC]\s*)+)\s*$", l.strip())
        if m:
            rows.append((m.group(1), m.group(2).split()))
    if not rows:
        return interview(code, "계정별 비밀번호 해시 버전(PASSWORD_VERSIONS)을 증거에서 확인하지 못함")
    weak = [u for u, v in rows if not any(x in ("12C", "18C", "19C", "23C") for x in v) and not ORA_INTERNAL.match(u)]
    if weak:
        return V(code, BAD, f"SHA-256 이상(12C 해시)이 아닌 10G/11G 해시를 쓰는 계정 {len(weak)}개: " + ", ".join(weak[:6]))
    return V(code, GOOD, "업무 계정이 모두 12C 이상(SHA-512 기반) 비밀번호 해시를 사용함")


@drule("oracle", "D-09")
def ora_d09(R, code):
    lims = {}
    for c in ("D-03", "D-09"):
        b = R.ev(c)
        if b is not None:
            for k, v in _profile_limits(ev_lines(b)).items():
                lims.setdefault(k, {}).update(v)
    d = lims.get("DEFAULT", {})
    v = d.get("FAILED_LOGIN_ATTEMPTS")
    if v is None:
        return interview(code, "FAILED_LOGIN_ATTEMPTS 설정을 증거에서 확인하지 못함")
    if v == "UNLIMITED":
        return V(code, BAD, "DEFAULT 프로파일의 FAILED_LOGIN_ATTEMPTS 가 UNLIMITED(로그인 실패 제한 없음)")
    return V(code, GOOD, f"DEFAULT 프로파일에 로그인 실패 횟수 제한(FAILED_LOGIN_ATTEMPTS={v})이 설정됨")


@drule("oracle", "D-11")
def ora_d11(R, code):
    ev = ev_lines(R.ev(code))
    rows = _rows(ev)
    biz = sorted({f[0].upper() for f in rows if f and not ORA_INTERNAL.match(f[0].upper())})
    if biz:
        return V(code, BAD, "DBA 외 업무 계정에 SYS 소유 시스템 테이블 접근 권한이 부여됨: " + ", ".join(biz[:6]))
    if _no_rows(ev) or rows:
        return V(code, GOOD, "시스템 테이블 접근 권한이 Oracle 내부 계정(DBA)에만 있음")
    return interview(code, "시스템 테이블 접근 권한 조회 결과를 증거에서 확인하지 못함")


@drule("oracle", "D-14")
def ora_d14(R, code):
    es = [e for e in (parse_ls(l) for l in ev_lines(R.ev(code))) if e and e["mode"][0] == "-"]
    if not es:
        return interview(code, "주요 파일(설정/패스워드 파일)의 권한 정보를 증거에서 확인하지 못함")
    bad = [f"{e['path']}({e['mode']})" for e in es if e["mode"][5] == "w" or e["mode"][8] == "w"]
    if bad:
        return V(code, BAD, "일반 사용자(그룹/기타)의 수정 권한이 있는 파일: " + ", ".join(bad[:5]))
    return V(code, GOOD, f"주요 파일 {len(es)}개에 일반 사용자의 수정 권한이 없음")


@drule("oracle", "D-15")
def ora_d15(R, code):
    ev = ev_lines(R.ev(code))
    adm = [(m.group(1), m.group(2).upper()) for l in ev for m in [re.match(r"^\s*ADMIN_RESTRICTIONS_(\w+)\s*=\s*(ON|OFF)", l, re.I)] if m]
    off = [n for n, v in adm if v == "OFF"]
    es = [e for e in (parse_ls(l) for l in ev) if e and e["mode"][0] == "-" and re.search(r"listener\.ora$", e["path"])]
    bad_perm = [f"{e['path']}({e['mode']})" for e in es if e["mode"][8] == "w"]
    if off or bad_perm:
        return V(code, BAD, "리스너 설정 미흡: " + "; ".join([f"ADMIN_RESTRICTIONS_{n}=OFF" for n in off] + bad_perm))
    if adm and es:
        return V(code, GOOD, "리스너 ADMIN_RESTRICTIONS=ON 이고 listener.ora 에 일반 사용자 쓰기 권한이 없음")
    return interview(code, "리스너의 ADMIN_RESTRICTIONS 설정 또는 listener.ora 권한을 증거에서 확인하지 못함")


@drule("oracle", "D-17")
def ora_d17(R, code):
    owners = _col_values(ev_lines(R.ev(code)), "OWNER")
    if not owners:
        return interview(code, "Audit Table(AUD$) 소유자를 증거에서 확인하지 못함")
    if all(o.upper() in ("SYS", "SYSTEM") for o in owners):
        return V(code, GOOD, "Audit Table 소유자가 관리자(SYS) 계정임")
    return V(code, BAD, "Audit Table 소유자가 관리자 계정이 아님: " + ", ".join(owners[:4]))


@drule("oracle", "D-18")
def ora_d18(R, code):
    ev = ev_lines(R.ev(code))
    if _no_rows(ev):
        return V(code, GOOD, "DBA/응용 계정에 PUBLIC Role 로 부여된 과도한 권한이 조회되지 않음(no rows selected)")
    rows = _rows(ev) or [l.strip() for l in ev if re.match(r"^[A-Z][A-Z0-9_$#]+\s", l.strip())]
    if rows:
        return V(code, BAD, f"PUBLIC Role 로 부여된 권한 {len(rows)}건이 조회됨")
    return interview(code, "PUBLIC Role 권한 조회 결과를 증거에서 확인하지 못함")


@drule("oracle", "D-19")
def ora_d19(R, code):
    ev = ev_lines(R.ev(code))
    vals = {}
    for n in ("os_roles", "remote_os_roles", "remote_os_authent"):
        v = _param(ev, n)
        if v is not None:
            vals[n] = v.upper()
    if not vals:
        return interview(code, "OS_ROLES/REMOTE_OS_ROLES/REMOTE_OS_AUTHENTICATION 값을 증거에서 확인하지 못함")
    on = [n for n, v in vals.items() if v == "TRUE"]
    if on:
        return V(code, BAD, "TRUE 로 설정된 항목: " + ", ".join(on))
    return V(code, GOOD, "OS_ROLES, REMOTE_OS_ROLES, REMOTE_OS_AUTHENTICATION 이 모두 FALSE 임(" + ", ".join(f"{k}={v}" for k, v in vals.items()) + ")")


@drule("oracle", "D-20")
def ora_d20(R, code):
    owners = _col_values(ev_lines(R.ev(code)), "OWNER")
    if not owners and _no_rows(ev_lines(R.ev(code))):
        return V(code, GOOD, "시스템/관리자 외 Object Owner 가 없음")
    if not owners:
        return interview(code, "Object Owner 목록을 증거에서 확인하지 못함")
    biz = [o for o in dict.fromkeys(owners) if not ORA_INTERNAL.match(o.upper())]
    if not biz:
        return V(code, GOOD, "Object Owner 가 SYS/SYSTEM 등 내부 관리자 계정으로 제한됨")
    return interview(code, f"업무 스키마가 Object Owner 로 존재({len(biz)}개): 인가된 소유자인지 확인 필요 - " + ", ".join(biz[:8]))


@drule("oracle", "D-21")
def ora_d21(R, code):
    ev = ev_lines(R.ev(code))
    users = sorted({m.group(1) for l in ev for m in [re.match(r"^([A-Z][A-Z0-9_$#]+):\S", l.strip())] if m})
    if not users and _no_rows(ev):
        return V(code, GOOD, "WITH GRANT OPTION 이 부여된 권한이 조회되지 않음")
    if not users:
        return interview(code, "GRANT OPTION 조회 결과를 증거에서 확인하지 못함")
    biz = [u for u in users if not ORA_INTERNAL.match(u)]
    if biz:
        return V(code, BAD, f"업무 계정에 WITH GRANT OPTION 이 직접 부여됨({len(biz)}개): " + ", ".join(biz[:6]))
    return V(code, GOOD, "WITH GRANT OPTION 이 Oracle 내부 계정에만 있음")


@drule("oracle", "D-22")
def ora_d22(R, code):
    ev = ev_lines(R.ev(code))
    v = _param(ev, "resource_limit")
    if v is None:
        vals = _col_values(ev, "VALUE")
        v = vals[0] if vals else None
    if v is None:
        return interview(code, "RESOURCE_LIMIT 값을 증거에서 확인하지 못함")
    if v.upper() == "TRUE":
        return V(code, GOOD, "RESOURCE_LIMIT = TRUE")
    return V(code, BAD, f"RESOURCE_LIMIT = {v}(자원 제한 기능이 꺼져 있음)")


@drule("oracle", "D-25")
def ora_d25(R, code):
    text = " ".join(ev_lines(R.ev(code)))
    m = re.search(r"\b(\d{1,2})\.(\d+)\.(\d+)\.(\d+)\.(\d+)\b", text) or re.search(r"Oracle Database (\d+)\w", text)
    if not m:
        return interview(code, "Oracle 버전을 증거에서 확인하지 못함")
    major = int(m.group(1))
    ver = m.group(0)
    if major <= 18 or major == 21:
        return V(code, BAD, f"Oracle {ver}: 벤더 지원(Premier/Extended)이 종료된 버전")
    return interview(code, f"Oracle {ver}: 최신 CPU(보안 패치) 적용 여부는 벤더 공지와 대조해 확인 필요")
