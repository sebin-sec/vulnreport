"""DBMS 판정 룰(D-01~D-26, KISA 2026 상세가이드의 판단 기준). 증거는 R.ev('D-xx') 의 쿼리/명령 출력이다.

룰은 DBMS 별로 등록한다: @drule("mysql", "D-01", ...). 증거가 없거나 증거만으로 확정할 수 없으면 인터뷰로 남긴다.
"""
import re

from .base import BAD, GOOD, NA, V, ev_lines, interview, parse_ls

DB_RULES = {}          # (dbms, code) -> fn(R, code)


def drule(dbms, *codes):
    def deco(fn):
        for c in codes:
            DB_RULES[(dbms, c)] = fn
        return fn
    return deco


# ----------------------------------------------------------------- 증거 읽기 도우미
def _tbl(lines):
    """표 파서(헤더 다음 행들이 데이터). 빈 줄이나 표 밖 줄을 만나면 표를 끝낸다."""
    res, hdr, rows = [], None, None
    for l in lines:
        s = l.strip()
        if re.match(r"^\+[-+]+\+$", s):
            continue
        if s.startswith("|") and s.endswith("|"):
            cells = [c.strip() for c in s.strip("|").split("|")]
            if hdr is None:
                hdr, rows = [c.lower() for c in cells], []
                res.append((hdr, rows))
            else:
                rows.append(cells)
        else:
            hdr = None
    return res


def _psql_tbl(lines):
    """psql 정렬 표('a | b' 다음 줄이 '---+---') -> [(헤더 소문자, 행들)]. '(N rows)' 나 빈 줄에서 끝난다."""
    res = []
    i, n = 0, len(lines)
    while i + 1 < n:
        h, sep = lines[i], lines[i + 1].strip()
        if "|" in h and re.fullmatch(r"-+(?:\+-+)+", sep) and not h.strip().startswith("|"):
            hdr = [c.strip().lower() for c in h.split("|")]
            rows = []
            j = i + 2
            while j < n and "|" in lines[j] and not re.match(r"^\(\d+ rows?\)", lines[j].strip()):
                rows.append([c.strip() for c in lines[j].split("|")])
                j += 1
            res.append((hdr, rows))
            i = j
        elif re.fullmatch(r"-+", sep) and "|" not in h and h.strip() and i + 2 < n and not re.match(r"^\(\d+ rows?\)", h.strip())                 and not re.match(r"^\s*(-|=)", h):
            # 열이 하나인 psql 표: '헤더' / '----' / '값' ...
            rows = []
            j = i + 2
            while j < n and lines[j].strip() and not re.match(r"^\(\d+ rows?\)", lines[j].strip()):
                rows.append([lines[j].strip()])
                j += 1
            res.append(([h.strip().lower()], rows))
            i = j
        else:
            i += 1
    return res


def records(lines):
    """모든 표(mysql '|' 표, psql 정렬 표)의 행을 {헤더: 값} 딕셔너리 리스트로."""
    out = []
    for hdr, rows in _tbl(lines) + _psql_tbl(lines):
        for r in rows:
            if len(r) == len(hdr):
                out.append(dict(zip(hdr, r)))
    return out


def kv_vars(lines):
    """'Variable_name | Value' 표 -> {변수명 소문자: 값}"""
    out = {}
    for r in records(lines):
        if "variable_name" in r:
            out[r["variable_name"].lower()] = r.get("value", "")
    return out


def has_na(lines):
    return any(re.search(r"해당\s*(사항\s*)?없음|not\s+applicable|\bN/A\b", l, re.I) for l in lines)


MYSQL_INTERNAL = {"mysql.infoschema", "mysql.session", "mysql.sys", "mariadb.sys"}


def _accts(lines):
    """(user, host) 쌍들(표에서)."""
    out = []
    for r in records(lines):
        if "user" in r:
            out.append((r["user"], r.get("host", "")))
    return out


def _fmt_accts(pairs, n=6):
    return ", ".join(f"'{u}'@'{h}'" for u, h in pairs[:n]) + (f" 외 {len(pairs) - n}개" if len(pairs) > n else "")


# ----------------------------------------------------------------- MySQL / MariaDB
@drule("mysql", "D-01")
def my_d01(R, code):
    rows = [r for r in records(ev_lines(R.ev(code))) if r.get("user", "").lower() == "root"]
    if not rows:
        return interview(code, "root 계정의 인증 정보 조회 결과를 증거에서 확인하지 못함")
    col = next((k for k in ("authentication_string", "password") if k in rows[0]), None)
    if col is None:
        return interview(code, "root 계정의 비밀번호 컬럼을 증거에서 확인하지 못함")
    empty = [r for r in rows if not r[col].strip()]
    if empty:
        return V(code, BAD, "root 계정에 비밀번호가 설정되어 있지 않음(초기 상태): " + ", ".join(f"'root'@'{r.get('host', '')}'" for r in empty[:4]))
    return V(code, GOOD, f"root 계정 비밀번호가 설정되어 있음({len(rows)}개 host)")


@drule("mysql", "D-02")
def my_d02(R, code):
    ev = ev_lines(R.ev(code))
    pairs = _accts(ev)
    if not pairs and not re.search(r"존재하지\s*않음|쿼리\s*결과\s*없음", " ".join(ev)):
        return interview(code, "계정 목록 조회 결과를 증거에서 확인하지 못함")
    anon = [(u, h) for u, h in pairs if u == ""]
    if anon:
        return V(code, BAD, "익명(Anonymous) 계정이 존재함: " + _fmt_accts(anon))
    extra = [(u, h) for u, h in pairs if u.lower() not in MYSQL_INTERNAL and u.lower() != "root"]
    if extra:
        return interview(code, f"root·시스템 계정 외 계정 {len(extra)}개: 불필요한 계정(테스트/퇴직자 등)인지 확인 필요 - " + _fmt_accts(extra))
    return V(code, GOOD, "root와 DBMS 내부(시스템) 계정 외에 계정이 없음")


_PW_THRESH = {"length": 8, "mixed_case_count": 1, "number_count": 1, "special_char_count": 1}


@drule("mysql", "D-03")
def my_d03(R, code):
    ev = ev_lines(R.ev(code))
    var = kv_vars(ev)
    vp = {k.split("validate_password", 1)[1].lstrip("._"): v for k, v in var.items() if "validate_password" in k}
    if not vp:
        if any(re.search(r"Plugin\s*미사용", l) for l in ev) or var:
            return V(code, BAD, "비밀번호 복잡도 검증(validate_password 플러그인/컴포넌트)이 적용되어 있지 않음")
        return interview(code, "비밀번호 검증 설정을 증거에서 확인하지 못함")
    weak = []
    for k, need in _PW_THRESH.items():
        v = vp.get(k)
        if v is None or not str(v).isdigit() or int(v) < need:
            weak.append(f"validate_password.{k}={v if v is not None else '없음'}({need} 이상 필요)")
    pol = (vp.get("policy") or "").upper()
    if pol not in ("MEDIUM", "STRONG", "1", "2"):
        weak.append(f"validate_password.policy={vp.get('policy', '없음')}(MEDIUM 이상 필요)")
    if weak:
        return V(code, BAD, "비밀번호 복잡도 설정 미흡: " + "; ".join(weak))
    return interview(code, "비밀번호 복잡도 설정은 기준을 충족함: 사용 기간(만료 주기)은 기관 정책과 대조 필요")


@drule("mysql", "D-04")
def my_d04(R, code):
    ev = ev_lines(R.ev(code))
    priv = [r for r in records(ev) if "select_priv" in r and "user" in r]
    if priv:
        extra = [r for r in priv if r["user"].lower() not in MYSQL_INTERNAL and r["user"].lower() != "root"
                 and any(r.get(k, "N").upper() == "Y" for k in ("select_priv", "insert_priv", "delete_priv", "super_priv"))]
        if extra:
            return interview(code, f"root·시스템 계정 외 전역 SELECT/INSERT/DELETE 권한 보유 계정 {len(extra)}개: 필요한 권한인지 확인 필요 - "
                             + ", ".join(f"'{r['user']}'@'{r.get('host', '')}'" for r in extra[:6]))
        return V(code, GOOD, "전역 관리 성격 권한(SELECT/INSERT/DELETE 등)이 root 와 DBMS 내부 계정에만 부여되어 있음")
    g = [r.get("grantee", "") for r in records(ev) if "grantee" in r]
    if not g and not re.search(r"존재하지\s*않|결과\s*없음", " ".join(ev)):
        return interview(code, "관리자 권한 보유 계정 조회 결과를 증거에서 확인하지 못함")
    extra = [x for x in g if not re.match(r"^'(root|mysql\.session|mysql\.sys|mysql\.infoschema|mariadb\.sys)'@", x)]
    if extra:
        return interview(code, f"root·시스템 계정 외 관리자 권한(SUPER 등) 보유 계정 {len(extra)}개: 권한이 꼭 필요한지 확인 필요 - " + ", ".join(extra[:6]))
    return V(code, GOOD, "관리자 권한이 root와 DBMS 내부 계정에만 부여되어 있음")


@drule("mysql", "D-06")
def my_d06(R, code):
    pairs = _accts(ev_lines(R.ev(code)))
    if not pairs:
        return interview(code, "계정 목록을 증거에서 확인하지 못함")
    user = [(u, h) for u, h in pairs if u.lower() not in MYSQL_INTERNAL]
    return interview(code, f"사용자별 계정 사용 여부는 담당자 확인 필요(관리 계정 외 계정 {len([x for x in user if x[0].lower() != 'root'])}개: 공용 계정이 없는지 확인)")


@drule("mysql", "D-07")
def my_d07(R, code):
    ev = ev_lines(R.ev(code))
    procs = [l for l in ev if re.search(r"\b(mysqld|mariadbd|mysqld_safe)\b", l) and not re.search(r"\bgrep\b", l)]
    users = []
    for l in procs:
        m = re.match(r"^\s*(\S+)\s+\d+\s+\d+\s", l)
        if m:
            users.append(m.group(1))
    if not users:
        return interview(code, "DBMS 프로세스(mysqld) 실행 계정을 증거에서 확인하지 못함")
    if any(u == "root" for u in users):
        return V(code, BAD, "DBMS(mysqld)가 root 계정으로 구동 중임")
    return V(code, GOOD, f"DBMS(mysqld)가 root 가 아닌 별도 계정({', '.join(sorted(set(users)))})으로 구동 중임")


_WEAK_PLUGINS = {"mysql_native_password", "mysql_old_password", "old_passwords"}
_STRONG_PLUGINS = {"caching_sha2_password", "sha256_password", "ed25519", "parsec"}


@drule("mysql", "D-08")
def my_d08(R, code):
    rows = [r for r in records(ev_lines(R.ev(code))) if "plugin" in r and "user" in r]
    if not rows:
        return interview(code, "계정별 인증 플러그인(암호화 알고리즘) 조회 결과를 증거에서 확인하지 못함")
    seen = {}
    for r in rows:
        seen[(r["user"], r.get("host", ""))] = r["plugin"].lower()
    weak = [f"'{u}'@'{h}'({p})" for (u, h), p in seen.items() if p in _WEAK_PLUGINS and u.lower() not in MYSQL_INTERNAL]
    if weak:
        return V(code, BAD, "SHA-256 미만(SHA-1 기반 mysql_native_password 등) 인증 방식을 쓰는 계정: " + ", ".join(weak[:6]))
    return V(code, GOOD, "모든 계정이 SHA-256 이상 인증 플러그인(" + ", ".join(sorted(set(seen.values()))) + ")을 사용함")


@drule("mysql", "D-10")
def my_d10(R, code):
    pairs = _accts(ev_lines(R.ev(code)))
    if not pairs:
        return interview(code, "계정별 접속 허용 host 조회 결과를 증거에서 확인하지 못함")
    anyhost = [(u, h) for u, h in pairs if h in ("%", "") or "%" in h or h == "0.0.0.0"]
    if anyhost:
        return V(code, BAD, "모든(또는 광범위한) IP에서 접속 가능한 계정: " + _fmt_accts(anyhost))
    return V(code, GOOD, "모든 계정이 지정된 host(localhost 또는 특정 IP)에서만 접속 가능하도록 제한됨")


@drule("mysql", "D-11")
def my_d11(R, code):
    ev = ev_lines(R.ev(code))
    rows = [r for r in records(ev) if "user" in r and r["user"].lower() not in MYSQL_INTERNAL and r["user"].lower() != "root"]
    if rows:
        return BAD_PRIV(code, rows)
    # 표 없이 '존재하지 않음' 같은 문구뿐이면 조회 결과의 근거가 증거에 없다
    return interview(code, "시스템 테이블(mysql.*)에 대한 일반 계정 SELECT 권한 조회 결과(표)가 증거에 없고 문구뿐이라 확정할 수 없음: 권한 조회 필요")


def BAD_PRIV(code, rows):
    who = ", ".join(f"'{r.get('user', '')}'@'{r.get('host', '')}'" for r in rows[:6])
    return V(code, BAD, f"DBA 외 계정에 시스템 테이블(mysql.*) SELECT 권한이 부여됨: {who}")


@drule("mysql", "D-14")
def my_d14(R, code):
    ev = ev_lines(R.ev(code))
    es = [e for e in (parse_ls(l) for l in ev) if e]
    if not es:
        from .db_acl import acl_findings
        acl = acl_findings(ev)
        if acl is not None:
            bad, files = acl
            if bad:
                return V(code, BAD, "일반 사용자 그룹(Everyone/Users 등)에 수정 이상 권한이 있는 파일: " + "; ".join(bad[:4]))
            return V(code, GOOD, f"주요 파일 {files}개에 일반 사용자의 수정 권한이 없음(Everyone/Users 는 읽기 이하)")
        return interview(code, "주요 설정 파일의 권한 정보를 증거에서 확인하지 못함")
    bad = [f"{e['path']}({e['mode']}, {e['owner']})" for e in es if e["mode"][5] == "w" or e["mode"][8] == "w"]
    if bad:
        return V(code, BAD, "일반 사용자(그룹/기타)의 수정 권한이 있는 설정 파일: " + ", ".join(bad[:5]))
    return V(code, GOOD, f"주요 설정 파일 {len(es)}개에 일반 사용자의 수정 권한이 없음")


@drule("mysql", "D-21")
def my_d21(R, code):
    rows = [r for r in records(ev_lines(R.ev(code))) if "grant_priv" in r]
    if not rows:
        return interview(code, "GRANT OPTION(grant_priv) 조회 결과를 증거에서 확인하지 못함")
    extra = [r["user"] for r in rows if r["grant_priv"].upper() == "Y" and r["user"].lower() not in MYSQL_INTERNAL and r["user"].lower() != "root"]
    if extra:
        return V(code, BAD, "root 외 계정에 GRANT OPTION 이 부여됨: " + ", ".join(extra[:6]))
    return V(code, GOOD, "GRANT OPTION 이 root(관리자) 외 계정에는 부여되지 않음")


_EOL = (("5.", "MySQL 5.x 는 벤더 지원이 종료됨"),)


@drule("mysql", "D-25")
def my_d25(R, code):
    ev = ev_lines(R.ev(code))
    m = next((re.search(r"\b(\d+)\.(\d+)\.(\d+)(?:-([\w.]+))?", l) for l in ev if re.search(r"\b\d+\.\d+\.\d+", l)), None)
    ver = m.group(0) if m else None
    if not ver:
        return interview(code, "DBMS 버전을 증거에서 확인하지 못함")
    major, minor = int(m.group(1)), int(m.group(2))
    if "mariadb" in " ".join(ev).lower() and (major, minor) < (10, 6):
        return V(code, BAD, f"버전 {ver}: 벤더 지원이 종료된 MariaDB 버전")
    if major == 5:
        return V(code, BAD, f"버전 {ver}: 벤더 지원이 종료된 MySQL 5.x 버전(보안 패치가 더 이상 제공되지 않음)")
    return interview(code, f"버전 {ver}: 최신 보안 패치 적용 여부는 벤더 공지와 대조해 확인 필요(오프라인 판정 불가)")


@drule("mysql", "D-26")
def my_d26(R, code):
    ev = ev_lines(R.ev(code))
    var = kv_vars(ev)
    audit = any(re.search(r"audit", " ".join(r), re.I) and re.search(r"\bACTIVE\b", " ".join(r)) for r in
                ([c.strip() for c in l.strip().strip("|").split("|")] for l in ev if l.strip().startswith("|")))
    if audit:
        return V(code, GOOD, "감사(audit) 플러그인이 활성화되어 있음")
    if var.get("general_log", "").upper() == "ON":
        return V(code, GOOD, "general_log 가 ON 으로 설정되어 접속/쿼리가 기록됨")
    if var:
        return interview(code, "audit 플러그인과 general_log 가 모두 꺼져 있음: 별도 감사 솔루션/정책 사용 여부 확인 필요")
    return interview(code, "감사 로그 설정을 증거에서 확인하지 못함")

