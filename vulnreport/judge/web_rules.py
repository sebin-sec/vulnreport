"""웹 서비스(WEB-01~WEB-26) 판정 룰. 기준은 KISA 2026 가이드의 판단 기준.

결과 파일이 증거 줄에 함께 적는 판정 표식([OK], [양호], [!] 위험 등)과 '진단 결과'는 사용하지 않고,
설정 줄·값·파일 권한·프로세스 정보 같은 원문 증거로 판단한다. 원문 증거가 없으면 인터뷰.
"""
import re

from .base import BAD, GOOD, INTERVIEW, NA, V, interview

WEB_RULES = {}       # (제품 또는 None, 코드) -> fn(R, code, block)


def web_rule(product, *codes):
    def deco(fn):
        for c in codes:
            WEB_RULES[(product, c)] = fn
        return fn
    return deco


def _lines(b):
    """블록 전체 증거 줄(결과 파일에 적힌 모양 그대로: 소제목 줄 원문 포함)."""
    return _text(b).split("\n")


def _text(b):
    return getattr(b, "original_text", None) or b.evidence_text


def _cfg_values(b, key):
    """'설정: KEY = value' 형태의 설정 줄에서 주석이 아닌 줄의 값 목록."""
    vals = []
    for l in _lines(b):
        m = re.match(r"^\s*\*?\s*(?:설정내용|설정)\s*:\s*(.*)$", l)
        src = m.group(1) if m else l
        s = src.strip()
        if s.startswith("#"):
            continue
        mm = re.match(rf"^{key}\s*=\s*\"?([^\",\s]*(?:\s*,\s*[^\",\s]+)*)\"?", s, re.I)
        if mm:
            vals.append(mm.group(1).strip())
    return vals


def _perm_others(mode):
    """ls -l 형식 권한 문자열(-rw-r--r--)의 others 권한 비트(0~7)."""
    t = mode[1:10] if len(mode) >= 10 else ""
    if len(t) < 9:
        return None
    return (4 if t[6] == "r" else 0) + (2 if t[7] == "w" else 0) + (1 if t[8] in "xtT" else 0)


def _mode_octal(mode):
    """ls -l 권한 문자열(-rw-r-----)을 8진 정수로(setuid/sticky 비트는 무시)."""
    v = 0
    for i, c in enumerate(mode[1:10]):
        if c in "rwx" or (c in "sStT" and i % 3 == 2 and c in "st"):
            v |= 1 << (8 - i)
    return v


def _ls_entries(b):
    out = []
    for l in _lines(b):
        m = re.match(r"^\s*([-dl][-rwxsStT]{9})\.?\s+\d+\s+(\S+)\s+(\S+)\s+\d+\s+\S+\s+\d+\s+\S+\s+(\S.*)$", l)
        if m and m.group(1)[0] != "l" and m.group(4).strip() not in (".", ".."):
            out.append((m.group(1), m.group(2), m.group(3), m.group(4).strip()))
            continue
        m = re.match(r"^\s*([-dl][-rwxsStT]{9})\.?\s+[0-7]{3,4}\s+(\S+)\s+(\S+)\s+(/\S.*)$", l)      # 'rw-r--r-- 644 소유자 그룹 경로' 형식
        if m and m.group(1)[0] != "l":
            out.append((m.group(1), m.group(2), m.group(3), m.group(4).strip()))
    return out


# ------------------------------------------------------------------ 공통 룰(제품 무관)
@web_rule(None, "WEB-25")
def web25(R, code, b):
    t = _text(b)
    m = re.search(r"(WebtoB|JEUS|Apache|nginx|Tomcat|IIS|Server version)[^\n]*?(\d+\.\d+[\w.\- ]*)", t, re.I)
    if not m and not re.search(r"\d+\.\d+", t):
        return interview(code, "제품 버전을 증거에서 확인하지 못함", b.block_id)
    ver = (m.group(0) if m else re.search(r"[^\n]*\d+\.\d+[^\n]*", t).group(0)).strip()
    return interview(code, f"버전 {ver[:80]}: 최신 보안 패치 적용 여부와 패치 관리 정책은 벤더 공지와 대조해 확인 필요", b.block_id)


# ------------------------------------------------------------------ WebtoB
@web_rule("webtob", "WEB-04")
def wt04(R, code, b):
    opts = _cfg_values(b, "Options")
    if any(re.search(r"(?<![-\w])Indexes", o, re.I) for o in opts):
        return V(code, BAD, "Options 에 Indexes 가 설정되어 디렉터리 리스팅이 활성화됨", b.block_id)
    return V(code, GOOD, "디렉터리 리스팅(Options Indexes) 설정이 없음", b.block_id)


@web_rule("webtob", "WEB-05")
def wt05(R, code, b):
    t = _text(b)
    if re.search(r"(Svrtype\s*=\s*CGI).*발견되지\s*않", t, re.I | re.S) or re.search(r"CGI[^\n]*발견되지\s*않았습니다", t):
        return V(code, GOOD, "CGI 서비스(SvrType=CGI) 설정이 없음(미사용)", b.block_id)
    uri = re.findall(r"Uri\s*=\s*\"([^\"]*)\"", t, re.I)
    if uri and any(u.strip() == "/" for u in uri):
        return V(code, BAD, "CGI 가 전체 경로(Uri=\"/\")에서 실행 가능하게 설정됨", b.block_id)
    if uri:
        return V(code, GOOD, f"CGI 실행 경로가 특정 디렉터리로 제한됨({', '.join(uri[:3])})", b.block_id)
    return interview(code, "CGI 사용 여부/실행 가능 경로를 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-06")
def wt06(R, code, b):
    t = _text(b)
    m = re.search(r"UpperDirRestrict\s*=\s*\"?([YyNn])", t)
    if m:
        return V(code, GOOD if m.group(1).upper() == "Y" else BAD, f"UpperDirRestrict = {m.group(1).upper()}" + (" (상위 디렉터리 접근 차단)" if m.group(1).upper() == "Y" else " (상위 디렉터리 접근 가능)"), b.block_id)
    if re.search(r"UpperDirRestrict[^\n]*발견되지\s*않", t):
        return V(code, BAD, "UpperDirRestrict 설정이 없어 상위 디렉터리 접근 제한이 적용되지 않음(기본값 N)", b.block_id)
    return interview(code, "UpperDirRestrict 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule(None, "WEB-07")
def web07(R, code, b):
    t = _text(b)
    if re.search(r"특이사항\s*없음|발견되지\s*않았습니다|미발견", t):
        return V(code, GOOD, "기본 생성되는 불필요한 파일/디렉터리가 발견되지 않음", b.block_id)
    found = [l.strip(" -*") for l in _lines(b) if re.search(r"(존재함|존재:|발견:|확인됨:)", l) and "/" in l]
    if not found and any(re.search(r"없음\s*:", l) for l in _lines(b)):
        return V(code, GOOD, "기본 생성되는 불필요한 파일/디렉터리가 없음", b.block_id)
    if found:
        return V(code, BAD, f"불필요한 파일/디렉터리 존재: {', '.join(found[:3])}", b.block_id)
    return interview(code, "불필요한 파일/디렉터리 점검 내역을 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-08")
def wt08(R, code, b):
    vals = _cfg_values(b, "LimitRequestBody")
    nums = [int(v) for v in vals if v.isdigit()]
    if not nums:
        return V(code, BAD, "LimitRequestBody 설정이 없어 업로드/다운로드 용량 제한이 없음", b.block_id) if re.search(r"발견되지\s*않", _text(b)) \
            else interview(code, "LimitRequestBody 설정을 증거에서 확인하지 못함", b.block_id)
    if min(nums) == 0:
        return V(code, BAD, "LimitRequestBody = 0(용량 제한 없음)", b.block_id)
    return V(code, GOOD, f"LimitRequestBody = {min(nums)}(용량 제한 설정)", b.block_id)


@web_rule(None, "WEB-09")
def web09(R, code, b):
    t = _text(b)
    users = re.findall(r"(?:실행\s*계정|User|Running user)\s*[:=]\s*(\S+)", t, re.I)
    if not users:
        return interview(code, "웹 프로세스 실행 계정을 증거에서 확인하지 못함", b.block_id)
    if any(u.lower() in ("root", "administrator", "system", "nt authority\\system") for u in users):
        return V(code, BAD, f"웹 프로세스가 관리자 권한 계정({', '.join(sorted(set(users)))})으로 구동됨", b.block_id)
    sh = re.search(r"할당\s*쉘\s*:\s*(\S+)", t)
    note = f" (계정 쉘 {sh.group(1)}: 서비스 계정은 /sbin/nologin 권고)" if sh and not re.search(r"nologin|false", sh.group(1)) else ""
    return V(code, GOOD, f"웹 프로세스가 관리자가 아닌 별도 계정({', '.join(sorted(set(users)))})으로 구동됨" + note, b.block_id)


@web_rule("webtob", "WEB-10")
def wt10(R, code, b):
    t = _text(b)
    if re.search(r"REVERSE_PROXY|ReverseProxy", t):
        return interview(code, "Reverse Proxy 설정이 있음: 업무상 필요한 프록시인지 확인 필요", b.block_id)
    if re.search(r"발견되지\s*않", t):
        return V(code, GOOD, "프록시 관련 설정이 없음", b.block_id)
    return interview(code, "프록시 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-11")
def wt11(R, code, b):
    paths = re.findall(r"^\s*\*\s*경로:\s*(\S+)", _text(b), re.M)
    if not paths:
        paths = [p for v in _cfg_values(b, "DOCROOT") for p in [v]]
    if not paths:
        return interview(code, "DocRoot 경로를 증거에서 확인하지 못함", b.block_id)
    dflt = [p for p in paths if re.search(r"/(webtob/)?docs/?$|/htdocs/?$|/html/?$", p) or p.rstrip("/") in ("/var/www", "/var/www/html")]
    if dflt:
        return V(code, BAD, f"DocRoot 가 기본 경로({dflt[0]})를 사용함", b.block_id)
    return V(code, GOOD, f"DocRoot 가 기본 경로가 아닌 별도 경로({', '.join(sorted(set(paths))[:3])})로 설정됨", b.block_id)


@web_rule("webtob", "WEB-12", "WEB-17")
def wt12(R, code, b):
    t = _text(b)
    if re.search(r"\*ALIAS", t):
        return interview(code, "ALIAS(별칭/가상 디렉터리) 설정이 있음: 연결된 실제 경로의 필요성 확인 필요", b.block_id)
    if re.search(r"발견되지\s*않", t):
        return V(code, GOOD, "ALIAS 설정이 없음", b.block_id)
    return interview(code, "ALIAS 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule(None, "WEB-14")
def web14(R, code, b):
    es = _ls_entries(b)
    if not es:
        return interview(code, "주요 설정 파일/디렉터리의 권한 정보를 증거에서 확인하지 못함", b.block_id)
    bad = [f"{p}({m})" for m, o, g, p in es if (_perm_others(m) or 0) > 0 or (m[5] == "w" and g not in ("root",) and False)]
    if bad:
        return V(code, BAD, f"일반 사용자(others)에게 권한이 부여된 설정 파일/디렉터리: {', '.join(bad[:3])}", b.block_id)
    return V(code, GOOD, f"주요 설정 파일/디렉터리 {len(es)}개에 일반 사용자(others) 권한이 없음", b.block_id)


@web_rule("webtob", "WEB-16")
def wt16(R, code, b):
    t = _text(b)
    tok = re.search(r"ServerTokens\s*=\s*\"([^\"]*)\"", t)
    sig = re.search(r"ServerSignature\s*=\s*\"?(\w+)", t)
    probs = []
    if not tok:
        probs.append("ServerTokens 미설정")
    elif not re.fullmatch(r"(Prod|ProductOnly)", tok.group(1).strip(), re.I):
        probs.append(f"ServerTokens = {tok.group(1)}")
    if not sig:
        probs.append("ServerSignature 미설정(기본 On)")
    elif sig.group(1).lower() != "off":
        probs.append(f"ServerSignature = {sig.group(1)}")
    if probs:
        return V(code, BAD, "HTTP 응답 헤더에 서버 정보가 노출될 수 있음: " + ", ".join(probs), b.block_id)
    return V(code, GOOD, "ServerTokens = Prod, ServerSignature = Off", b.block_id)


@web_rule("webtob", "WEB-18")
def wt18(R, code, b):
    meths = _cfg_values(b, "METHOD")
    risky = set()
    for m in meths:
        for tok in re.split(r"\s*,\s*", m):
            t = tok.strip().upper()
            if t in ("PUT", "DELETE", "MKCOL", "COPY", "MOVE", "PROPFIND", "PROPPATCH", "LOCK", "UNLOCK"):
                risky.add(t)
    if risky:
        return V(code, BAD, f"WebDAV/쓰기 계열 메소드가 허용됨: {', '.join(sorted(risky))}", b.block_id)
    if meths:
        return V(code, GOOD, f"허용 메소드에 WebDAV 계열이 없음({meths[0][:50]})", b.block_id)
    return interview(code, "허용 메소드(METHOD) 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-19")
def wt19(R, code, b):
    t = _text(b)
    if re.search(r"SvrType\s*=\s*\"?SSI", t, re.I) and not re.search(r"발견되지\s*않", t):
        return V(code, BAD, "SvrType=SSI 로 SSI 가 활성화됨", b.block_id)
    if re.search(r"SvrType=SSI[^\n]*발견되지\s*않|SSI[^\n]*발견되지\s*않", t, re.I):
        return V(code, GOOD, "SSI(SvrType=SSI) 설정이 없음", b.block_id)
    return interview(code, "SSI 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-20")
def wt20(R, code, b):
    t = _text(b)
    if re.search(r"SSLFLAG\s*=\s*Y", t, re.I):
        return V(code, GOOD, "SSL(SSLFLAG=Y)이 활성화되어 있음", b.block_id)
    if re.search(r"SSLFLAG[^\n]*발견되지\s*않", t):
        return V(code, BAD, "SSL(SSLFLAG=Y) 설정이 없음", b.block_id)
    return interview(code, "SSL/TLS 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-21")
def wt21(R, code, b):
    t = _text(b)
    rules = [l.strip() for l in _lines(b) if re.match(r"^\s*RewriteRule\b", l) and "https://" in l.lower()]
    if rules:
        return V(code, GOOD, "HTTP 요청을 HTTPS 로 리디렉션하는 Rewrite 규칙이 있음", b.block_id)
    if re.search(r"URLRewrite", t):
        return V(code, BAD, "URLRewrite 는 사용하나 HTTPS 로 리디렉션하는 규칙이 없음(주석 처리된 규칙만 있음)", b.block_id) \
            if re.search(r"Rewrite", t) else interview(code, "Rewrite 규칙을 증거에서 확인하지 못함", b.block_id)
    return interview(code, "HTTP→HTTPS 리디렉션 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-22")
def wt22(R, code, b):
    t = _text(b)
    m = re.search(r"ERRORDOCUMENT\s*=\s*\"([^\"]+)\"", t)
    if m:
        return V(code, GOOD, f"에러 페이지(ERRORDOCUMENT {m.group(1)[:40]})가 지정됨", b.block_id)
    if re.search(r"ERRORDOCUMENT[^\n]*발견되지\s*않", t):
        return V(code, BAD, "에러 페이지(ERRORDOCUMENT)가 지정되지 않음", b.block_id)
    return interview(code, "에러 페이지 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("webtob", "WEB-24")
def wt24(R, code, b):
    t = _text(b)
    if re.search(r"업로드[^\n]*발견되지\s*않", t):
        return V(code, GOOD, "설정 파일에 업로드 전용 경로가 지정되어 있지 않음(웹 루트와 분리된 업로드 경로 없음)", b.block_id)
    return interview(code, "업로드 경로와 권한을 증거에서 확인하지 못함: 확인 필요", b.block_id)


def _perm_tokens(b):
    """'[폴더] /path (권한: 750)' / '- name (권한: 640)' 형식에서 (이름, 8진 권한) 목록."""
    out = []
    for l in _lines(b):
        m = re.search(r"(\S+)\s*\(권한:\s*([0-7]{3,4})\)", l)
        if m:
            out.append((m.group(1), m.group(2)[-3:]))
    return out


@web_rule(None, "WEB-26")
def web26(R, code, b):
    ents = _perm_tokens(b)
    ls = _ls_entries(b)
    if not ents and not ls:
        return interview(code, "로그 디렉터리/파일 권한 정보를 증거에서 확인하지 못함", b.block_id)
    bad = [f"{n}({p})" for n, p in ents if int(p[2]) != 0] + [f"{p}({m})" for m, o, g, p in ls if (_perm_others(m) or 0) > 0]
    if bad:
        return V(code, BAD, f"일반 사용자(others)에게 접근 권한이 있는 로그 디렉터리/파일: {', '.join(bad[:3])}", b.block_id)
    return V(code, GOOD, f"로그 디렉터리/파일 {len(ents) + len(ls)}개에 일반 사용자(others) 권한이 없음", b.block_id)


# ------------------------------------------------------------------ JEUS
@web_rule("jeus", "WEB-16")
def js16(R, code, b):
    t = _text(b)
    if re.search(r"jeus\.servlet\.response\.header\.serverInfo\s*=\s*false", t, re.I):
        return V(code, GOOD, "JEUS 응답 헤더 서버 정보 노출 제한(serverInfo=false) 설정됨", b.block_id)
    if re.search(r"serverInfo\s*=\s*true", t, re.I):
        return V(code, BAD, "JEUS 응답 헤더에 서버 정보를 노출하도록 설정됨(serverInfo=true)", b.block_id)
    return interview(code, "헤더 정보 노출 제한 설정(serverInfo)을 증거에서 확인하지 못함", b.block_id)


@web_rule("jeus", "WEB-11")
def js11(R, code, b):
    paths = re.findall(r"^\s*\*\s*경로:\s*(\S+)", _text(b), re.M)
    if not paths:
        return interview(code, "웹 서버 경로(Docroot)를 증거에서 확인하지 못함", b.block_id)
    dflt = [p for p in paths if re.search(r"/(jeus/)?(webserver/)?docs/?$", p)]
    if dflt:
        return V(code, BAD, f"웹 서버 경로가 기본 경로({dflt[0]})임", b.block_id)
    return V(code, GOOD, f"웹 서버 경로가 기본 경로가 아님({paths[0]})", b.block_id)
