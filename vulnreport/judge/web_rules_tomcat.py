"""Tomcat 웹 서비스 판정 룰. 설정 파일 원문 줄, 파일 권한(ls -l), 프로세스 정보로 판단한다.
결과 파일의 PASS/FAIL 표식과 권고 문구(※)는 사용하지 않는다."""
import re

from .base import BAD, GOOD, V, interview
from .web_rules import _lines, _ls_entries, _mode_octal, _perm_others, _text, web_rule


def _body(b):
    """권고(※)·판정 표식·안내 줄을 뺀 증거 줄."""
    out = []
    for l in _lines(b):
        s = l.strip()
        if not s or s.startswith(("※", "-- ", "RESULT:", "최종 점검 결과")) or re.search(r"\b(PASS|FAILED?)\b\s*$", s):
            continue
        out.append(l.rstrip())
    return out


def _joined(b):
    return "\n".join(_body(b))


@web_rule("tomcat", "WEB-01", "WEB-02")
def tc01(R, code, b):
    t = _joined(b)
    users = re.findall(r"<user\s+[^>]*username=\"([^\"]*)\"[^>]*?(?:password=\"([^\"]*)\")?", t)
    if not users:
        return interview(code, "tomcat-users.xml 의 관리자 계정 정의를 증거에서 확인하지 못함(파일 경로만 있음): 관리자 콘솔 계정 확인 필요", b.block_id)
    if code == "WEB-01":
        dflt = [u for u, _ in users if u.lower() in ("admin", "tomcat", "manager", "root", "role1", "both", "administrator")]
        if dflt:
            return V(code, BAD, f"기본 계정명({', '.join(dflt[:4])})을 사용함", b.block_id)
        return V(code, GOOD, f"기본 계정명이 아닌 계정만 정의됨({', '.join(u for u, _ in users[:3])})", b.block_id)
    plain = [u for u, p in users if p and not re.match(r"^\{?[A-Za-z0-9-]+\}?[0-9a-fA-F$]{16,}", p)]
    if plain:
        return V(code, BAD, f"관리자 비밀번호가 평문으로 저장됨({', '.join(plain[:3])})", b.block_id)
    return V(code, GOOD, "관리자 비밀번호가 암호화(다이제스트)되어 저장됨", b.block_id)


@web_rule("tomcat", "WEB-03")
def tc03(R, code, b):
    es = [e for e in _ls_entries(b) if "tomcat-users" in e[3] or re.search(r"users", e[3])]
    ls = _ls_entries(b) or []
    es = es or ls
    if not es:
        return interview(code, "비밀번호 파일(tomcat-users.xml)의 권한을 증거에서 확인하지 못함", b.block_id)
    bad = [f"{p}({m})" for m, o, g, p in es if _mode_octal(m) > 0o600]
    if bad:
        return V(code, BAD, f"비밀번호 파일 권한이 600 을 초과함: {', '.join(bad[:2])}", b.block_id)
    return V(code, GOOD, "비밀번호 파일 권한이 600 이하", b.block_id)


@web_rule("tomcat", "WEB-04")
def tc04(R, code, b):
    t = _joined(b)
    m = re.search(r"<param-name>listings</param-name>\s*<param-value>\s*(\w+)\s*</param-value>", t)
    if m:
        return V(code, GOOD if m.group(1).lower() == "false" else BAD, f"DefaultServlet listings = {m.group(1)}" + (" (디렉터리 리스팅 차단)" if m.group(1).lower() == "false" else " (디렉터리 리스팅 허용)"), b.block_id)
    return interview(code, "listings 설정을 증거에서 확인하지 못함(기본값 false)", b.block_id)


@web_rule("tomcat", "WEB-05")
def tc05(R, code, b):
    t = _joined(b)
    pats = re.findall(r"<url-pattern>([^<]*)</url-pattern>", t)
    if "CGI 매핑 설정 발견" not in t and not pats:
        return V(code, GOOD, "CGI 서블릿 매핑이 없음", b.block_id)
    if any(p.strip() in ("/*", "/") for p in pats):
        return V(code, BAD, "CGI 서블릿이 전체 경로에 매핑되어 실행 가능 디렉터리가 제한되지 않음", b.block_id)
    return interview(code, f"CGI 서블릿 매핑({', '.join(pats[:2])})이 출력됨: 주석 처리 여부와 실행 가능 디렉터리 제한 확인 필요(기본 web.xml 은 주석 처리)", b.block_id)


@web_rule("tomcat", "WEB-06", "WEB-12")
def tc06(R, code, b):
    t = _joined(b)
    al = re.findall(r"allowLinking\s*=\s*\"?(\w+)", t)
    if any(a.lower() == "true" for a in al):
        return V(code, BAD, "allowLinking=true 로 심볼릭 링크를 통한 상위 디렉터리 접근이 허용됨", b.block_id)
    if al or "미확인" in t or "Tomcat 설정 파일" in t:
        return V(code, GOOD, "allowLinking 이 설정되어 있지 않거나 false 임(기본값 false)", b.block_id)
    return interview(code, "allowLinking 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("tomcat", "WEB-07")
def tc07(R, code, b):
    t = _joined(b)
    if re.search(r"does not exist|존재하지 않", t):
        return V(code, GOOD, "examples 등 기본 샘플 디렉터리가 없음", b.block_id)
    ex = re.findall(r"(\S*(?:examples|docs|manager|host-manager|ROOT)\S*)", t)
    if ex:
        return V(code, BAD, f"기본 디렉터리가 존재함: {', '.join(sorted(set(ex))[:3])}", b.block_id)
    return interview(code, "기본 샘플 디렉터리 존재 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("tomcat", "WEB-08")
def tc08(R, code, b):
    t = _joined(b)
    mp = re.search(r"maxPostSize\s*=\s*\"?(-?\d+)", t)
    mf = re.search(r"max-file-size>\s*(\d+)|maxFileSize\s*=\s*\"?(\d+)", t)
    if mp or mf:
        if (mp and int(mp.group(1)) < 0):
            return V(code, BAD, "maxPostSize 가 음수(제한 없음)로 설정됨", b.block_id)
        return V(code, GOOD, "업로드/POST 용량 제한(maxPostSize/max-file-size)이 설정됨", b.block_id)
    if "미확인" in t:
        return V(code, BAD, "maxPostSize/multipart-config 용량 제한 설정이 없음", b.block_id)
    return interview(code, "용량 제한 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("tomcat", "WEB-09")
def tc09(R, code, b):
    t = _joined(b)
    ps = re.findall(r"^\s*(\S+)\s+\d+\s+\d+\s+.*\bjava\b", t, re.M)
    if not ps:
        return interview(code, "Tomcat 프로세스 실행 계정을 증거에서 확인하지 못함", b.block_id)
    if any(u == "root" for u in ps):
        return V(code, BAD, "Tomcat 이 root 계정으로 구동됨", b.block_id)
    sh = re.search(r"^(\w+):x:\d+:\d+:[^:]*:[^:]*:(\S+)$", t, re.M)
    note = f"(계정 쉘 {sh.group(2)})" if sh else ""
    return V(code, GOOD, f"Tomcat 이 관리자가 아닌 전용 계정({', '.join(sorted(set(ps)))})으로 구동됨{note}", b.block_id)


@web_rule("tomcat", "WEB-10")
def tc10(R, code, b):
    t = _joined(b)
    px = re.findall(r"proxy(?:Name|Port)\s*=\s*\"([^\"]*)\"", t)
    if px:
        return interview(code, f"Connector 에 proxyName/proxyPort 가 설정됨({', '.join(px[:2])}): 업무상 필요한 프록시인지 확인 필요", b.block_id)
    return V(code, GOOD, "Connector 의 proxyName/proxyPort(프록시) 설정이 없음", b.block_id)


@web_rule("tomcat", "WEB-11")
def tc11(R, code, b):
    t = _joined(b)
    doc = re.findall(r"docBase\s*=\s*\"([^\"]*)\"", t)
    if not doc:
        return interview(code, "Context docBase 설정이 없어 기본 웹 루트(webapps)를 사용: 업무와 분리된 경로인지 확인 필요", b.block_id)
    dflt = [d for d in doc if re.search(r"(^|/)webapps(/|$)", d)]
    if dflt:
        return V(code, BAD, f"docBase 가 기본 경로(webapps)를 사용함({dflt[0]})", b.block_id)
    return V(code, GOOD, f"docBase 가 기본 경로가 아닌 별도 경로({doc[0]})로 지정됨", b.block_id)


@web_rule("tomcat", "WEB-13", "WEB-15")
def tc13(R, code, b):
    t = _joined(b)
    if code == "WEB-15":
        if re.search(r"불필요 매핑[^\n]*미확인", t):
            return V(code, GOOD, "불필요한 스크립트 매핑(/example/* 등)이 없음", b.block_id)
        return interview(code, "스크립트 매핑 점검 결과를 증거에서 확인하지 못함", b.block_id)
    if re.search(r"DB 연결[^\n]*미확인", t):
        return V(code, GOOD, "DB 연결 리소스(Resource) 설정이 없어 노출될 DB 연결 정보가 없음", b.block_id)
    perm = re.search(r"^([-d][-rwxsStT]{9})\.?\s+(\S+)", t, re.M)
    if perm and _perm_others(perm.group(1)):
        return V(code, BAD, f"DB 연결 설정 파일에 일반 사용자 접근 권한이 있음({perm.group(2)})", b.block_id)
    return interview(code, "DB 연결 설정 파일과 권한을 증거에서 확인하지 못함", b.block_id)


@web_rule("tomcat", "WEB-16")
def tc16(R, code, b):
    t = _joined(b)
    conns = re.findall(r"<Connector\b(.*?)/?>", t, re.S)
    if not conns:
        return interview(code, "Connector 설정을 증거에서 확인하지 못함", b.block_id)
    noserver = [c for c in conns if not re.search(r"\bserver\s*=", c)]
    if noserver and len(noserver) < len(conns):
        return interview(code, f"Connector {len(conns)}개 중 {len(noserver)}개에만 server 속성이 없음(주석 처리된 예시 Connector 가 섞였을 수 있음): 실제 사용 Connector 확인 필요", b.block_id)
    if noserver:
        return V(code, BAD, f"Connector {len(noserver)}개에 server 속성이 없어 HTTP 응답 헤더에 Tomcat 정보가 노출됨", b.block_id)
    return V(code, GOOD, "모든 Connector 에 server 속성이 지정되어 서버 정보 노출이 제한됨", b.block_id)


@web_rule("tomcat", "WEB-19")
def tc19(R, code, b):
    t = _joined(b)
    if re.search(r"SSIServlet|SSIFilter|\.shtml", t):
        return interview(code, "SSI 서블릿/필터(*.shtml) 설정이 출력됨: 주석 처리 여부 확인 필요(기본 web.xml 은 주석 처리)", b.block_id)
    return V(code, GOOD, "SSI 서블릿/필터 설정이 없음", b.block_id)


@web_rule("tomcat", "WEB-22")
def tc22(R, code, b):
    t = _joined(b)
    ep = re.findall(r"<(?:error-code|exception-type)>([^<]*)<", t)
    if ep:
        return V(code, GOOD, f"에러 페이지가 지정됨({', '.join(ep[:3])})", b.block_id)
    return V(code, BAD, "web.xml 에 error-page 설정이 없어 에러 페이지가 별도로 지정되지 않음(애플리케이션에서 처리하는지 확인 필요)", b.block_id)


@web_rule("tomcat", "WEB-23")
def tc23(R, code, b):
    t = _joined(b)
    if re.search(r"LDAP[^\n]*DISABLED", t, re.I):
        return V(code, GOOD, "LDAP 인증(JNDIRealm)을 사용하지 않음", b.block_id)
    algo = re.findall(r"digest\s*=\s*\"([^\"]*)\"", t)
    if algo:
        return V(code, GOOD if all(re.search(r"SHA-?(256|384|512)", a, re.I) for a in algo) else BAD, f"LDAP 다이제스트 알고리즘 {', '.join(algo)}", b.block_id)
    return interview(code, "LDAP 인증 사용 여부/알고리즘을 증거에서 확인하지 못함", b.block_id)


@web_rule("tomcat", "WEB-24")
def tc24(R, code, b):
    return interview(code, "업로드 경로와 권한을 증거에서 확인하지 못함(독립된 업로드 디렉터리 확인 불가): 담당자 인터뷰 필요", b.block_id)


@web_rule("tomcat", "WEB-26")
def tc26(R, code, b):
    t = _joined(b)
    d = re.search(r"로그 디렉터리에\s*Others\s*권한\s*존재", t)
    f = re.search(r"로그 파일에\s*Others\s*권한\s*존재", t)
    if d and not f and re.search(r"^l[-rwx]{9}\S*\s+.*\blogs\s+->", t, re.M):
        return interview(code, "로그 디렉터리가 심볼릭 링크라 링크 자체의 권한만 출력됨: 실제 로그 디렉터리(링크 대상)의 권한 확인 필요", b.block_id)
    if d or f:
        return V(code, BAD, "로그 " + ("디렉터리" if d else "파일") + "에 일반 사용자(Others) 권한이 있음", b.block_id)
    if re.search(r"Others 권한 없음", t):
        return V(code, GOOD, "로그 디렉터리/파일에 일반 사용자(Others) 권한이 없음", b.block_id)
    return interview(code, "로그 디렉터리/파일 권한을 증거에서 확인하지 못함", b.block_id)


@web_rule("tomcat", "WEB-17")
def tc17(R, code, b):
    t = _joined(b)
    ctx = re.findall(r"<Context\b[^>]*\bpath\s*=\s*\"([^\"]*)\"", t)
    if ctx:
        return interview(code, f"Context path(가상 디렉터리)가 설정됨({', '.join(ctx[:3])}): 불필요한 가상 디렉터리인지 확인 필요", b.block_id)
    return V(code, GOOD, "Context path(가상 디렉터리) 설정이 없음", b.block_id)


@web_rule("tomcat", "WEB-25")
def tc25(R, code, b):
    t = _joined(b)
    m = re.search(r"(?:Server version|Apache Tomcat)[:/ ]+(\d+\.\d+\.\d+)", t)
    if m:
        v = m.group(1)
        major = int(v.split(".")[0])
        if major <= 8 and not (major == 8 and v.startswith("8.5") and False):
            return V(code, BAD, f"Tomcat {v}: 지원이 종료된 버전(8.x 이하)", b.block_id)
        return interview(code, f"Tomcat {v}: 최신 보안 패치 적용 여부와 패치 관리 정책은 벤더 공지와 대조해 확인 필요", b.block_id)
    return interview(code, "Tomcat 버전을 증거에서 확인하지 못함(버전 탐지 실패): 버전과 최신 패치 적용 여부 확인 필요", b.block_id)
