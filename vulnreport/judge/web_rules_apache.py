"""Apache(httpd) 웹 서비스 판정 룰(Linux/Windows 공통 설정 지시자 기준)."""
import re

from .base import BAD, GOOD, V, interview
from .web_rules import _lines, _text, web_rule


def _active(b):
    """주석(#)이 아닌 설정 줄."""
    return [l.strip() for l in _lines(b) if l.strip() and not l.strip().startswith("#")]


def _absent(b, pat):
    """'확인되지 않습니다/없음' 으로 찾지 못했다고 적힌 증거인가."""
    return bool(re.search(pat + r"[^\n]*(확인되지\s*않|없음|존재하지\s*않)", _text(b)))


@web_rule("apache", "WEB-04")
def ap04(R, code, b):
    on = [l for l in _active(b) if re.match(r"^Options\b", l, re.I) and re.search(r"(?<![-\w])\+?Indexes\b", l, re.I)]
    if on:
        return V(code, BAD, f"Options 에 Indexes 가 설정되어 디렉터리 리스팅이 활성화됨({on[0][:50]})", b.block_id)
    return V(code, GOOD, "디렉터리 리스팅(Options Indexes) 설정이 없음", b.block_id)


@web_rule("apache", "WEB-05")
def ap05(R, code, b):
    cgi = [l for l in _active(b) if re.search(r"(?<![-\w])\+?ExecCGI\b", l) and re.match(r"^(Options|AddHandler|SetHandler)", l, re.I)]
    if cgi:
        return V(code, BAD, f"ExecCGI 로 지정 외 디렉터리에서 CGI 실행이 허용됨({cgi[0][:50]})", b.block_id)
    sa = [l for l in _active(b) if re.match(r"^ScriptAlias\b", l, re.I) or re.search(r":\s*ScriptAlias\b", l)]
    return V(code, GOOD, "CGI 실행은 ScriptAlias 로 지정한 디렉터리로 제한됨" if sa else "CGI(ExecCGI) 실행 설정이 없음", b.block_id)


@web_rule("apache", "WEB-06")
def ap06(R, code, b):
    t = _text(b)
    m = re.search(r"<Directory\s+\"?[/\\]\"?\s*>(.*?)</Directory>", t, re.S | re.I)
    if not m:
        return interview(code, "루트 디렉터리(<Directory />) 접근 제한 설정을 증거에서 확인하지 못함", b.block_id)
    blk = m.group(1)
    if not blk.strip() or "Require" not in t:       # 결과 파일에 Require 줄이 없는 형식이면 접근 제어 유무를 판단할 수 없다
        return interview(code, "루트 디렉터리(<Directory />) 블록 안의 접근 제어 지시자가 증거에 출력되지 않음: Require all denied 설정 확인 필요", b.block_id)
    if re.search(r"Require\s+all\s+denied|Deny\s+from\s+all|Order\s+deny,allow", blk, re.I):
        return V(code, GOOD, "루트 디렉터리(<Directory />)가 Require all denied 로 상위 디렉터리 접근이 차단됨", b.block_id)
    return V(code, BAD, "루트 디렉터리(<Directory />)에 접근 거부 설정이 없어 상위 디렉터리 접근이 가능함", b.block_id)


@web_rule("apache", "WEB-08")
def ap08(R, code, b):
    vals = [int(x) for x in re.findall(r"^\s*(?:[^\s:]+:)?\s*LimitRequestBody\s+(\d+)", _text(b), re.M | re.I)]
    if vals:
        return V(code, GOOD if min(vals) > 0 else BAD, f"LimitRequestBody = {min(vals)}" + ("" if min(vals) > 0 else "(제한 없음)"), b.block_id)
    if _absent(b, "LimitRequestBody"):
        return V(code, BAD, "LimitRequestBody 설정이 없어 업로드/다운로드 용량 제한이 없음(기본 무제한)", b.block_id)
    return interview(code, "LimitRequestBody 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("apache", "WEB-09")
def ap09(R, code, b):
    t = _text(b)
    procs = re.findall(r"^\s*(\S+)\s+(\S+)\s+(\d+)\s+(\d+)\s+\S*(?:httpd|apache2)\b", t, re.M)
    users = re.findall(r"^\s*User\s+(\S+)", t, re.M | re.I)
    if users and users[0].lower() == "root":
        return V(code, BAD, "User 지시자가 root 로 설정되어 웹 프로세스가 관리자 권한으로 구동됨", b.block_id)
    workers = sorted({u for u, g, pid, ppid in procs if u.lower() != "root"})
    if workers:
        return V(code, GOOD, f"웹 서버 작업 프로세스가 관리자가 아닌 별도 계정({', '.join(workers)})으로 구동됨(마스터 프로세스만 root)", b.block_id)
    if procs:
        return V(code, BAD, "모든 웹 서버 프로세스가 root 로 구동 중임", b.block_id)
    if users:
        return V(code, GOOD, f"User {users[0]} 로 구동되도록 설정됨(실행 프로세스 증거는 없음)", b.block_id)
    return interview(code, "웹 프로세스 실행 계정을 증거에서 확인하지 못함", b.block_id)


@web_rule("apache", "WEB-10")
def ap10(R, code, b):
    t = _text(b)
    if re.search(r"ProxyRequests\s+On", t, re.I) and not re.search(r"ProxyRequests On 설정 없음", t):
        return V(code, BAD, "ProxyRequests On 으로 Forward Proxy 가 활성화됨", b.block_id)
    dirs = [l for l in _active(b) if re.match(r"^(ProxyPass|ProxyPassReverse|ProxyRequests|BalancerMember|ProxyVia)\b", l, re.I)]
    if dirs:
        return interview(code, f"Proxy 지시자 설정이 있음({dirs[0][:40]}): 업무상 필요한 프록시인지 확인 필요", b.block_id)
    mods = len(re.findall(r"^\s*proxy\w*_module", t, re.M))
    return V(code, GOOD, "Proxy 지시자 설정이 없고 ProxyRequests On 도 아님" + (f"(Proxy 모듈 {mods}개는 로드됨: 불필요하면 비활성화 권고)" if mods else ""), b.block_id)


@web_rule("apache", "WEB-11")
def ap11(R, code, b):
    roots = re.findall(r"DocumentRoot\s+\"?((?:[A-Za-z]:)?[/\$][^\"\s]*)\"?", _text(b))
    if not roots:
        return interview(code, "DocumentRoot 를 증거에서 확인하지 못함", b.block_id)
    dflt = [r for r in roots if r.rstrip("/") in ("/var/www/html", "/var/www", "/usr/local/apache2/htdocs", "/usr/local/apache/htdocs", "/srv/www/htdocs", "/opt/apache/htdocs")
            or re.search(r"(?i)/apache[\w. -]*/htdocs$", r)]
    if dflt:
        return V(code, BAD, f"DocumentRoot 가 기본 경로({dflt[0]})를 사용함", b.block_id)
    return V(code, GOOD, f"DocumentRoot 가 기본 경로가 아닌 별도 경로({roots[0]})로 설정됨", b.block_id)


@web_rule("apache", "WEB-12")
def ap12(R, code, b):
    on = [l for l in _active(b) if re.match(r"^Options\b", l, re.I) and re.search(r"(?<![-\w])\+?FollowSymLinks\b", l, re.I)]
    if on:
        return V(code, BAD, f"Options 에 FollowSymLinks 가 설정되어 심볼릭 링크 사용이 허용됨({on[0][:50]})", b.block_id)
    return V(code, GOOD, "FollowSymLinks(심볼릭 링크 사용) 설정이 없음", b.block_id)


@web_rule("apache", "WEB-16")
def ap16(R, code, b):
    t = _text(b)
    tok = re.findall(r"^[ \t]*(?:\S+:)?[ \t]*ServerTokens[ \t]+(\w+)", t, re.M | re.I)       # 같은 줄의 값만(다음 줄로 넘어가지 않게)
    sig = re.findall(r"^[ \t]*(?:\S+:)?[ \t]*ServerSignature[ \t]+(\w+)", t, re.M | re.I)
    if not tok and not sig:
        if re.search(r"확인되지\s*않", t):
            return V(code, BAD, "ServerTokens/ServerSignature 설정이 없어 기본값으로 서버 정보가 노출됨", b.block_id)
        return interview(code, "ServerTokens/ServerSignature 설정을 증거에서 확인하지 못함", b.block_id)
    bad = []
    if not tok or tok[-1].lower() not in ("prod", "productonly"):
        bad.append(f"ServerTokens {tok[-1] if tok else '미설정(기본 Full)'}")
    if not sig or sig[-1].lower() != "off":
        bad.append(f"ServerSignature {sig[-1] if sig else '미설정'}")
    if bad:
        return V(code, BAD, "HTTP 응답 헤더/에러 페이지에 서버 정보가 노출됨: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, "ServerTokens Prod, ServerSignature Off", b.block_id)


@web_rule("apache", "WEB-17")
def ap17(R, code, b):
    al = [l for l in _active(b) if re.match(r"^(Alias|AliasMatch|ScriptAlias)\b", l, re.I) or re.search(r":\s*(Alias|ScriptAlias)\b", l)]
    if al:
        return interview(code, f"Alias 설정이 있음({al[0][:40]}): 불필요한 가상 디렉터리인지 확인 필요", b.block_id)
    if _absent(b, "Alias"):
        return V(code, GOOD, "Alias(가상 디렉터리) 지시자 설정이 없음", b.block_id)
    return interview(code, "Alias 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("apache", "WEB-18")
def ap18(R, code, b):
    t = _text(b)
    if re.search(r"^\s*(?:\S+:)?\s*Dav\s+On\b", t, re.M | re.I):
        return V(code, BAD, "Dav On 으로 WebDAV 가 활성화됨", b.block_id)
    if re.search(r"Dav\s+On\s*설정이\s*존재", t):
        return V(code, BAD, "Dav On 으로 WebDAV 가 활성화됨", b.block_id)
    if _absent(b, "Dav"):
        return V(code, GOOD, "WebDAV(Dav On) 설정이 없음", b.block_id)
    return interview(code, "WebDAV 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("apache", "WEB-19")
def ap19(R, code, b):
    on = [l for l in _active(b) if re.match(r"^Options\b", l, re.I) and re.search(r"(?<![-\w])\+?Includes\b", l, re.I)]
    on += [l for l in _active(b) if re.search(r"AddOutputFilter\s+INCLUDES", l, re.I)]
    if on:
        return V(code, BAD, f"SSI(Includes) 사용이 활성화됨({on[0][:50]})", b.block_id)
    if _absent(b, "Includes"):
        return V(code, GOOD, "SSI(Options Includes) 설정이 없음", b.block_id)
    return interview(code, "SSI 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("apache", "WEB-20")
def ap20(R, code, b):
    t = _text(b)
    if re.search(r"SSLEngine\s+on", t, re.I) and re.search(r"SSLCertificateFile", t):
        return V(code, GOOD, "SSL(SSLEngine on)과 인증서 설정이 있음", b.block_id)
    return interview(code, "설정 파일에서 SSL/TLS 설정을 확인하지 못함(수동점검 필요): WAF/ALB 등 다른 영역의 SSL 적용 여부 확인 필요", b.block_id)


@web_rule("apache", "WEB-21")
def ap21(R, code, b):
    t = _text(b)
    if re.search(r"(RewriteRule[^\n]*https://|Redirect(?:Match)?\s+[^\n]*https://)", t, re.I):
        return V(code, GOOD, "HTTP 요청을 HTTPS 로 리디렉션하는 설정이 있음", b.block_id)
    return interview(code, "HTTP→HTTPS 리디렉션 설정을 증거에서 확인하지 못함(SSL 미적용 환경이거나 다른 영역에서 처리할 수 있음)", b.block_id)


@web_rule("apache", "WEB-22")
def ap22(R, code, b):
    ed = [l for l in _active(b) if re.match(r"^ErrorDocument\b", l, re.I)]
    if ed:
        return V(code, GOOD, f"에러 페이지(ErrorDocument)가 지정됨({ed[0][:40]})", b.block_id)
    if _absent(b, "ErrorDocument"):
        return V(code, BAD, "ErrorDocument 설정이 없어 에러 페이지가 별도로 지정되지 않음(WAS/애플리케이션에서 처리하는지 확인 필요)", b.block_id)
    return interview(code, "ErrorDocument 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("apache", "WEB-24")
def ap24(R, code, b):
    return interview(code, "업로드 경로와 권한을 설정 파일 증거에서 확인하지 못함: 업로드 디렉터리 확인 필요", b.block_id)
