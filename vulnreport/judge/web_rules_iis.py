"""IIS 웹 서비스 판정 룰. appcmd/adsutil 출력의 설정 줄, 사이트·응용 프로그램 풀 정보로 판단한다(결과 파일의 판정 표기는 사용하지 않음)."""
import re

from .base import BAD, GOOD, V, interview
from .web_rules import _lines, _text, web_rule


def _t(b):
    return "\n".join(l for l in _lines(b) if not re.match(r"^\s*(Result|RESULT)\s*=", l))


@web_rule("iis", "WEB-04")
def iis04(R, code, b):
    t = _t(b)
    v = re.findall(r"<directoryBrowse\s+enabled=\"(\w+)\"", t, re.I)
    v += [x.lower() for x in re.findall(r"EnableDirBrowsing\s*[:=]?\s*(TRUE|FALSE)", t, re.I)]
    if not v:
        return interview(code, "directoryBrowse 설정을 증거에서 확인하지 못함", b.block_id)
    if any(x.lower() in ("true",) for x in v):
        return V(code, BAD, "directoryBrowse enabled=true 로 디렉터리 리스팅이 허용됨", b.block_id)
    return V(code, GOOD, "directoryBrowse enabled=false(디렉터리 리스팅 차단)", b.block_id)


@web_rule("iis", "WEB-05")
def iis05(R, code, b):
    t = _t(b)
    if re.search(r"디렉토리가 존재하지 않음", t) and not re.search(r"\.(cgi|exe|dll)\b", t, re.I):
        return V(code, GOOD, "CGI 스크립트 디렉터리(scripts, cgi-bin)가 없고 실행 가능한 CGI 가 없음", b.block_id)
    return interview(code, "CGI/ISAPI 실행 제한 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-06")
def iis06(R, code, b):
    t = _t(b)
    m = re.findall(r"enableParentPaths\s*=\s*\"?(\w+)", t, re.I)
    if any(x.lower() == "true" for x in m):
        return V(code, BAD, "enableParentPaths=true 로 상위 디렉터리 접근이 허용됨", b.block_id)
    if m or re.search(r"enableParentPaths=false", t, re.I) or re.search(r"<asp>", t):
        return V(code, GOOD, "enableParentPaths 가 true 로 설정되어 있지 않음(상위 경로 사용 안 함, 기본값 false)", b.block_id)
    return interview(code, "enableParentPaths 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-07")
def iis07(R, code, b):
    if re.search(r"IIS\s*7\.0\s*이상[^\n]*해당\s*사항\s*없음", _t(b)):
        return V(code, GOOD, "IIS 7.0 이상은 기본 샘플 가상 디렉터리(IISSamples 등)가 없음", b.block_id)
    return interview(code, "불필요한 파일/가상 디렉터리 존재 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-08")
def iis08(R, code, b):
    t = _t(b)
    m = re.findall(r"maxAllowedContentLength\s*=\s*\"?(\d+)|MaxRequestEntityAllowed\s*[:=]?\s*(\d+)", t, re.I)
    vals = [int(a or c) for a, c in m]
    if vals:
        return V(code, GOOD, f"요청 본문 최대 크기 제한 {min(vals)}바이트가 설정됨", b.block_id)
    if re.search(r"값이 없을 경우 기본 설정", t):
        return V(code, GOOD, "별도 설정은 없고 IIS 기본 제한(maxAllowedContentLength 30,000,000바이트)이 적용됨", b.block_id)
    return interview(code, "업로드 용량 제한 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-09")
def iis09(R, code, b):
    t = _t(b)
    ids = re.findall(r"ID Type\s*:\s*(\w+)", t) + re.findall(r"identityType=\"(\w+)\"", t)
    if not ids and re.search(r"<processModel\s*/>", t):
        ids = ["ApplicationPoolIdentity(기본값)"]
    if not ids:
        return interview(code, "응용 프로그램 풀 실행 계정(identityType)을 증거에서 확인하지 못함", b.block_id)
    if any(i.lower() == "specificuser" for i in ids):
        return interview(code, "응용 프로그램 풀이 SpecificUser 로 구동됨: 계정 권한 확인 필요", b.block_id)
    bad = [i for i in ids if i.lower() in ("localsystem",)]
    if bad:
        return V(code, BAD, "응용 프로그램 풀이 LocalSystem(관리자 권한)으로 구동됨", b.block_id)
    return V(code, GOOD, f"응용 프로그램 풀이 {', '.join(sorted(set(ids)))} 계정으로 구동됨(관리자 권한 계정 아님)", b.block_id)


@web_rule("iis", "WEB-11", "WEB-17")
def iis11(R, code, b):
    return interview(code, "웹 서비스 경로와 가상 디렉터리 설정을 증거에서 확인하지 못함(IIS 7.0 이상은 결과 파일에 해당 정보가 없음): 경로 분리 여부 확인 필요", b.block_id)


# ------------------------------------------------------------------ XML 결과에만 있는 추가 항목
@web_rule("iis", "WEB-10")
def iis10(R, code, b):
    t = _t(b)
    if re.search(r"web\.config 파일이 존재하지 않음", t) and not re.search(r"<(proxy|rewrite)", t, re.I):
        return V(code, GOOD, "web.config 가 없어 프록시(Reverse Proxy/Rewrite) 설정이 없음", b.block_id)
    if re.search(r"<rewrite|proxy|ARR", t, re.I):
        return interview(code, "프록시/Rewrite 설정이 있음: 업무상 필요한 프록시인지 확인 필요", b.block_id)
    return interview(code, "프록시 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-12")
def iis12(R, code, b):
    t = _t(b)
    if re.search(r"\.lnk\b|<SYMLINKD>|<JUNCTION>", t, re.I):
        return V(code, BAD, "웹 디렉터리 내 링크(바로가기/심볼릭 링크)가 존재함", b.block_id)
    if re.search(r"Link\s*파일\s*확인", t):
        return V(code, GOOD, "웹 디렉터리 내 링크 파일이 없음", b.block_id)
    return interview(code, "웹 디렉터리 링크 점검 결과를 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-13")
def iis13(R, code, b):
    t = _t(b)
    if re.search(r"스크립트 매핑 확인\s*\n\s*-\s*설정 없음", t):
        return V(code, GOOD, "불필요한 스크립트 매핑(DB 연결 파일 등)이 설정되어 있지 않음", b.block_id)
    return interview(code, "스크립트 매핑/요청 필터링 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-14")
def iis14(R, code, b):
    t = _t(b)
    if re.search(r"Everyone[^\n]*:\(", t):
        return V(code, BAD, "웹 서비스 경로 내 파일에 Everyone 권한이 있음", b.block_id)
    if re.search(r":\((?:F|M|RX|R|W|OI|CI)", t):
        return V(code, GOOD, "웹 서비스 경로 권한 조회 결과에 Everyone 권한이 없음", b.block_id)
    return interview(code, "웹 서비스 경로 파일의 접근 권한 정보를 증거에서 확인하지 못함(홈 디렉터리 경로만 출력됨)", b.block_id)


@web_rule("iis", "WEB-16")
def iis16(R, code, b):
    return interview(code, "HTTP 응답 헤더(Server, X-Powered-By) 노출 설정을 증거에서 확인하지 못함(errorMode 만 출력됨): 확인 필요", b.block_id)


@web_rule("iis", "WEB-18")
def iis18(R, code, b):
    t = _t(b)
    if re.search(r"WebDAV[^\n]*설치/등록되어 있지 않음|WebDAV[^\n]*(비활성|Disabled)", t, re.I):
        return V(code, GOOD, "WebDAV 모듈이 설치되어 있지 않거나 비활성화됨", b.block_id)
    if re.search(r"webdav[^\n]*(enabled=\"true\"|활성화됨)", t, re.I):
        return V(code, BAD, "WebDAV 가 활성화되어 있음", b.block_id)
    return interview(code, "WebDAV 설치/설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-19")
def iis19(R, code, b):
    t = _t(b)
    if re.search(r"\.(stm|shtm|shtml)\b[^\n]*(handler|ssinc|add )|<add[^>]*\.(stm|shtm|shtml)", t, re.I):
        return V(code, BAD, "SSI 스크립트 매핑(.stm/.shtm/.shtml)이 존재함", b.block_id)
    if re.search(r"SSI[^\n]*현황", t):
        return V(code, GOOD, "SSI 스크립트 매핑(.stm/.shtm/.shtml)이 없음", b.block_id)
    return interview(code, "SSI 매핑 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-20")
def iis20(R, code, b):
    t = _t(b)
    if re.search(r"bindings:[^)]*https/", t, re.I) or re.search(r"protocol=\"https\"", t, re.I):
        return V(code, GOOD, "https 바인딩(SSL/TLS)이 설정되어 있음", b.block_id)
    if re.search(r"SITE\s+\"[^\"]+\"\s+\(id:\d+,bindings:", t):
        return V(code, BAD, "https 바인딩이 없고 http 로만 서비스함(SSL/TLS 미적용)", b.block_id)
    return interview(code, "사이트 바인딩 정보를 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-21")
def iis21(R, code, b):
    t = _t(b)
    if re.search(r"enabled:\"true\"", t) and re.search(r"https://", t, re.I):
        return V(code, GOOD, "HTTP 요청을 HTTPS 로 리디렉션하는 설정이 있음", b.block_id)
    if re.search(r"enabled:\"false\"", t):
        return V(code, BAD, "HTTP→HTTPS 리디렉션(httpRedirect/Rewrite)이 설정되어 있지 않음", b.block_id)
    return interview(code, "리디렉션 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("iis", "WEB-22")
def iis22(R, code, b):
    t = _t(b)
    if re.search(r"<error\s+[^>]*statusCode=", t, re.I):
        return V(code, GOOD, "사용자 지정 에러 페이지(httpErrors)가 지정됨", b.block_id)
    m = re.search(r"errorMode[^\n]*\n\s*(\w+)", t)
    if m and m.group(1) == "Detailed":
        return V(code, BAD, "errorMode=Detailed 로 상세 오류 정보가 노출됨", b.block_id)
    return interview(code, "사용자 지정 에러 페이지 설정과 노출 정보를 증거에서 확인하지 못함(errorMode 만 출력됨): 에러 페이지 확인 필요", b.block_id)


@web_rule("iis", "WEB-24", "WEB-26")
def iis24(R, code, b):
    return interview(code, "업로드 경로/로그 경로의 권한을 증거에서 확인하지 못함(수동 점검 안내만 있음): 확인 필요", b.block_id)


@web_rule("iis", "WEB-03")
def iis03b(R, code, b):
    t = _t(b)
    names = re.findall(r"([A-Za-z][A-Za-z0-9 .-]*[\\][A-Za-z0-9 ._$-]+):\(", t)
    if not names:
        return interview(code, "비밀번호 파일(SAM) 권한 정보를 증거에서 확인하지 못함", b.block_id)
    extra = [n for n in names if not re.search(r"(SYSTEM|Administrators)$", n.strip(), re.I)]
    if extra:
        return V(code, BAD, f"SAM 파일 접근 권한에 SYSTEM/Administrators 외 계정이 있음: {', '.join(extra[:3])}", b.block_id)
    return V(code, GOOD, "SAM 파일 접근 권한이 SYSTEM, Administrators 에만 있음", b.block_id)


@web_rule("iis", "WEB-07")
def iis07b(R, code, b):
    t = _t(b)
    dflt = re.findall(r"\b(iisstart\.htm|iis-85\.png|welcome\.png|iisstart\.png|iis-8\.png)\b", t, re.I)
    if dflt:
        return V(code, BAD, f"IIS 기본 생성 파일이 웹 루트에 남아 있음: {', '.join(sorted(set(x.lower() for x in dflt)))}", b.block_id)
    if re.search(r"IIS\s*7\.0\s*이상[^\n]*해당\s*사항\s*없음", t):
        return V(code, GOOD, "IIS 7.0 이상은 기본 샘플 가상 디렉터리(IISSamples 등)가 없음", b.block_id)
    return interview(code, "불필요한 파일/가상 디렉터리 존재 여부를 증거에서 확인하지 못함", b.block_id)
