"""Nginx 웹 서비스 판정 룰.

Nginx 결과 파일에는 항목마다 '☞ 양호/취약 (관찰 내용)' 요약 줄이 있는 형식이 있다. 요약 줄의 판정어는 쓰지 않고, 괄호 안의 관찰 내용
(예: 'autoindex on 설정 없음')과 함께 출력된 설정 줄·권한 줄·개수('listen 443 설정 수 : 1')로 판단한다.
"""
import re

from .base import BAD, GOOD, V, interview
from .web_rules import _lines, _text, web_rule


def _obs(b):
    """'☞ 판정어 (관찰 내용)' 줄의 관찰 내용(괄호 안). 없으면 ''."""
    for l in _lines(b):
        m = re.match(r"^\s*☞\s*\S+(?:\s*\(([^)]*)\))?", l)
        if m:
            return (m.group(1) or "").strip()
    return ""


def _active_cfg(b):
    """설정 줄 목록(앞의 '행번호:' 와 공백을 떼고 주석 줄은 제외)."""
    out = []
    for l in _lines(b):
        if re.match(r"^\s*(■\s*)?참고", l):       # '참고' 이하는 해설
            break
        s = re.sub(r"^\s*\d+:", "", l).strip()
        if s and not s.startswith(("#", "☞", "※", "-")):
            out.append(s)
    return out


def _count(b, label):
    m = re.search(label + r"\s*:\s*(\d+)", _text(b))
    return int(m.group(1)) if m else None


@web_rule("nginx", "WEB-04")
def nx04(R, code, b):
    if any(re.match(r"autoindex\s+on\b", l) for l in _active_cfg(b)):
        return V(code, BAD, "autoindex on 으로 디렉터리 리스팅이 활성화됨", b.block_id)
    if "설정 없음" in _obs(b):
        return V(code, GOOD, "autoindex on(디렉터리 리스팅) 설정이 없음", b.block_id)
    return interview(code, "autoindex 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-05")
def nx05(R, code, b):
    if re.search(r"fastcgi_pass|uwsgi_pass|scgi_pass|\.cgi", " ".join(_active_cfg(b))):
        return interview(code, "CGI/FastCGI 연동 설정이 있음: 실행 가능한 경로가 제한되어 있는지 확인 필요", b.block_id)
    if "설정 없음" in _obs(b):
        return V(code, GOOD, "CGI/ISAPI 실행 설정이 없음", b.block_id)
    return interview(code, "CGI 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-06")
def nx06(R, code, b):
    if "설정 없음" in _obs(b):
        return V(code, GOOD, "상위 디렉터리 접근(alias/../ 경로 이동) 설정이 없음", b.block_id)
    return interview(code, "상위 디렉터리 접근 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-07")
def nx07(R, code, b):
    files = re.findall(r"^\s*파일\s*:\s*(\S+)", _text(b), re.M)
    if files:
        return interview(code, f"기본 파일({', '.join(files[:3])})이 존재함: 서비스용 파일인지 불필요한 기본 파일인지 확인 필요", b.block_id)
    return V(code, GOOD, "기본 생성되는 불필요한 파일이 발견되지 않음", b.block_id) if _obs(b) or "없음" in _text(b) else interview(code, "웹 루트의 불필요한 파일 목록을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-08")
def nx08(R, code, b):
    vals = [l for l in _active_cfg(b) if re.match(r"client_max_body_size\b", l)]
    if vals:
        v = re.search(r"client_max_body_size\s+(\S+?);?\s*$", vals[0])
        val = v.group(1).rstrip(";") if v else ""
        if re.fullmatch(r"0[kKmMgG]?", val):
            return V(code, BAD, "client_max_body_size 0(업로드 용량 제한 없음)", b.block_id)
        return V(code, GOOD, f"client_max_body_size {val} 로 용량 제한이 설정됨", b.block_id)
    if re.search(r"client_max_body_size[^\n]*(미존재|없음)", _text(b)):
        return V(code, BAD, "client_max_body_size 설정이 없어 업로드 용량이 기본값(1MB)으로만 제한됨(명시적 제한 미설정)", b.block_id)
    return interview(code, "client_max_body_size 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-09")
def nx09(R, code, b):
    t = _text(b)
    users = re.findall(r"^\s*user\s+(\w+)", t, re.M)
    procs = re.findall(r"^\s*(\S+)\s+(\S+)\s*$", t.split("구동 계정", 1)[-1], re.M) if "구동 계정" in t else []
    if users and users[0].lower() == "root":
        return V(code, BAD, "nginx.conf 의 user 지시자가 root 로 설정됨", b.block_id)
    workers = sorted({a for a, g in procs if a.lower() not in ("root", "user") and not a.startswith("[")})
    if workers or (users and users[0].lower() != "root"):
        who = ", ".join(workers) if workers else users[0]
        return V(code, GOOD, f"웹 서버 작업 프로세스가 관리자가 아닌 별도 계정({who})으로 구동됨(마스터 프로세스만 root)", b.block_id)
    return interview(code, "웹 프로세스 실행 계정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-10")
def nx10(R, code, b):
    pp = [l for l in _active_cfg(b) if re.match(r"proxy_pass\b", l)]
    if pp:
        return interview(code, f"proxy_pass 설정이 있음({pp[0][:40]}): 업무상 필요한 프록시인지 확인 필요", b.block_id)
    if "설정 없음" in _obs(b):
        return V(code, GOOD, "proxy_pass(프록시) 설정이 없음", b.block_id)
    return interview(code, "프록시 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-11")
def nx11(R, code, b):
    m = re.search(r"^\s*경로\s*:\s*(\S+)", _text(b), re.M)
    if not m:
        return interview(code, "웹 루트 경로를 증거에서 확인하지 못함", b.block_id)
    p = m.group(1).rstrip("/")
    if p in ("/usr/share/nginx/html", "/var/www/html", "/usr/local/nginx/html", "/etc/nginx/html", "/var/www", "/srv/www"):
        return V(code, BAD, f"웹 루트가 기본 경로({p})를 사용함", b.block_id)
    return V(code, GOOD, f"웹 루트가 기본 경로가 아닌 별도 경로({p})로 설정됨", b.block_id)


@web_rule("nginx", "WEB-12")
def nx12(R, code, b):
    on = [l for l in _active_cfg(b) if re.match(r"disable_symlinks\s+(on|if_not_owner)", l)]
    if on:
        return V(code, GOOD, f"disable_symlinks 로 심볼릭 링크 사용이 제한됨({on[0][:40]})", b.block_id)
    if "설정 없음" in _text(b) or "미적용" in _text(b):
        return V(code, BAD, "disable_symlinks 설정이 없어 심볼릭 링크 사용이 허용됨(기본값)", b.block_id)
    return interview(code, "disable_symlinks 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-16")
def nx16(R, code, b):
    on = [l for l in _active_cfg(b) if re.match(r"server_tokens\b", l)]
    if on:
        return V(code, GOOD if re.match(r"server_tokens\s+off", on[-1]) else BAD, f"{on[-1].rstrip(';')}", b.block_id)
    if re.search(r"server_tokens[^\n]*(미확인|없음|미설정)", _text(b)):
        return V(code, BAD, "server_tokens off 설정이 없어 기본값(on)으로 버전이 노출됨", b.block_id)
    return interview(code, "server_tokens 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-17")
def nx17(R, code, b):
    al = [l for l in _active_cfg(b) if re.match(r"alias\b", l)]
    if al:
        return interview(code, f"alias 설정이 있음({al[0][:40]}): 불필요한 가상 디렉터리인지 확인 필요", b.block_id)
    if "설정 없음" in _obs(b):
        return V(code, GOOD, "alias(가상 디렉터리) 설정이 없음", b.block_id)
    return interview(code, "alias 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-18")
def nx18(R, code, b):
    dav = [l for l in _active_cfg(b) if re.match(r"(dav_methods|dav_access|create_full_put_path)\b", l)]
    if dav:
        return V(code, BAD, f"WebDAV 설정이 활성화됨({dav[0][:40]})", b.block_id)
    if "설정 없음" in _obs(b):
        return V(code, GOOD, "WebDAV(dav_methods 등) 설정이 없음", b.block_id)
    return interview(code, "WebDAV 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-19")
def nx19(R, code, b):
    if any(re.match(r"ssi\s+on\b", l) for l in _active_cfg(b)):
        return V(code, BAD, "ssi on 으로 SSI 가 활성화됨", b.block_id)
    if "비활성" in _obs(b) or "설정 없음" in _obs(b):
        return V(code, GOOD, "SSI(ssi on) 설정이 없음", b.block_id)
    return interview(code, "SSI 설정 여부를 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-20")
def nx20(R, code, b):
    cfg = _active_cfg(b)
    ssl_listen = [l for l in cfg if re.match(r"listen\s+.*443.*ssl|listen\s+.*ssl", l)]
    cert = [l for l in cfg if re.match(r"ssl_certificate\b", l)]
    if ssl_listen and cert:
        return V(code, GOOD, "listen 443 ssl 과 ssl_certificate 설정이 활성화되어 있음", b.block_id)
    if _count(b, r"listen 443 설정 수") is not None or _count(b, r"ssl_certificate 설정 수") is not None:
        return V(code, BAD, "SSL/TLS 설정(listen 443 ssl, ssl_certificate)이 활성화되어 있지 않음(주석 처리됨/없음)", b.block_id)
    return interview(code, "SSL/TLS 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-21")
def nx21(R, code, b):
    red = [l for l in _active_cfg(b) if re.search(r"(return|rewrite)\s+[^;]*https://", l)]
    if red:
        return V(code, GOOD, "HTTP 요청을 HTTPS 로 리디렉션하는 설정이 있음", b.block_id)
    if _count(b, r"HTTPS redirect 설정 수") == 0:
        return V(code, BAD, "HTTP 요청을 HTTPS 로 리디렉션하는 설정(return 301 https://)이 없음(웹 서버 앞단 장비에서 처리하는지 확인 필요)", b.block_id)
    return interview(code, "HTTPS 리디렉션 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-22")
def nx22(R, code, b):
    ep = [l for l in _active_cfg(b) if re.match(r"error_page\s+\d", l)]
    if ep:
        return V(code, GOOD, f"에러 페이지(error_page)가 지정됨({ep[0][:40]})", b.block_id)
    if _count(b, r"error_page 설정 수") == 0:
        return V(code, BAD, "error_page 설정이 없어 에러 페이지가 별도로 지정되지 않음(WAS/애플리케이션에서 처리하는지 확인 필요)", b.block_id)
    return interview(code, "error_page 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-24")
def nx24(R, code, b):
    t = _text(b)
    if re.search(r"별도 업로드 경로 없음", t):
        return V(code, GOOD, "업로드 전용 경로(/upload 등)가 설정되어 있지 않음", b.block_id)
    return interview(code, "업로드 경로와 권한을 증거에서 확인하지 못함: 업로드 디렉터리 확인 필요", b.block_id)


# ------------------------------------------------------------------ Windows 판 결과: 설정 줄만 출력하고 없으면 '결과값이 존재하지 않는 경우 기본값'이라고 안내한다
_WIN_DEFAULTS = {
    # 코드: (찾을 지시자 정규식, 지시자가 없을 때의 판정, 근거)
    "WEB-04": (r"autoindex\s+on\b", GOOD, "autoindex on(디렉터리 리스팅) 설정이 없음(기본값 off)"),
    "WEB-05": (r"fastcgi_pass|uwsgi_pass|scgi_pass", GOOD, "CGI/FastCGI 연동 설정이 없음"),
    "WEB-06": (r"alias\s+[^;]*\.\./", GOOD, "상위 디렉터리로 이동하는 alias 설정이 없음"),
    "WEB-10": (r"proxy_pass\b", GOOD, "proxy_pass(프록시) 설정이 없음"),
    "WEB-12": (r"disable_symlinks\s+(on|if_not_owner)", BAD, "disable_symlinks 설정이 없어 심볼릭 링크 사용이 허용됨(기본값)"),
    "WEB-16": (r"server_tokens\s+off", BAD, "server_tokens off 설정이 없어 기본값(on)으로 버전이 노출됨"),
    "WEB-17": (r"\balias\b", GOOD, "alias(가상 디렉터리) 설정이 없음"),
    "WEB-18": (r"dav_methods|dav_access|create_full_put_path", GOOD, "WebDAV(dav_methods 등) 설정이 없음"),
    "WEB-19": (r"ssi\s+on\b", GOOD, "SSI(ssi on) 설정이 없음"),
}


def _wrap_win(code):
    pat, verdict, why = _WIN_DEFAULTS[code]
    orig = web_rule_orig.get(code)

    def fn(R, c, b):
        v = orig(R, c, b) if orig else None
        if v is not None and v.result != "인터뷰":
            return v
        t = _text(b)
        if "결과값이 존재하지 않는 경우" in t:
            on = [l for l in _active_cfg(b) if re.search(pat, l)]
            if code in ("WEB-12", "WEB-16"):
                return V(c, GOOD if on else BAD, why if not on else f"{on[0][:60]}", b.block_id)
            if on:
                return interview(c, f"설정이 있음({on[0][:50]}): 필요성 확인 필요", b.block_id) if code in ("WEB-10", "WEB-17") else V(c, BAD, f"{on[0][:60]} 설정이 있음", b.block_id)
            return V(c, verdict, why, b.block_id)
        return v
    return fn


from .web_rules import WEB_RULES as _WR       # noqa: E402

web_rule_orig = {c: _WR[("nginx", c)] for c in _WIN_DEFAULTS if ("nginx", c) in _WR}
for _c in _WIN_DEFAULTS:
    _WR[("nginx", _c)] = _wrap_win(_c)


@web_rule("nginx", "WEB-11")
def nx11w(R, code, b):
    t = _text(b)
    m = re.search(r"^\s*경로\s*:\s*(\S+)", t, re.M)
    roots = re.findall(r"^\s*root\s+([^;\s]+);", t, re.M)
    p = (m.group(1) if m else (roots[0] if roots else "")).rstrip("/\\")
    if not p:
        return interview(code, "웹 루트 경로를 증거에서 확인하지 못함", b.block_id)
    if p in ("html", "/usr/share/nginx/html", "/var/www/html", "/usr/local/nginx/html", "/etc/nginx/html", "/var/www", "/srv/www") or p.lower().endswith(("\\html", "/html")):
        return V(code, BAD, f"웹 루트가 기본 경로({p})를 사용함", b.block_id)
    return V(code, GOOD, f"웹 루트가 기본 경로가 아닌 별도 경로({p})로 설정됨", b.block_id)


@web_rule("nginx", "WEB-20")
def nx20w(R, code, b):
    cfg = _active_cfg(b)
    ssl_listen = [l for l in cfg if re.match(r"listen\s+.*ssl", l)]
    cert = [l for l in cfg if re.match(r"ssl_certificate\b", l)]
    if ssl_listen and cert:
        return V(code, GOOD, "listen ... ssl 과 ssl_certificate 설정이 활성화되어 있음", b.block_id)
    if any(re.match(r"listen\s", l) for l in cfg) or _count(b, r"listen 443 설정 수") is not None:
        return V(code, BAD, "SSL/TLS 설정(listen 443 ssl, ssl_certificate)이 활성화되어 있지 않음", b.block_id)
    return interview(code, "SSL/TLS 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-21")
def nx21w(R, code, b):
    cfg = _active_cfg(b)
    if any(re.search(r"(return|rewrite)\s+[^;]*https://", l) for l in cfg):
        return V(code, GOOD, "HTTP 요청을 HTTPS 로 리디렉션하는 설정이 있음", b.block_id)
    if _count(b, r"HTTPS redirect 설정 수") == 0 or any(re.match(r"listen\s", l) for l in cfg):
        return V(code, BAD, "HTTP 요청을 HTTPS 로 리디렉션하는 설정(return 301 https://)이 없음(웹 서버 앞단 장비에서 처리하는지 확인 필요)", b.block_id)
    return interview(code, "HTTPS 리디렉션 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("nginx", "WEB-26")
def nx26w(R, code, b):
    t = _text(b)
    acl = re.findall(r"([A-Za-z][\w ]*[\][\w .$-]+):\(([A-Z()]+)\)", t)
    if acl:
        users = [n for n, p in acl if re.search(r"(Users|Everyone|Authenticated Users)$", n.strip(), re.I)]
        if users:
            return V(code, BAD, f"로그 디렉터리에 일반 사용자 그룹({', '.join(sorted(set(u.strip() for u in users)))}) 권한이 있음", b.block_id)
        return V(code, GOOD, "로그 디렉터리 접근 권한이 SYSTEM/Administrators 등 관리 계정에만 있음", b.block_id)
    from .web_rules import WEB_RULES
    return WEB_RULES[(None, "WEB-26")](R, code, b)
