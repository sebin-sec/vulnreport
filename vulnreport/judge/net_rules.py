"""네트워크 장비(N-01~N-38) 판정 룰. 기준은 KISA 2026 가이드의 판단 기준이며, 판정은 설정 파일의 명령어만으로 한다.
설정 파일만으로 알 수 없는 것(기관 정책, 실제 사용 여부, 패치 수준 등)은 인터뷰로 남긴다."""
import re

from .base import BAD, GOOD, V, interview

NET_RULES = {}       # (계열 또는 None, 코드) -> fn(R, code, block)


def net_rule(vendor, *codes):
    def deco(fn):
        for c in codes:
            NET_RULES[(vendor, c)] = fn
        return fn
    return deco


# Cisco type 7 복호화(가역 암호)
_XLAT = [0x64, 0x73, 0x66, 0x64, 0x3B, 0x6B, 0x66, 0x6F, 0x41, 0x2C, 0x2E, 0x69, 0x79, 0x65, 0x77, 0x72, 0x6B, 0x6C, 0x64, 0x4A, 0x4B, 0x44, 0x48, 0x53, 0x55, 0x42]


def type7(h: str):
    try:
        seed = int(h[:2])
        return "".join(chr(int(h[i:i + 2], 16) ^ _XLAT[(seed + (i - 2) // 2) % len(_XLAT)]) for i in range(2, len(h) - 1, 2))
    except (ValueError, IndexError):
        return None


_DEFAULT_PW = {"cisco", "admin", "password", "1234", "12345", "123456", "enable", "default", "manager", "public", "private", "root", "secret", "test", "changeme", "cisco123", "admin123"}


def _pw_entries(cfg):
    """(위치, 종류, 해시/평문 값) 목록. 종류: plain / type7 / hash."""
    out = []

    def add(where, rest):
        m = re.match(r"^(?:(\d)\s+)?(\S+)", rest)
        if not m:
            return
        t, v = m.group(1), m.group(2)
        out.append((where, "type7" if t == "7" else "plain" if t in (None, "0") else "hash", v))
    for l in cfg.globals:
        m = re.match(r"^enable password (?:level \d+ )?(.*)$", l)
        if m:
            add("enable password", m.group(1))
        m = re.match(r"^enable secret (?:level \d+ )?(.*)$", l)
        if m:
            out.append(("enable secret", "plain" if re.match(r"^0\s", m.group(1)) else "hash", m.group(1)))
        m = re.match(r"^username (\S+) .*?(password|secret) (.*)$", l)
        if m:
            if m.group(2) == "password":
                add(f"username {m.group(1)} password", m.group(3))
            else:
                out.append((f"username {m.group(1)} secret", "plain" if re.match(r"^0\s", m.group(3)) else "hash", m.group(3)))
    for h, body in cfg.sec(r"^line "):
        for b in body:
            m = re.match(r"^password (.*)$", b)
            if m:
                add(f"{h} password", m.group(1))
    return out


# ------------------------------------------------------------------ 1. 계정 관리
@net_rule("cisco", "N-01")
def c01(R, code, b):
    cfg = R.cfg
    pw = _pw_entries(cfg)
    probs, notes = [], []
    has_enable = any(w.startswith("enable") for w, _, _ in pw)
    if not has_enable and not cfg.gl(r"^aaa authentication enable"):
        probs.append("enable 비밀번호(enable secret/password)가 설정되어 있지 않음")
    for w, k, v in pw:
        plain = v if k == "plain" else type7(v) if k == "type7" else None
        if plain is not None and plain.strip('"').lower() in _DEFAULT_PW:
            probs.append(f"{w} 가 기본값/추측하기 쉬운 값({plain})")
    for h, body in cfg.sec(r"^line (con|vty|aux)"):
        if "no login" in body and not any(x.startswith(("login authentication",)) for x in body):
            probs.append(f"{h}: 'no login' 으로 인증 없이 접근 가능")
        elif any(x == "login" for x in body) and not any(x.startswith("password") for x in body):
            probs.append(f"{h}: 'login' 이지만 라인 비밀번호가 없음")
    if probs:
        return V(code, BAD, "; ".join(dict.fromkeys(probs))[:300], b.block_id)
    if any(k == "hash" for _, k, _ in pw):
        notes.append("해시로 저장된 비밀번호는 기본값 여부를 설정 파일만으로 확인할 수 없음")
    return V(code, GOOD, "enable/라인/사용자 인증이 설정되어 있고 기본값으로 보이는 비밀번호가 없음" + (f" ({'; '.join(notes)})" if notes else ""), b.block_id)


@net_rule("cisco", "N-02")
def c02(R, code, b):
    cfg = R.cfg
    ml = [int(m.group(1)) for l in cfg.globals for m in [re.match(r"^security passwords min-length (\d+)", l)] if m]
    weak = []
    for w, k, v in _pw_entries(cfg):
        plain = v if k == "plain" else type7(v) if k == "type7" else None
        if plain:
            p = plain.strip('"')
            cls = sum(bool(re.search(x, p)) for x in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
            if len(p) < 8 or cls < 3:
                weak.append(f"{w}({len(p)}자, {cls}종류)")
    if weak:
        return V(code, BAD, f"복잡성 기준(8자 이상, 3종류 이상)을 만족하지 않는 비밀번호가 사용됨: {', '.join(weak[:3])}", b.block_id)
    if not ml:
        return V(code, BAD, "비밀번호 복잡성/최소 길이 정책(security passwords min-length)이 설정되어 있지 않음", b.block_id)
    if ml[-1] < 8:
        return V(code, BAD, f"비밀번호 최소 길이 {ml[-1]}자(8자 이상 필요)", b.block_id)
    return V(code, GOOD, f"비밀번호 최소 길이 {ml[-1]}자 정책이 설정됨", b.block_id)


@net_rule("cisco", "N-03")
def c03(R, code, b):
    cfg = R.cfg
    pw = _pw_entries(cfg)
    enc = bool(cfg.gl(r"^service password-encryption"))
    plain = [w for w, k, _ in pw if k == "plain"]
    if plain and not enc:
        return V(code, BAD, f"암호화되지 않은 평문 비밀번호가 설정됨: {', '.join(plain[:4])}", b.block_id)
    if any(w == "enable password" for w, _, _ in pw) and not cfg.gl(r"^enable secret") and not enc:
        return V(code, BAD, "enable password 만 사용하고 password-encryption 도 꺼져 있음", b.block_id)
    if not pw and not enc:
        return V(code, BAD, "비밀번호 암호화 설정(enable secret/username secret/service password-encryption)이 없음", b.block_id)
    # service password-encryption 이 켜져 있으면 평문 비밀번호도 type 7 로 저장된다(running-config 기준)
    return V(code, GOOD, "비밀번호가 암호화되어 저장됨" + ("(service password-encryption 사용)" if enc else "(secret 해시 사용)"), b.block_id)


@net_rule("cisco", "N-04")
def c04(R, code, b):
    cfg = R.cfg
    m = next((re.match(r"^login block-for (\d+) attempts (\d+)", l) for l in cfg.globals if re.match(r"^login block-for \d+ attempts \d+", l)), None)
    f = next((re.match(r"^aaa local authentication attempts max-fail (\d+)", l) for l in cfg.globals if re.match(r"^aaa local authentication attempts max-fail \d+", l)), None)
    vals = [int(x.group(2)) for x in [m] if x] + [int(x.group(1)) for x in [f] if x]
    if not vals:
        return V(code, BAD, "로그인 실패 임계값(login block-for … attempts / aaa local authentication attempts max-fail)이 설정되어 있지 않음", b.block_id)
    if min(vals) > 5 or min(vals) == 0:
        return V(code, BAD, f"로그인 실패 임계값 {min(vals)}회(5회 이하 필요)", b.block_id)
    return V(code, GOOD, f"로그인 실패 임계값 {min(vals)}회(5회 이하)", b.block_id)


@net_rule("cisco", "N-05")
def c05(R, code, b):
    cfg = R.cfg
    users = [(m.group(1), int(m.group(2)) if m.group(2) else 1) for l in cfg.globals for m in [re.match(r"^username (\S+)(?: .*?privilege (\d+))?", l)] if m]
    aaa = bool(cfg.gl(r"^aaa authorization (exec|commands)")) or bool(cfg.gl(r"^privilege (exec|configure) level"))
    levels = {p for _, p in users}
    if aaa or (len(users) >= 2 and len(levels) >= 2):
        return V(code, GOOD, "계정/명령어별 권한 수준이 구분되어 있음" + (f"(계정 {len(users)}개, 권한 {sorted(levels)})" if users else "(AAA/privilege 명령어 사용)"), b.block_id)
    if len(users) >= 2 and levels == {15}:
        return V(code, BAD, f"계정 {len(users)}개가 모두 최고 권한(privilege 15)이고 명령어별 권한 구분이 없음", b.block_id)
    if len(users) >= 2:
        return V(code, BAD, f"계정 {len(users)}개의 권한이 같은 수준({sorted(levels)})이고 명령어별 권한 구분이 없음", b.block_id)
    return interview(code, "로컬 계정이 1개 이하이고 AAA/권한 수준 설정이 없음: 관리자가 1명인지 외부 인증(TACACS+/RADIUS)을 쓰는지 확인 필요", b.block_id)


# ------------------------------------------------------------------ 2. 접근 관리
def _acl_permits_only_any(cfg, acl):
    entries = []
    for h, body in cfg.sec(rf"^ip access-list \S+ {re.escape(acl)}$"):
        entries += [x for x in body if re.match(r"^(\d+\s+)?(permit|deny)", x)]
    entries += [l for l in cfg.globals if re.match(rf"^access-list {re.escape(acl)}\s+(permit|deny)", l)]
    if not entries:
        return None
    permits = [e for e in entries if re.search(r"\bpermit\b", e)]
    return bool(permits) and all(re.search(r"\bpermit\s+(ip\s+)?any\b|\bpermit\s+any\b", e) and not re.search(r"\bany\b.*\bany\b.*\beq\b", e) for e in permits)


@net_rule("cisco", "N-06")
def c06(R, code, b):
    cfg = R.cfg
    vty = cfg.sec(r"^line vty")
    if not vty:
        return interview(code, "설정에 VTY 라인(line vty)이 없음: 원격 접속 방식(NX-OS 등) 확인 필요", b.block_id)
    bad, ok = [], []
    for h, body in vty:
        ac = next((re.match(r"^(?:ip )?access-class (\S+)", x) for x in body if re.match(r"^(?:ip )?access-class \S+", x)), None)
        if not ac:
            bad.append(f"{h}: access-class 없음")
            continue
        acl = ac.group(1)
        anyonly = _acl_permits_only_any(cfg, acl)
        if anyonly is None:
            bad.append(f"{h}: access-class {acl} 가 정의되지 않음")
        elif anyonly:
            bad.append(f"{h}: ACL {acl} 이 any 만 허용")
        else:
            ok.append(f"{h} → ACL {acl}")
    if bad:
        return V(code, BAD, "VTY 접근을 제한하는 ACL 이 적용되지 않음: " + "; ".join(bad[:3]), b.block_id)
    return V(code, GOOD, "모든 VTY 라인에 접근 제한 ACL 이 적용됨(" + "; ".join(ok[:2]) + ")", b.block_id)


def _line_minutes(body):
    for x in body:
        m = re.match(r"^exec-timeout (\d+)(?: (\d+))?", x)
        if m:
            return int(m.group(1)) + (int(m.group(2)) / 60 if m.group(2) else 0)
    return None


@net_rule("cisco", "N-07")
def c07(R, code, b):
    cfg = R.cfg
    lines = cfg.sec(r"^line (con|vty|aux)")
    if not lines:
        return interview(code, "설정에 console/VTY/aux 라인이 없음", b.block_id)
    bad = []
    for h, body in lines:
        if h.startswith("line aux") and ("no exec" in body or "transport input none" in body):
            continue            # 차단된 AUX 포트는 세션이 열리지 않는다
        mins = _line_minutes(body)
        if mins is None:
            bad.append(f"{h}: exec-timeout 미설정")
        elif mins == 0:
            bad.append(f"{h}: exec-timeout 0(무제한)")
        elif mins > 10:
            bad.append(f"{h}: {mins:g}분(10분 초과)")
    if bad:
        return V(code, BAD, "세션 종료 시간이 10분 이하로 설정되지 않은 라인이 있음: " + "; ".join(bad[:4]), b.block_id)
    return V(code, GOOD, f"모든 라인({len(lines)}개)의 exec-timeout 이 10분 이하", b.block_id)


@net_rule("cisco", "N-08")
def c08(R, code, b):
    cfg = R.cfg
    vty = cfg.sec(r"^line vty")
    if not vty:
        return interview(code, "설정에 VTY 라인(line vty)이 없음", b.block_id)
    bad = []
    for h, body in vty:
        t = next((x for x in body if x.startswith("transport input")), None)
        if t is None:
            bad.append(f"{h}: transport input 미설정(기본값은 telnet 포함 허용)")
        elif re.search(r"\b(all|telnet)\b", t):
            bad.append(f"{h}: {t}")
        elif not re.search(r"\bssh\b|\bnone\b", t):
            bad.append(f"{h}: {t}")
    if bad:
        return V(code, BAD, "VTY 에서 평문 프로토콜(telnet)이 허용됨: " + "; ".join(bad[:3]), b.block_id)
    return V(code, GOOD, "모든 VTY 라인이 transport input ssh 만 허용함", b.block_id)


@net_rule("cisco", "N-09")
def c09(R, code, b):
    aux = R.cfg.sec(r"^line aux")
    if not aux:
        return V(code, GOOD, "설정에 보조(AUX) 포트 라인이 없음", b.block_id)
    off = [h for h, body in aux if "transport input none" in body or "no exec" in body]
    if len(off) == len(aux):
        return V(code, GOOD, "AUX 포트가 차단됨(transport input none / no exec)", b.block_id)
    return V(code, BAD, "AUX 포트가 차단되어 있지 않음(transport input none 또는 no exec 필요)", b.block_id)


@net_rule("cisco", "N-10")
def c10(R, code, b):
    cfg = R.cfg
    bn = [(k, t) for k, t in cfg.banners if t.strip()]
    if not bn:
        return V(code, BAD, "로그온 경고 메시지(banner motd/login/exec)가 설정되어 있지 않음", b.block_id)
    leak = [k for k, t in bn if re.search(r"\$\((hostname|domain)\)|\bcisco\b|ios|catalyst|\b\d+\.\d+\(\d+\)|\bversion\b|\bmodel\b", t, re.I)]
    if leak and len(leak) == len(bn):
        return V(code, BAD, f"경고 메시지에 장비/버전 정보가 노출됨(banner {', '.join(leak)})", b.block_id)
    return V(code, GOOD, f"경고 메시지가 설정됨(banner {', '.join(k for k, _ in bn)})", b.block_id)


@net_rule("cisco", "N-11")
def c11(R, code, b):
    h = [l for l in R.cfg.globals if re.match(r"^logging (host |server |\d+\.\d+\.\d+\.\d+|[A-Za-z][\w.-]*\.[\w.-]+$)", l) and not l.startswith(("logging buffered", "logging console", "logging monitor", "logging source", "logging facility", "logging trap", "logging on", "logging rate", "logging queue", "logging count", "logging history", "logging userinfo", "logging discriminator", "logging persistent", "logging synchronous"))]
    h += [l for l in R.cfg.globals if re.match(r"^logging host ", l) and l not in h]
    if h:
        return V(code, GOOD, f"원격 로그 서버가 설정됨({h[0][:50]})", b.block_id)
    return V(code, BAD, "원격 로그 서버(logging host)가 설정되어 있지 않음", b.block_id)


@net_rule(None, "N-12")
def c12(R, code, b):
    v = getattr(R.cfg, "version", None)
    return interview(code, f"장비 버전 {v or '(확인 불가)'}: 설정 파일만으로 최신 보안 패치 적용 여부를 알 수 없음 — 패치 적용 정책·벤더 권고 이행 여부 확인 필요", b.block_id)


# ------------------------------------------------------------------ 4. 로그 관리
@net_rule("cisco", "N-13")
def c13(R, code, b):
    m = next((re.match(r"^logging buffered(?: (\d+))?", l) for l in R.cfg.globals if re.match(r"^logging buffered", l)), None)
    if not m:
        return V(code, BAD, "로깅 버퍼(logging buffered)가 설정되어 있지 않음", b.block_id)
    size = int(m.group(1)) if m.group(1) else 4096
    if size < 16000:
        return V(code, BAD, f"로깅 버퍼 {size} 바이트(가이드 예시 16000 바이트 이상 필요)" + ("" if m.group(1) else " — 크기 미지정(기본 4096)"), b.block_id)
    return V(code, GOOD, f"로깅 버퍼 {size} 바이트(16000 바이트 이상)", b.block_id)


@net_rule("cisco", "N-14")
def c14(R, code, b):
    cfg = R.cfg
    if cfg.gl(r"^no logging on"):
        return V(code, BAD, "로깅이 비활성화됨(no logging on)", b.block_id)
    dest = cfg.gl(r"^logging buffered|^logging (host|server) |^logging \d+\.\d+\.\d+\.\d+")
    if not dest:
        return V(code, BAD, "로그 저장 대상(logging buffered / logging host)이 설정되어 있지 않음", b.block_id)
    trap = next((re.match(r"^logging trap (\S+)", l).group(1) for l in cfg.globals if re.match(r"^logging trap \S+", l)), None)
    lv = {"emergencies": 0, "alerts": 1, "critical": 2, "errors": 3, "warnings": 4, "notifications": 5, "informational": 6, "debugging": 7}
    lvl = lv.get(trap.lower()) if trap and not trap.isdigit() else (int(trap) if trap and trap.isdigit() else None)
    if lvl is not None and lvl < 6:
        return interview(code, f"logging trap 수준이 {trap}(가이드 예시는 informational): 로그 기록 정책의 수준과 일치하는지 확인 필요", b.block_id)
    return V(code, GOOD, "로깅이 활성화되어 있고 저장 대상이 설정됨" + (f"(trap {trap})" if trap else "(trap 기본 informational)"), b.block_id)


@net_rule("cisco", "N-15")
def c15(R, code, b):
    n = R.cfg.gl(r"^(ntp (server|peer)|sntp server|ntp (authentication|master))")
    srv = [l for l in n if re.match(r"^(ntp (server|peer)|sntp server)", l)]
    if srv:
        return V(code, GOOD, f"NTP 서버가 설정됨({srv[0][:50]})", b.block_id)
    return V(code, BAD, "NTP 서버(ntp server)가 설정되어 있지 않음", b.block_id)


@net_rule("cisco", "N-16")
def c16(R, code, b):
    t = [l for l in R.cfg.globals if re.match(r"^service timestamps log", l)]
    if any("datetime" in l for l in t):
        return V(code, GOOD, f"로그 timestamp 가 날짜/시간으로 설정됨({t[0][:60]})", b.block_id)
    if t:
        return V(code, BAD, f"로그 timestamp 가 datetime 이 아님({t[0][:60]})", b.block_id)
    return V(code, BAD, "로그 timestamp(service timestamps log datetime)가 설정되어 있지 않음", b.block_id)


# ------------------------------------------------------------------ 5. 기능 관리: SNMP
def _snmp(cfg):
    comms = []
    for l in cfg.globals:
        m = re.match(r"^snmp-server community (\S+)(?: view \S+)?(?: (RO|RW|ro|rw))?(?: (?:ipv6 \S+ )?(\S+))?\s*$", l)
        if m:
            comms.append((m.group(1), (m.group(2) or "RO").upper(), m.group(3)))
    v3 = [l for l in cfg.globals if re.match(r"^snmp-server (group|user) ", l)]
    others = [l for l in cfg.globals if re.match(r"^snmp-server (host|enable|location|contact|trap|traps)", l)]
    return comms, v3, others


@net_rule("cisco", "N-17")
def c17(R, code, b):
    comms, v3, oth = _snmp(R.cfg)
    if not comms and not v3 and not oth and not R.cfg.gl(r"^snmp-server\b"):
        return V(code, GOOD, "SNMP 서비스(snmp-server)가 설정되어 있지 않음(비활성화)", b.block_id)
    return interview(code, f"SNMP 서비스가 활성화되어 있음(community {len(comms)}개, v3 {len(v3)}개): 사용 목적이 없으면 비활성화해야 하므로 사용 여부 확인 필요", b.block_id)


@net_rule("cisco", "N-18")
def c18(R, code, b):
    comms, v3, _ = _snmp(R.cfg)
    if not comms:
        return V(code, GOOD, "SNMP community string 을 사용하지 않음" + ("(SNMPv3만 사용)" if v3 else "(SNMP 비활성화)"), b.block_id)
    weak = []
    for c, _, _ in comms:
        cls = sum(bool(re.search(x, c)) for x in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
        if c.lower() in ("public", "private") or len(c) < 8 or cls < 3:
            weak.append(c)
    if weak:
        return V(code, BAD, f"SNMP community string 이 복잡성 기준(3종류 이상, 8자 이상)에 맞지 않음: {', '.join(weak[:4])}", b.block_id)
    return V(code, GOOD, f"SNMP community string {len(comms)}개가 복잡성 기준을 만족함", b.block_id)


@net_rule("cisco", "N-19")
def c19(R, code, b):
    cfg = R.cfg
    comms, v3, oth = _snmp(cfg)
    if not comms and not v3:
        return V(code, GOOD, "SNMP 서비스가 설정되어 있지 않음" if not oth else "SNMP community 가 없음", b.block_id)
    noacl = [c for c, _, a in comms if not a]
    anyonly = [c for c, _, a in comms if a and _acl_permits_only_any(cfg, a)]
    undefined = [c for c, _, a in comms if a and _acl_permits_only_any(cfg, a) is None]
    if noacl or anyonly or undefined:
        return V(code, BAD, "SNMP 접근을 제한하는 ACL 이 적용되지 않은 community 가 있음: " + ", ".join((noacl + anyonly + undefined)[:4]), b.block_id)
    if comms:
        return V(code, GOOD, f"SNMP community {len(comms)}개 모두 접근 제한 ACL 이 적용됨", b.block_id)
    return interview(code, "SNMPv3 만 설정됨: 그룹/사용자별 접근 ACL(access) 적용 여부 확인 필요", b.block_id)


@net_rule("cisco", "N-20")
def c20(R, code, b):
    comms, v3, _ = _snmp(R.cfg)
    rw = [c for c, p, _ in comms if p == "RW"]
    views = {}
    for l in R.cfg.globals:
        m = re.match(r"^snmp-server view (\S+) (\S+) (included|excluded)", l)
        if m:
            views.setdefault(m.group(1), set()).add(m.group(3))
    wv = []
    for l in R.cfg.globals:
        m = re.match(r"^snmp-server group \S+ \S+ .*write (\S+)", l)
        if m and "included" in views.get(m.group(1), {"included"}):          # 정의된 view 가 전부 excluded 이면 실제로 쓸 수 있는 객체가 없다
            wv.append(l)
    if rw or wv:
        return V(code, BAD, "SNMP 쓰기 권한(RW)이 설정됨: " + ", ".join((rw or wv)[:3]), b.block_id)
    return V(code, GOOD, "SNMP community 권한이 모두 읽기 전용(RO)이거나 SNMP 를 사용하지 않음", b.block_id)


# ------------------------------------------------------------------ 5. 기능 관리: 서비스
@net_rule("cisco", "N-21")
def c21(R, code, b):
    t = R.cfg.gl(r"^(tftp-server |service tftp|feature tftp)")
    if t:
        return V(code, BAD, f"TFTP 서비스가 활성화되어 있음({t[0][:50]})", b.block_id)
    return V(code, GOOD, "TFTP 서버 설정(tftp-server)이 없음", b.block_id)


_PRIVATE = ["0.0.0.0", "10.0.0.0", "127.0.0.0", "169.254.0.0", "172.16.0.0", "192.168.0.0"]


def _acl_entries(cfg, name):
    ent = []
    for h, body in cfg.sec(rf"^ip access-list (?:extended |standard )?{re.escape(name)}$"):
        ent += body
    ent += [re.sub(rf"^access-list {re.escape(name)}\s+", "", l) for l in cfg.globals if re.match(rf"^access-list {re.escape(name)}\s+", l)]
    return [re.sub(r"^\d+\s+", "", e) for e in ent]


@net_rule("cisco", "N-22")
def c22(R, code, b):
    cfg = R.cfg
    urpf = [h for h, body in cfg.ifaces() if any(x.startswith("ip verify unicast") for x in body)]
    good = []
    for h, body in cfg.ifaces():
        for x in body:
            m = re.match(r"^ip access-group (\S+) in", x)
            if m:
                ent = " ".join(_acl_entries(cfg, m.group(1)))
                covered = [p for p in _PRIVATE if re.search(r"deny\s+ip\s+" + re.escape(p) + r"(?!\d)", ent)]
                if len(covered) >= len(_PRIVATE) - 1 and re.search(r"deny\s+ip\s+10\.0\.0\.0", ent) and re.search(r"deny\s+ip\s+192\.168\.0\.0", ent):
                    good.append(f"{h} ← ACL {m.group(1)}")
    if good:
        return V(code, GOOD, "사설/루프백 등 특수 용도 IP 를 차단하는 스푸핑 방지 ACL 이 인터페이스에 적용됨(" + "; ".join(good[:2]) + ")", b.block_id)
    if urpf:
        return V(code, GOOD, f"uRPF(ip verify unicast)로 스푸핑 방지 필터링이 적용됨({urpf[0]})", b.block_id)
    return V(code, BAD, "스푸핑 방지 필터링(사설/루프백 IP 차단 ACL 의 인터페이스 inbound 적용 또는 uRPF)이 설정되어 있지 않음(경계 장비가 아니면 해당 없음 — 확인)", b.block_id)


@net_rule("cisco", "N-23")
def c23(R, code, b):
    cfg = R.cfg
    f = []
    if cfg.gl(r"^ip tcp intercept"):
        f.append("TCP Intercept")
    if cfg.gl(r"^(mls )?rate-limit") or any(x.startswith(("rate-limit", "police")) for h, body in cfg.ifaces() for x in body):
        f.append("rate-limit")
    if any(re.match(r"^\s*police", x) for h, body in cfg.sec(r"^policy-map") for x in body):
        f.append("police(QoS 정책)")
    if any(x.startswith("service-policy") for h, body in cfg.sec(r"^control-plane") for x in body):
        f.append("CoPP")
    if f:
        return V(code, GOOD, "DDoS 방어 설정이 있음: " + ", ".join(f), b.block_id)
    return interview(code, "설정에 DDoS 방어 요소(TCP Intercept, rate-limit/police, CoPP)가 없음: 별도 DDoS 대응 장비 사용 여부 확인 필요", b.block_id)


def _phys(h):
    return re.search(r"^interface (?:(?:Fast|Gigabit|TenGigabit|Ten-Gigabit|Forty|Hundred)?Ethernet|Eth|Gi|Fa|Te|Serial|ATM|POS|FastEthernet|GigabitEthernet)", h, re.I) and not re.search(r"loopback|vlan|tunnel|null|port-channel|mgmt|\.\d+$", h, re.I)


@net_rule("cisco", "N-24")
def c24(R, code, b):
    cfg = R.cfg
    cand = []
    n = 0
    for h, body in cfg.ifaces():
        if not _phys(h):
            continue
        n += 1
        if "shutdown" in body:
            continue
        used = any(re.match(r"^(ip address \d|ipv6 address|switchport (mode|access|trunk)|channel-group|description|encapsulation|ip helper|ip unnumbered|vrf forwarding|ip vrf forwarding|no switchport)", x) for x in body)
        if not used:
            cand.append(h.replace("interface ", ""))
    if n == 0:
        return interview(code, "설정에서 물리 인터페이스를 찾지 못함", b.block_id)
    if cand:
        return V(code, BAD, f"구성상 사용하지 않는 것으로 보이는 인터페이스 {len(cand)}개가 shutdown 되어 있지 않음: {', '.join(cand[:5])}", b.block_id)
    return V(code, GOOD, f"물리 인터페이스 {n}개 중 미사용으로 보이는(주소/스위치포트/설명 없음) 활성 인터페이스가 없음", b.block_id)


@net_rule("cisco", "N-25")
def c25(R, code, b):
    i = bool(R.cfg.gl(r"^service tcp-keepalives-in"))
    o = bool(R.cfg.gl(r"^service tcp-keepalives-out"))
    if i and o:
        return V(code, GOOD, "TCP keepalive(in/out)가 설정됨", b.block_id)
    miss = [n for n, ok in (("tcp-keepalives-in", i), ("tcp-keepalives-out", o)) if not ok]
    return V(code, BAD, f"TCP keepalive 서비스가 설정되어 있지 않음({', '.join(miss)} 없음)", b.block_id)


def _ver_ge(cfg, major, minor):
    m = re.match(r"(\d+)\.(\d+)", cfg.version or "")
    return None if not m else (int(m.group(1)), int(m.group(2))) >= (major, minor)


@net_rule("cisco", "N-26")
def c26(R, code, b):
    cfg = R.cfg
    if cfg.gl(r"^(service finger|ip finger)\b"):
        return V(code, BAD, "Finger 서비스가 활성화됨", b.block_id)
    if cfg.gl(r"^no (service finger|ip finger)"):
        return V(code, GOOD, "Finger 서비스를 차단함(no service finger / no ip finger)", b.block_id)
    ok = _ver_ge(cfg, 12, 1)
    if ok:
        return V(code, GOOD, "Finger 서비스 설정이 없음(IOS 12.1(5) 이상은 기본 비활성화)", b.block_id)
    return interview(code, "Finger 차단 명령어가 없고 IOS 버전을 확인할 수 없음(12.1(5) 미만은 기본 활성화)", b.block_id)


@net_rule("cisco", "N-27")
def c27(R, code, b):
    cfg = R.cfg
    on = cfg.gl(r"^ip http (server|secure-server)$") + cfg.gl(r"^ip http secure-server")
    on = [l for l in dict.fromkeys(on)]
    if not on:
        return V(code, GOOD, "웹 관리 서비스(ip http server / secure-server)가 활성화되어 있지 않음", b.block_id)
    ac = cfg.gl(r"^ip http access-class")
    if ac:
        return V(code, GOOD, f"웹 서비스가 활성이나 허용 IP 로 제한됨({ac[0]})", b.block_id)
    return V(code, BAD, f"웹 서비스가 활성화되어 있고 접근 제한이 없음({', '.join(on[:2])})", b.block_id)


@net_rule("cisco", "N-28")
def c28(R, code, b):
    cfg = R.cfg
    on = cfg.gl(r"^service (tcp|udp)-small-servers")
    if on:
        return V(code, BAD, f"TCP/UDP small 서비스가 활성화됨({on[0]})", b.block_id)
    off = cfg.gl(r"^no service (tcp|udp)-small-servers")
    if off:
        return V(code, GOOD, "TCP/UDP small 서비스를 차단함", b.block_id)
    ok = _ver_ge(cfg, 12, 0)
    if ok:
        return V(code, GOOD, "small 서비스 설정이 없음(IOS 12.0 이상은 기본 비활성화)", b.block_id)
    return interview(code, "no service tcp/udp-small-servers 가 없고 IOS 버전을 확인할 수 없음", b.block_id)


@net_rule("cisco", "N-29")
def c29(R, code, b):
    cfg = R.cfg
    if cfg.gl(r"^no ip bootp server") or cfg.gl(r"^ip dhcp bootp ignore"):
        return V(code, GOOD, "BOOTP 서비스를 차단함", b.block_id)
    if cfg.gl(r"^ip bootp server"):
        return V(code, BAD, "BOOTP 서버가 활성화됨(ip bootp server)", b.block_id)
    return V(code, BAD, "BOOTP 차단 설정(no ip bootp server / ip dhcp bootp ignore)이 없음(IOS 기본값은 활성)", b.block_id)


@net_rule("cisco", "N-30")
def c30(R, code, b):
    cfg = R.cfg
    if cfg.gl(r"^no cdp run") or cfg.gl(r"^no feature cdp"):
        return V(code, GOOD, "CDP 를 전역에서 차단함(no cdp run)", b.block_id)
    ifs = [h for h, body in cfg.ifaces() if _phys(h)]
    if ifs and all("no cdp enable" in body for h, body in cfg.ifaces() if _phys(h)):
        return V(code, GOOD, "모든 물리 인터페이스에서 CDP 를 차단함(no cdp enable)", b.block_id)
    return V(code, BAD, "CDP 가 차단되어 있지 않음(no cdp run 없음, CDP 기본 활성)", b.block_id)


def _l3(cfg):
    return [(h, body) for h, body in cfg.ifaces() if any(re.match(r"^ip address \d", x) for x in body)]


@net_rule("cisco", "N-31")
def c31(R, code, b):
    cfg = R.cfg
    bad = [h.replace("interface ", "") for h, body in cfg.ifaces() if "ip directed-broadcast" in body or any(x.startswith("ip directed-broadcast ") for x in body)]
    if bad:
        return V(code, BAD, f"directed-broadcast 가 허용된 인터페이스: {', '.join(bad[:4])}", b.block_id)
    return V(code, GOOD, "directed-broadcast 가 허용된 인터페이스가 없음(IOS 12.0 이상 기본 차단)", b.block_id)


@net_rule("cisco", "N-32")
def c32(R, code, b):
    cfg = R.cfg
    if cfg.gl(r"^no ip source-route"):
        return V(code, GOOD, "source routing 을 차단함(no ip source-route)", b.block_id)
    return V(code, BAD, "source routing 차단 설정(no ip source-route)이 없음(IOS 기본값은 활성)", b.block_id)


@net_rule("cisco", "N-33")
def c33(R, code, b):
    l3 = [(h, body) for h, body in _l3(R.cfg) if not re.search(r"loopback|null", h, re.I)]
    if not l3:
        return interview(code, "IP 주소가 설정된 인터페이스가 없음", b.block_id)
    bad = [h.replace("interface ", "") for h, body in l3 if "no ip proxy-arp" not in body]
    if bad:
        return V(code, BAD, f"Proxy ARP 가 차단되지 않은 인터페이스 {len(bad)}개(기본 활성): {', '.join(bad[:5])}", b.block_id)
    return V(code, GOOD, f"IP 주소가 설정된 인터페이스 {len(l3)}개 모두 no ip proxy-arp", b.block_id)


@net_rule("cisco", "N-34")
def c34(R, code, b):
    l3 = [(h, body) for h, body in _l3(R.cfg) if not re.search(r"null", h, re.I)]
    if not l3:
        return interview(code, "IP 주소가 설정된 인터페이스가 없음", b.block_id)
    bad = []
    for h, body in l3:
        miss = [n for n in ("unreachables", "redirects") if f"no ip {n}" not in body]
        if miss:
            bad.append(f"{h.replace('interface ', '')}({'/'.join(miss)})")
    if bad:
        return V(code, BAD, f"ICMP unreachable/redirect 가 차단되지 않은 인터페이스 {len(bad)}개: {', '.join(bad[:4])}", b.block_id)
    return V(code, GOOD, f"IP 주소가 설정된 인터페이스 {len(l3)}개 모두 no ip unreachables/redirects", b.block_id)


@net_rule("cisco", "N-35")
def c35(R, code, b):
    if R.cfg.gl(r"^ip identd"):
        return V(code, BAD, "identd 서비스가 활성화됨(ip identd)", b.block_id)
    return V(code, GOOD, "identd 서비스가 활성화되어 있지 않음(설정이 없으면 기본 비활성화)", b.block_id)


@net_rule("cisco", "N-36")
def c36(R, code, b):
    if R.cfg.gl(r"^no ip domain[- ]lookup"):
        return V(code, GOOD, "Domain lookup 을 차단함(no ip domain-lookup)", b.block_id)
    return V(code, BAD, "Domain lookup 차단 설정(no ip domain-lookup)이 없음(기본 활성)", b.block_id)


@net_rule("cisco", "N-37")
def c37(R, code, b):
    cfg = R.cfg
    if cfg.gl(r"^no service pad"):
        return V(code, GOOD, "PAD 서비스를 차단함(no service pad)", b.block_id)
    if cfg.gl(r"^service pad"):
        return V(code, BAD, "PAD 서비스가 활성화됨(service pad)", b.block_id)
    return V(code, BAD, "PAD 차단 설정(no service pad)이 없음(기본 활성)", b.block_id)


@net_rule("cisco", "N-38")
def c38(R, code, b):
    bad = [h.replace("interface ", "") for h, body in R.cfg.ifaces() if "ip mask-reply" in body]
    if bad:
        return V(code, BAD, f"ICMP mask-reply 가 허용된 인터페이스: {', '.join(bad[:4])}", b.block_id)
    return V(code, GOOD, "ICMP mask-reply 가 허용된 인터페이스가 없음(설정이 없으면 기본 비활성화)", b.block_id)
