"""AIX / HP-UX / Solaris 판정 룰 7: 결과 파일이 자체 표기로만 판정해 두는 항목(U-06, 09, 10, 11, 13, 15, 49~51, 61, 65)을 같은 기준으로 증거에서 판단."""
import re

from .base import BAD, GOOD, perm_octal, V, interview
from .rules_legacy_unix import _ls, _t, lrule


@lrule("U-06")
def u06(R, code, b, os):
    t = _t(b)
    su = _ls(t, "/usr/bin/su") or _ls(t, "/usr/sbin/su") or _ls(t, "/bin/su")
    sg = re.findall(r"sugroups\s*=\s*(\S+)", t)
    grp = [g.strip('"') for g in sg if g.strip('"') and g.strip('"').upper() != "ALL"]
    if os == "aix":
        if grp:
            return V(code, GOOD, f"su 사용이 특정 그룹으로 제한됨(sugroups={grp[-1]})", b.block_id)
        return interview(code, "sugroups 가 ALL 이거나 제한 그룹이 없음: su 사용 제한 방법(그룹/권한 4750) 확인 필요", b.block_id)
    if su:
        bits = perm_octal(su[0])
        if "s" in su[0][:4].lower() and not bits & 0o007:
            return V(code, GOOD, f"su 파일 권한 {su[0]}: 특정 그룹만 사용 가능(4750 이하)", b.block_id)
        if bits & 0o007:
            return V(code, BAD, f"su 파일에 일반 사용자 실행 권한이 있음({su[0]})", b.block_id)
    return interview(code, "su 명령 제한 증거를 확인하지 못함", b.block_id)


@lrule("U-09")
def u09(R, code, b, os):
    t = _t(b)
    if re.search(r"구성원이 존재하지 않는 그룹이 발견되지 않았습니다", t):
        return V(code, GOOD, "구성원이 없는 불필요한 그룹이 없음", b.block_id)
    g = [l.split(":")[0] for l in t.split("\n") if re.match(r"^[\w.-]+:[^:]*:\d+:\s*$", l)]
    if g:
        return V(code, BAD, f"구성원이 없는 그룹이 존재함: {', '.join(g[:6])}", b.block_id)
    return interview(code, "그룹 점검 결과를 증거에서 확인하지 못함", b.block_id)


@lrule("U-10")
def u10(R, code, b, os):
    t = _t(b)
    if re.search(r"동일한 UID를 사용하는 계정이 발견되지 않았습니다", t):
        return V(code, GOOD, "동일한 UID 를 사용하는 계정이 없음", b.block_id)
    dup = re.findall(r"^\s*UID=(\d+)\s*->\s*(\S+)", t, re.M)
    if dup:
        uids = sorted({u for u, _ in dup})
        return V(code, BAD, f"동일한 UID 를 공유하는 계정이 존재함(UID {', '.join(uids[:4])})", b.block_id)
    return interview(code, "중복 UID 점검 결과를 증거에서 확인하지 못함", b.block_id)


@lrule("U-11")
def u11(R, code, b, os):
    t = _t(b)
    rows = [l.split(":") for l in t.split("\n") if re.match(r"^[\w.-]+:[^:]*:\d+:\d+:", l) and len(l.split(":")) >= 7]
    if not rows:
        return interview(code, "로그인이 필요하지 않은 시스템 계정 목록을 증거에서 확인하지 못함", b.block_id)
    bad = [r[0] for r in rows if not re.search(r"false|nologin", r[6])]
    if bad:
        return V(code, BAD, f"로그인 쉘이 부여된 시스템 계정이 있음: {', '.join(bad[:6])}", b.block_id)
    return V(code, GOOD, f"시스템 계정 {len(rows)}개 모두 false/nologin 쉘임", b.block_id)


@lrule("U-13")
def u13(R, code, b, os):
    t = _t(b)
    cfg = re.findall(r"pwd_algorithm\s*=\s*(\S+)", t, re.I)
    if cfg:
        algo = cfg[-1].lower()
        if re.search(r"sha(256|384|512)|ssha(256|512)", algo):
            return V(code, GOOD, f"비밀번호 암호화 알고리즘 {cfg[-1]}(SHA-2 이상)", b.block_id)
        return V(code, BAD, f"비밀번호 암호화 알고리즘 {cfg[-1]}(SHA-2 미만)", b.block_id)
    if re.search(r"login\.cfg 파일에 패스워드가 안전한 SHA-2 이상 알고리즘으로 설정되어 있지 않습니다", t):
        return V(code, BAD, "login.cfg 에 SHA-2 이상 암호화 알고리즘(pwd_algorithm)이 설정되어 있지 않음", b.block_id)
    if re.search(r"login\.cfg 파일에 패스워드가 SHA-(256|512) 암호화 정책 설정", t):
        return V(code, GOOD, "login.cfg 에 SHA-2 암호화 정책이 설정됨", b.block_id)
    return interview(code, "비밀번호 암호화 알고리즘을 증거에서 확인하지 못함", b.block_id)


@lrule("U-15")
def u15(R, code, b, os):
    t = _t(b)
    if re.search(r"소유자가 존재하지 않는 파일이 발견되지 않았습니다", t):
        return V(code, GOOD, "소유자가 존재하지 않는 파일/디렉터리가 없음", b.block_id)
    rows = re.findall(r"^\s*(\d+)\s*=>\s*(\S+)", t, re.M)
    n = re.search(r"총\s*(\d+)\s*개 파일", t)
    if rows or n:
        return V(code, BAD, f"소유자가 존재하지 않는 파일이 있음({n.group(1) + '개, ' if n else ''}예: {rows[0][1] if rows else ''}): UID 숫자 소유자 여부는 /etc/passwd 대조 필요", b.block_id)
    return interview(code, "소유자 없는 파일 점검 결과를 증거에서 확인하지 못함", b.block_id)


def _dns_off(t):
    return bool(re.search(r"DNS Service \(named\)가 비활성화|현재 동작 중인 DNS\(named\) 프로세스가 없습니다|DNS Service Disable", t))


@lrule("U-49")
def u49(R, code, b, os):
    t = _t(b)
    if _dns_off(t) and not re.search(r"named 자동 실행 설정이 활성화", t):
        return V(code, GOOD, "DNS(named) 서비스를 사용하지 않음", b.block_id)
    ver = re.search(r"BIND\s+(\d+)\.(\d+)\.(\d+)", t)
    if ver:
        return interview(code, f"BIND {'.'.join(ver.groups())} 사용 중: 최신 보안 패치 적용 여부는 벤더 공지와 대조해 확인 필요", b.block_id)
    return interview(code, "DNS 서비스가 동작 또는 자동 실행 설정됨: 버전/패치 확인 필요", b.block_id)


@lrule("U-50")
def u50(R, code, b, os):
    t = _t(b)
    running = re.search(r"DNS 프로세스 동작 중|자동 실행 설정 발견", t)
    if not running and re.search(r"동작 중인 DNS\(named\) 프로세스가 없습니다", t):
        return V(code, GOOD, "DNS(named) 서비스를 사용하지 않음", b.block_id)
    xf = [l.strip() for l in t.split("\n") if re.search(r"allow-transfer|xfrnets", l, re.I) and not l.strip().startswith(("#", "☞"))]
    if running and xf:
        if any(re.search(r"\bany\b|\*", l) for l in xf):
            return V(code, BAD, "Zone Transfer 가 모든 호스트(any)에 허용됨", b.block_id)
        return V(code, GOOD, "Zone Transfer 를 지정된 호스트에만 허용함", b.block_id)
    if running:
        return V(code, BAD, "DNS 가 동작하나 allow-transfer/xfrnets 설정이 없어 Zone Transfer 제한이 없음", b.block_id)
    return interview(code, "DNS Zone Transfer 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-51")
def u51(R, code, b, os):
    t = _t(b)
    if re.search(r"DNS Service Disable", t) and not re.search(r"^\s*\S+\s+\S*\s*.*\/S\d+named", t, re.M):
        return V(code, GOOD, "DNS(named) 서비스를 사용하지 않음", b.block_id)
    upd = [l.strip() for l in t.split("\n") if re.search(r"allow-update", l) and not l.strip().startswith(("#", "☞", "[", "/etc"))]
    if upd:
        if any(re.search(r"\bany\b", l) for l in upd):
            return V(code, BAD, "동적 업데이트(allow-update)가 모든 호스트(any)에 허용됨", b.block_id)
        if any(re.search(r"\{\s*none\s*;", l) for l in upd):
            return V(code, GOOD, "동적 업데이트가 허용되지 않음(allow-update { none; })", b.block_id)
        return interview(code, "allow-update 가 설정됨: 허용 대상의 적정성 확인 필요", b.block_id)
    return interview(code, "DNS 동작 중: 동적 업데이트 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-61")
def u61(R, code, b, os):
    t = _t(b)
    if re.search(r"SNMP Service Disable", t):
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    v3 = re.findall(r"^\s*(?:createUser|rouser|rwuser)\b[^\n]*", t, re.M | re.I)
    v12 = re.findall(r"^\s*(?:com2sec|community|rocommunity|rwcommunity)\b[^\n]*", t, re.M | re.I)
    if v12 and not v3:
        return interview(code, "SNMP v1/v2c community 만 설정됨: 접근 제어(허용 소스/OID 범위) 확인 필요", b.block_id)
    if v3:
        return V(code, GOOD, "SNMPv3 사용자(createUser/rouser/rwuser)로 접근 제어가 설정됨", b.block_id)
    return interview(code, "SNMP 접근 제어 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-65")
def u65(R, code, b, os):
    t = _t(b)
    if re.search(r"NTP\(xntpd\) Service Disable|NTP[^\n]*Service Disable", t):
        return V(code, BAD, "NTP(xntpd) 서비스가 동작하지 않아 시각 동기화가 설정되어 있지 않음", b.block_id)
    servers = re.findall(r"^\s*(?:server|peer)\s+(\S+)", t, re.M)
    if re.search(r"Service Status: \[ACTIVE\]", t, re.I):
        if servers or re.search(r"^\s*[*+o]\S+\s+\S+\s+\d+", t, re.M):
            return V(code, GOOD, "NTP 서비스가 동작하고 동기화 서버가 설정됨" + (f"({servers[0]})" if servers else ""), b.block_id)
        return interview(code, "NTP 서비스는 동작하나 동기화 서버 설정을 확인하지 못함", b.block_id)
    return interview(code, "NTP 상태를 증거에서 확인하지 못함", b.block_id)
