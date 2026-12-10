"""Juniper Junos 판정 룰(가이드의 Junos 점검 방법 기준). 설정은 set 형식으로 펼친 줄(R.cfg.lines)로 판단한다."""
import re

from .base import BAD, GOOD, V, interview
from .net_rules import net_rule


def _g(R, pat):
    rx = re.compile(pat)
    return [l for l in R.cfg.lines if rx.search(l)]


@net_rule("juniper", "N-01")
def j01(R, code, b):
    plain = _g(R, r"^set system (root-authentication|login user \S+ authentication) plain-text-password")
    enc = _g(R, r"^set system (root-authentication|login user \S+ authentication) (encrypted-password|ssh-)")
    if enc or plain:
        return V(code, GOOD, "root/사용자 인증이 설정됨(설정 파일에서는 기본값 여부를 확인할 수 없어 인증 설정 존재로 판단)", b.block_id)
    return V(code, BAD, "root 계정 비밀번호(root-authentication)가 설정되어 있지 않음", b.block_id)


@net_rule("juniper", "N-02")
def j02(R, code, b):
    m = _g(R, r"^set system login password minimum-length (\d+)")
    n = int(re.search(r"(\d+)$", m[0]).group(1)) if m else None
    if n is None:
        return V(code, BAD, "비밀번호 복잡성 정책(system login password minimum-length 등)이 설정되어 있지 않음", b.block_id)
    if n < 8:
        return V(code, BAD, f"비밀번호 최소 길이 {n}자(8자 이상 필요)", b.block_id)
    return V(code, GOOD, f"비밀번호 최소 길이 {n}자 정책이 설정됨", b.block_id)


@net_rule("juniper", "N-03")
def j03(R, code, b):
    if _g(R, r"plain-text-password"):
        return V(code, BAD, "평문 비밀번호(plain-text-password)가 설정됨", b.block_id)
    return V(code, GOOD, "Junos 는 비밀번호를 암호화(encrypted-password)하여 저장함", b.block_id)


@net_rule("juniper", "N-04")
def j04(R, code, b):
    m = _g(R, r"^set system login retry-options tries-before-disconnect (\d+)")
    if not m:
        return V(code, BAD, "로그인 실패 임계값(retry-options tries-before-disconnect)이 설정되어 있지 않음", b.block_id)
    n = int(re.search(r"(\d+)$", m[0]).group(1))
    return V(code, GOOD if 0 < n <= 5 else BAD, f"로그인 실패 임계값 {n}회" + ("(5회 이하)" if 0 < n <= 5 else "(5회 이하 필요)"), b.block_id)


@net_rule("juniper", "N-05")
def j05(R, code, b):
    classes = {re.search(r"class (\S+)", l).group(1) for l in _g(R, r"^set system login user \S+ class \S+")}
    if len(classes) >= 2 or any(c not in ("super-user",) for c in classes):
        return V(code, GOOD, f"계정별 권한 클래스가 구분됨({', '.join(sorted(classes))})", b.block_id)
    return interview(code, "모든 계정이 super-user 클래스이거나 계정 구분이 없음: 관리자가 1명인지 확인 필요", b.block_id)


@net_rule("juniper", "N-06")
def j06(R, code, b):
    lo = _g(R, r"^set interfaces lo0 unit \d+ family inet filter input (\S+)")
    if lo:
        name = lo[0].split()[-1]
        if _g(R, rf"^set firewall family inet filter {re.escape(name)} term .*(source-address|source-prefix-list)"):
            return V(code, GOOD, f"lo0 에 접근 제한 방화벽 필터({name})가 적용됨", b.block_id)
        return interview(code, f"lo0 에 필터({name})가 적용되었으나 접근 허용 IP 조건을 확인하지 못함", b.block_id)
    if _g(R, r"^set system services ssh .*(allow|connection-limit)"):
        return interview(code, "SSH 접근 제한 보조 설정만 있음: 허용 IP 제한 여부 확인 필요", b.block_id)
    return V(code, BAD, "VTY(원격 접속) 접근을 제한하는 방화벽 필터가 lo0 에 적용되어 있지 않음", b.block_id)


@net_rule("juniper", "N-07")
def j07(R, code, b):
    t = [int(re.search(r"idle-timeout (\d+)", l).group(1)) for l in _g(R, r"^set system login class \S+ idle-timeout \d+")]
    cls = {re.search(r"class (\S+)", l).group(1) for l in _g(R, r"^set system login user \S+ class \S+")}
    if not t:
        return V(code, BAD, "login class 에 idle-timeout 이 설정되어 있지 않음", b.block_id)
    if min(t) > 10 or max(t) > 10 or 0 in t:
        return V(code, BAD, f"idle-timeout {max(t)}분(10분 이하 필요)", b.block_id)
    return V(code, GOOD, f"idle-timeout {max(t)}분(10분 이하)", b.block_id)


@net_rule("juniper", "N-08")
def j08(R, code, b):
    if _g(R, r"^set system services telnet"):
        return V(code, BAD, "Telnet 서비스가 활성화됨(system services telnet)", b.block_id)
    if _g(R, r"^set system services ssh"):
        return V(code, GOOD, "SSH 만 허용(telnet 미설정)", b.block_id)
    return interview(code, "SSH/Telnet 서비스 설정을 확인하지 못함", b.block_id)


@net_rule("juniper", "N-09")
def j09(R, code, b):
    if _g(R, r"^set system ports auxiliary disable"):
        return V(code, GOOD, "AUX 포트가 비활성화됨", b.block_id)
    return V(code, BAD, "AUX 포트 비활성화(system ports auxiliary disable)가 설정되어 있지 않음", b.block_id)


@net_rule("juniper", "N-10")
def j10(R, code, b):
    m = _g(R, r"^set system login (message|announcement) ")
    if m:
        return V(code, GOOD, "로그인 경고 메시지(system login message)가 설정됨", b.block_id)
    return V(code, BAD, "로그온 경고 메시지(system login message)가 설정되어 있지 않음", b.block_id)


@net_rule("juniper", "N-11")
def j11(R, code, b):
    h = _g(R, r"^set system syslog host ")
    if h:
        return V(code, GOOD, f"원격 로그 서버가 설정됨({h[0][:60]})", b.block_id)
    return V(code, BAD, "원격 로그 서버(system syslog host)가 설정되어 있지 않음", b.block_id)


@net_rule("juniper", "N-14")
def j14(R, code, b):
    if _g(R, r"^set system syslog (file|host) "):
        return V(code, GOOD, "syslog 로깅 대상(file/host)이 설정됨", b.block_id)
    return V(code, BAD, "syslog 로깅 설정(system syslog)이 없음", b.block_id)


@net_rule("juniper", "N-15")
def j15(R, code, b):
    if _g(R, r"^set system ntp (server|peer|boot-server) "):
        return V(code, GOOD, "NTP 서버가 설정됨", b.block_id)
    return V(code, BAD, "NTP 서버(system ntp server)가 설정되어 있지 않음", b.block_id)


def _jcomms(R):
    out = {}
    for l in _g(R, r"^set snmp community "):
        m = re.match(r"^set snmp community (\S+)(?: (.*))?$", l)
        d = out.setdefault(m.group(1), {"auth": None, "acl": False})
        rest = m.group(2) or ""
        if "authorization" in rest:
            d["auth"] = rest.split("authorization")[1].strip()
        if re.search(r"client-list-name|clients", rest):
            d["acl"] = True
    return out


@net_rule("juniper", "N-17")
def j17(R, code, b):
    if not _g(R, r"^set snmp "):
        return V(code, GOOD, "SNMP 서비스가 설정되어 있지 않음(비활성화)", b.block_id)
    return interview(code, "SNMP 서비스가 설정되어 있음: 사용 목적이 없으면 비활성화해야 하므로 사용 여부 확인 필요", b.block_id)


@net_rule("juniper", "N-18")
def j18(R, code, b):
    c = _jcomms(R)
    if not c:
        return V(code, GOOD, "SNMP community string 을 사용하지 않음", b.block_id)
    weak = [n for n in c if n.strip('"').lower() in ("public", "private") or len(n.strip('"')) < 8
            or sum(bool(re.search(x, n)) for x in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]")) < 3]
    if weak:
        return V(code, BAD, f"SNMP community string 이 복잡성 기준에 맞지 않음: {', '.join(weak[:4])}", b.block_id)
    return V(code, GOOD, f"SNMP community string {len(c)}개가 복잡성 기준을 만족함", b.block_id)


@net_rule("juniper", "N-19")
def j19(R, code, b):
    c = _jcomms(R)
    if not c:
        return V(code, GOOD, "SNMP community 를 사용하지 않음", b.block_id)
    noacl = [n for n, d in c.items() if not d["acl"]]
    if noacl:
        return V(code, BAD, f"SNMP 접근 제한(client-list)이 없는 community: {', '.join(noacl[:4])}", b.block_id)
    return V(code, GOOD, "모든 SNMP community 에 접근 제한(client-list)이 적용됨", b.block_id)


@net_rule("juniper", "N-20")
def j20(R, code, b):
    c = _jcomms(R)
    rw = [n for n, d in c.items() if d["auth"] and "write" in d["auth"]]
    if rw:
        return V(code, BAD, f"SNMP 쓰기 권한(read-write)이 설정된 community: {', '.join(rw[:4])}", b.block_id)
    return V(code, GOOD, "SNMP community 권한이 읽기 전용(read-only)", b.block_id)


@net_rule("juniper", "N-22")
def j22(R, code, b):
    lo = _g(R, r"^set interfaces \S+ unit \d+ family inet filter input ")
    pl = _g(R, r"^set policy-options prefix-list \S+ (10\.0\.0\.0/8|192\.168\.0\.0/16|127\.0\.0\.0/8)")
    if lo and len(pl) >= 2:
        return V(code, GOOD, "사설/루프백 IP 대역 prefix-list 와 인터페이스 입력 필터가 설정됨", b.block_id)
    return V(code, BAD, "스푸핑 방지 필터링(사설/루프백 대역 prefix-list + 인터페이스 입력 필터)이 설정되어 있지 않음(경계 장비가 아니면 해당 없음 — 확인)", b.block_id)


@net_rule("juniper", "N-23")
def j23(R, code, b):
    if _g(R, r"policer|ddos-protection|syn-flood|screen"):
        return V(code, GOOD, "DDoS 방어 요소(policer/ddos-protection/screen)가 설정됨", b.block_id)
    return interview(code, "설정에 DDoS 방어 요소가 없음: 별도 DDoS 대응 장비 사용 여부 확인 필요", b.block_id)


@net_rule("juniper", "N-24")
def j24(R, code, b):
    ifs = {m.group(1) for l in R.cfg.lines for m in [re.match(r"^set interfaces (\S+) ", l)] if m and not re.match(r"lo0|fxp|me0|irb|vme", m.group(1))}
    if not ifs:
        return interview(code, "설정에서 물리 인터페이스를 찾지 못함", b.block_id)
    dis = {m.group(1) for l in R.cfg.lines for m in [re.match(r"^set interfaces (\S+) disable$", l)] if m}
    unused = [i for i in ifs if i not in dis and not any(re.match(rf"^set interfaces {re.escape(i)} (unit \d+ (family|description|vlan-id)|description|unit \d+ )", l) or re.match(rf"^set interfaces {re.escape(i)} (description|ether-options|gigether-options)", l) for l in R.cfg.lines)]
    if unused:
        return V(code, BAD, f"구성상 미사용으로 보이는 인터페이스가 disable 되어 있지 않음: {', '.join(unused[:5])}", b.block_id)
    return V(code, GOOD, "미사용으로 보이는 활성 인터페이스가 없음", b.block_id)


@net_rule("juniper", "N-26")
def j26(R, code, b):
    if _g(R, r"^set system services finger"):
        return V(code, BAD, "Finger 서비스가 활성화됨", b.block_id)
    return V(code, GOOD, "Finger 서비스 설정(system services finger)이 없음", b.block_id)


@net_rule("juniper", "N-29")
def j29(R, code, b):
    if _g(R, r"^set forwarding-options helpers bootp"):
        return V(code, BAD, "BOOTP 릴레이(forwarding-options helpers bootp)가 설정됨", b.block_id)
    return V(code, GOOD, "BOOTP 관련 설정이 없음", b.block_id)


@net_rule("juniper", "N-32")
def j32(R, code, b):
    if _g(R, r"^set chassis no-source-route"):
        return V(code, GOOD, "source routing 이 차단됨(chassis no-source-route)", b.block_id)
    return V(code, GOOD, "source routing 설정 없음(Junos 8.5 이후 기본 비활성화)", b.block_id)


@net_rule("juniper", "N-33")
def j33(R, code, b):
    p = _g(R, r"^set interfaces \S+ unit \d+ .*proxy-arp")
    if p:
        return V(code, BAD, f"Proxy ARP 가 활성화됨({p[0][:60]})", b.block_id)
    return V(code, GOOD, "Proxy ARP 설정이 없음(기본 비활성화)", b.block_id)


@net_rule("juniper", "N-34")
def j34(R, code, b):
    if _g(R, r"^set system no-redirects") or _g(R, r"^set interfaces .* no-redirects"):
        return V(code, GOOD, "ICMP redirect 가 차단됨(no-redirects)", b.block_id)
    return V(code, BAD, "ICMP redirect 차단(no-redirects)이 설정되어 있지 않음", b.block_id)
