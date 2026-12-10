"""Radware Alteon / Piolink PLOS / Passport 판정 룰(가이드의 장비별 점검 방법 기준).
설정은 '경로 값' 평면 줄(R.cfg.lines)로 판단한다. 설정 파일에 값이 출력되지 않는 것(해시 비밀번호의 기본값 여부 등)은 인터뷰."""
import re

from .base import BAD, GOOD, V, interview
from .net_rules import net_rule


def _g(R, pat):
    rx = re.compile(pat, re.I)
    return [l for l in R.cfg.lines if rx.search(l)]


def _cplx(c):
    cls = sum(bool(re.search(x, c)) for x in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    return len(c) >= 8 and cls >= 3


# ====================================================================== Alteon
@net_rule("alteon", "N-01")
def a01(R, code, b):
    if _g(R, r"^/c/sys/access/user admpw "):
        return V(code, GOOD, "관리자(admin) 비밀번호(admpw)가 변경되어 설정됨(해시로 저장되어 값 자체는 확인 불가)", b.block_id)
    return V(code, BAD, "관리자 비밀번호(admpw)가 설정에 없음(Alteon 설정 덤프는 변경한 값만 출력하므로 기본 비밀번호 admin 을 쓰는 상태)", b.block_id)


@net_rule("alteon", "N-02")
def a02(R, code, b):
    p = _g(R, r"^/c/sys/access/user/pwscrit ")
    ln = [int(m.group(1)) for l in p for m in [re.search(r" length (\d+)", l)] if m]
    ch = [l for l in p if re.search(r" chars ena", l)]
    if ln and ln[-1] >= 8 and ch:
        return V(code, GOOD, f"비밀번호 복잡성 정책(최소 길이 {ln[-1]}, 문자 종류 요구)이 설정됨", b.block_id)
    if p:
        return V(code, BAD, "비밀번호 복잡성 정책이 기준(8자 이상 + 문자 종류 요구)에 미달함: " + "; ".join(x.split(" ", 1)[1] for x in p)[:80], b.block_id)
    return V(code, BAD, "비밀번호 복잡성 정책(pwscrit)이 설정되어 있지 않음", b.block_id)


@net_rule("alteon", "N-04")
def a04(R, code, b):
    on = _g(R, r"^/c/sys/access/user/lockout lockout ena")
    th = [int(m.group(1)) for l in _g(R, r"^/c/sys/access/user/lockout threshld \d+") for m in [re.search(r"threshld (\d+)", l)] if m]
    if th:
        n = th[-1]
        return V(code, GOOD if 0 < n <= 5 else BAD, f"로그인 실패 임계값 {n}회" + ("(5회 이하)" if 0 < n <= 5 else "(5회 이하 필요)"), b.block_id)
    if on:
        return interview(code, "계정 잠금(lockout)이 활성화되어 있으나 임계값(threshld)이 설정에 출력되지 않음(기본값은 장비에서 확인 필요)", b.block_id)
    return V(code, BAD, "계정 잠금(lockout)과 로그인 실패 임계값이 설정되어 있지 않음", b.block_id)


@net_rule("alteon", "N-05")
def a05(R, code, b):
    users = {}
    for l in _g(R, r"^/c/sys/access/user/uid \d+ "):
        m = re.match(r"^/c/sys/access/user/uid (\d+) (\w+)\s*(.*)$", l)
        d = users.setdefault(m.group(1), {})
        d[m.group(2)] = m.group(3)
    users = {k: v for k, v in users.items() if "name" in v}
    classes = {v.get("cos", "user").strip() for v in users.values()}
    if len(users) >= 2 and len(classes) >= 2:
        return V(code, GOOD, f"계정별 권한 등급이 구분됨({', '.join(sorted(classes))})", b.block_id)
    if len(users) >= 2:
        return V(code, BAD, f"계정 {len(users)}개가 모두 같은 권한 등급({', '.join(classes)})임", b.block_id)
    return interview(code, "사용자 계정이 1개 이하: 관리자가 1명인지 확인 필요", b.block_id)


@net_rule("alteon", "N-06")
def a06(R, code, b):
    m = [l for l in _g(R, r"^/c/sys/access/mgmt/add ") if not re.search(r"add 0\.0\.0\.0 0\.0\.0\.0", l)]
    if m:
        return V(code, GOOD, f"관리 접속 허용 IP 가 지정됨({len(m)}건, 예: {m[0].split('add ', 1)[1][:40]})", b.block_id)
    return V(code, BAD, "관리 접속 허용 IP(/cfg/sys/access/mgmt)가 설정되어 있지 않음", b.block_id)


@net_rule("alteon", "N-07")
def a07(R, code, b):
    m = [int(re.search(r" idle (\d+)", l).group(1)) for l in _g(R, r"^/c/sys idle \d+")]
    if m:
        n = m[-1]
        return V(code, GOOD if 0 < n <= 10 else BAD, f"idle 타임아웃 {n}분" + ("(10분 이하)" if 0 < n <= 10 else "(10분 이하 필요)"), b.block_id)
    return V(code, GOOD, "idle 타임아웃 설정이 출력되지 않음(Alteon 기본값 5분, 10분 이하)", b.block_id)


@net_rule("alteon", "N-08")
def a08(R, code, b):
    tel = _g(R, r"^/c/sys/access/(tnet|telnet)\b.*(ena|on)\b")
    ssh = _g(R, r"^/c/sys/access/sshd/(on|ena)\b")
    if tel:
        return V(code, BAD, "Telnet 접속이 활성화됨(" + tel[0].split(" ", 1)[-1][:30] + ")", b.block_id)
    if ssh:
        return V(code, GOOD, "SSH 활성화(sshd on), Telnet 활성화 설정 없음", b.block_id)
    return interview(code, "SSH 활성화 설정(/sys/sshd on)을 확인하지 못함", b.block_id)


@net_rule("alteon", "N-10")
def a10(R, code, b):
    bn = [t for k, t in R.cfg.banners if t.strip()]
    if not bn:
        return V(code, BAD, "로그온 경고 메시지(banner/notice)가 설정되어 있지 않음", b.block_id)
    if re.search(r"alteon|radware|version|\b\d+\.\d+\.\d+\b", bn[0], re.I):
        return V(code, BAD, "경고 메시지에 장비/버전 정보가 노출됨", b.block_id)
    return V(code, GOOD, "로그온 경고 메시지가 설정됨", b.block_id)


@net_rule("alteon", "N-11")
def a11(R, code, b):
    h = _g(R, r"^/c/sys/syslog hst\d ")
    if h:
        return V(code, GOOD, f"원격 syslog 서버가 설정됨({h[0].split(' ', 2)[2][:40]})", b.block_id)
    return V(code, BAD, "원격 syslog 서버(/cfg/sys/syslog host)가 설정되어 있지 않음", b.block_id)


@net_rule(None, "N-12")
def a12(R, code, b):
    v = getattr(R.cfg, "version", None)
    return interview(code, f"장비 버전 {v or '(확인 불가)'}: 설정 파일만으로 최신 보안 패치 적용 여부를 알 수 없음 — 패치 적용 정책·벤더 권고 이행 여부 확인 필요", b.block_id)


@net_rule("alteon", "N-15")
def a15(R, code, b):
    on = _g(R, r"^/c/sys/ntp on\b")
    srv = _g(R, r"^/c/sys/ntp prisrv ")
    if on and srv:
        return V(code, GOOD, f"NTP 서버가 설정됨({srv[0].split('prisrv ')[1]})", b.block_id)
    return V(code, BAD, "NTP 서버(/cfg/sys/ntp on + prisrv)가 설정되어 있지 않음", b.block_id)


def _snmp_access(R):
    m = _g(R, r"^/c/sys/access snmp \w")
    return re.search(r"snmp (\w)", m[-1]).group(1).lower() if m else None


@net_rule("alteon", "N-17")
def a17(R, code, b):
    acc = _snmp_access(R)
    if acc in (None, "d"):
        return V(code, GOOD, "SNMP 접근이 비활성화되어 있음(/cfg/sys/access snmp 미설정 또는 disabled)", b.block_id)
    return interview(code, f"SNMP 접근이 {'read-only' if acc == 'r' else 'read-write'} 로 활성화되어 있음: 사용 목적이 없으면 비활성화해야 하므로 사용 여부 확인 필요", b.block_id)


@net_rule("alteon", "N-18")
def a18(R, code, b):
    acc = _snmp_access(R)
    if acc in (None, "d"):
        return V(code, GOOD, "SNMP 가 비활성화되어 있음", b.block_id)
    rc = [re.search(r'rcomm "([^"]*)"', l).group(1) for l in _g(R, r'^/c/sys/ssnmp rcomm "')]
    wc = [re.search(r'wcomm "([^"]*)"', l).group(1) for l in _g(R, r'^/c/sys/ssnmp wcomm "')]
    v3 = bool(_g(R, r"^/c/sys/ssnmp/snmpv3/usm"))
    if not rc and not wc:
        return V(code, BAD, "SNMP 가 활성화되어 있으나 community string(rcomm)이 설정에 없음: Alteon 덤프는 기본값을 출력하지 않으므로 기본 community(public)를 사용 중" + ("(SNMPv3 사용자는 별도 설정됨)" if v3 else ""), b.block_id)
    weak = [c for c in rc + wc if c.lower() in ("public", "private") or not _cplx(c)]
    if weak:
        return V(code, BAD, f"SNMP community string 이 복잡성 기준(3종류 이상, 8자 이상)에 맞지 않음: {', '.join(weak[:3])}", b.block_id)
    return V(code, GOOD, f"SNMP community string {len(rc + wc)}개가 복잡성 기준을 만족함", b.block_id)


@net_rule("alteon", "N-19")
def a19(R, code, b):
    acc = _snmp_access(R)
    if acc in (None, "d"):
        return V(code, GOOD, "SNMP 가 비활성화되어 있음", b.block_id)
    sn = [l for l in _g(R, r"^/c/sys/access/mgmt/add ") if re.search(r"\bsnmp\b", l)]
    if sn:
        return V(code, GOOD, f"SNMP 접근이 허용 IP 로 제한됨(mgmt 접근 정책 {len(sn)}건)", b.block_id)
    return V(code, BAD, "SNMP 가 활성화되어 있으나 SNMP 접근을 제한하는 관리 접속 허용 IP(mgmt add … snmp)가 없음", b.block_id)


@net_rule("alteon", "N-20")
def a20(R, code, b):
    acc = _snmp_access(R)
    wc = _g(R, r'^/c/sys/ssnmp wcomm "')
    wv = [l for l in _g(R, r'^/c/sys/ssnmp/snmpv3/access \d+ wview "') if not re.search(r'wview "(none|)"', l)]
    if acc == "w" or wc or wv:
        why = "access read-write" if acc == "w" else "wcomm 설정" if wc else "SNMPv3 그룹에 write view 부여(" + wv[0].split("wview ", 1)[1] + ")"
        return V(code, BAD, f"SNMP 쓰기 권한이 허용됨({why})", b.block_id)
    return V(code, GOOD, "SNMP 접근이 읽기 전용이거나 비활성화되어 있음", b.block_id)


@net_rule("alteon", "N-24")
def a24(R, code, b):
    allp = sorted({int(re.search(r"add (\d+)", l).group(1)) for l in _g(R, r"^/c/sys/access/port/add \d+")})
    if not allp:
        return interview(code, "설정에서 포트 목록을 확인하지 못함", b.block_id)
    cfg = {}
    for l in _g(R, r"^/c/port \d+ "):
        m = re.match(r"^/c/port (\d+) (\S+)", l)
        cfg.setdefault(int(m.group(1)), set()).add(m.group(2))
    unused = [p for p in allp if "dis" not in cfg.get(p, set()) and not (cfg.get(p, set()) & {"name", "pvid", "tag"})]
    if unused:
        return V(code, BAD, f"구성상 미사용으로 보이는(이름/VLAN 없음) 포트 {len(unused)}개가 비활성화(dis)되지 않음: {', '.join(map(str, unused[:8]))}", b.block_id)
    return V(code, GOOD, f"포트 {len(allp)}개 중 미사용으로 보이는 활성 포트가 없음", b.block_id)


@net_rule("alteon", "N-29")
def a29(R, code, b):
    if _g(R, r"^/c/sys/?\s*bootp (ena|on)") or _g(R, r"^/c/sys/bootp (ena|on)"):
        return V(code, BAD, "BOOTP 가 활성화됨", b.block_id)
    if _g(R, r"bootp (dis|off)"):
        return V(code, GOOD, "BOOTP 가 비활성화됨", b.block_id)
    return interview(code, "BOOTP 설정이 덤프에 출력되지 않음(기본값은 장비 버전에서 확인 필요)", b.block_id)


@net_rule("alteon", "N-31")
def a31(R, code, b):
    if _g(R, r"^/c/l3/frwd dirbr (ena|on)"):
        return V(code, BAD, "Directed broadcast(dirbr)가 활성화됨", b.block_id)
    if _g(R, r"^/c/l3/frwd dirbr (dis|off)"):
        return V(code, GOOD, "Directed broadcast 가 비활성화됨", b.block_id)
    return interview(code, "dirbr 설정이 덤프에 출력되지 않음(기본값은 장비 버전에서 확인 필요)", b.block_id)


# ====================================================================== Piolink PLOS
@net_rule("piolink", "N-01")
def p01(R, code, b):
    u = R.cfg.users
    if not u:
        return V(code, BAD, "관리자 계정 설정이 없음", b.block_id)
    return interview(code, f"계정 {len(u)}개({', '.join(n for n, _ in u[:4])}): 비밀번호가 설정 파일에 출력되지 않아 기본 비밀번호 변경 여부를 확인할 수 없음", b.block_id)


@net_rule("piolink", "N-02")
def p02(R, code, b):
    return interview(code, "Piolink 설정에 비밀번호 복잡성 정책 항목이 없음: 기관 정책에 맞는 비밀번호를 사용하는지 확인 필요", b.block_id)


@net_rule("piolink", "N-04")
def p04(R, code, b):
    t = _g(R, r"(login[- ]?(fail|lock|retry)|max[- ]?fail|account[- ]?lock|lockout)")
    t = [l for l in t if not l.startswith(("radius", "tacacs"))]
    if t:
        return interview(code, f"로그인 실패 관련 설정이 있음({t[0][:50]}): 임계값 5회 이하인지 확인 필요", b.block_id)
    return V(code, BAD, "로그인 실패 임계값(계정 잠금) 설정이 없음", b.block_id)


@net_rule("piolink", "N-05")
def p05(R, code, b):
    u = R.cfg.users
    levels = {lv or "?" for _, lv in u}
    if len(u) >= 2 and len(levels) >= 2:
        return V(code, GOOD, f"계정별 권한 레벨이 구분됨({', '.join(sorted(levels))})", b.block_id)
    if len(u) >= 2:
        return V(code, BAD, f"계정 {len(u)}개가 모두 같은 최고 권한({', '.join(levels)})임", b.block_id)
    return interview(code, "사용자 계정이 1개 이하: 관리자가 1명인지 확인 필요", b.block_id)


def _pio_rules(R):
    """security access rule 목록: [{'proto','src','port','policy'}]"""
    rules, cur = [], None
    for l in R.cfg.raw.replace("\r", "").split("\n"):
        m = re.match(r"^\s*rule (\d+)\s*$", l)
        if m:
            cur = {"id": m.group(1)}
            rules.append(cur)
            continue
        if cur is not None:
            m = re.match(r"^\s*(protocol|source-ip|destination-port|policy|status)\s+(\S.*)$", l)
            if m:
                cur[m.group(1)] = m.group(2).strip()
            elif re.match(r"^\s*(security|access|!)", l) is None and re.match(r"^\S", l):
                cur = None
    return rules


def _pio_default(R):
    m = re.search(r"^\s*default-policy (\w+)", R.cfg.raw, re.M)
    return m.group(1) if m else None


@net_rule("piolink", "N-06")
def p06(R, code, b):
    rules = _pio_rules(R)
    ssh = [r for r in rules if re.search(r"\b(22|7008|ssh)\b|^\d+$", r.get("destination-port", "")) is not None or r.get("protocol") == "all"]
    acc = [r for r in rules if r.get("policy") == "accept" and r.get("source-ip") not in (None, "0.0.0.0/0") and r.get("status", "enable") == "enable"]
    dflt = _pio_default(R)
    tel = _g(R, r"^management-access telnet status enable")
    if dflt == "deny" and acc:
        return V(code, GOOD, f"시스템 접근 정책이 기본 차단(default-policy deny)이고 허용 IP {len(acc)}건만 허용됨", b.block_id)
    if acc and dflt != "deny":
        return V(code, BAD, "허용 IP 규칙은 있으나 기본 정책이 차단(deny)이 아니라 다른 IP 도 접근할 수 있음", b.block_id)
    return V(code, BAD, "시스템 접근 제어(security access 규칙, 기본 정책 deny)가 설정되어 있지 않음", b.block_id)


@net_rule("piolink", "N-07")
def p07(R, code, b):
    m = _g(R, r"^terminal timeout \d+")
    if not m:
        return V(code, BAD, "terminal timeout 이 설정되어 있지 않음", b.block_id)
    n = int(m[-1].split()[-1])
    return V(code, GOOD if 0 < n <= 10 else BAD, f"terminal timeout {n}분" + ("(10분 이하)" if 0 < n <= 10 else "(10분 이하 필요)"), b.block_id)


@net_rule("piolink", "N-08")
def p08(R, code, b):
    tel = _g(R, r"^management-access telnet status enable")
    ssh = _g(R, r"^management-access ssh status enable")
    if tel:
        return V(code, BAD, "Telnet 관리 접속이 활성화됨", b.block_id)
    if ssh:
        return V(code, GOOD, "SSH 만 활성화(telnet 비활성)", b.block_id)
    return interview(code, "management-access 의 ssh/telnet 상태를 확인하지 못함", b.block_id)


@net_rule("piolink", "N-10")
def p10(R, code, b):
    bn = [t for k, t in R.cfg.banners if t.strip()]
    if not bn:
        return V(code, BAD, "로그온 경고 메시지(banner)가 설정되어 있지 않음", b.block_id)
    return V(code, GOOD, "로그온 경고 메시지(banner)가 설정됨", b.block_id)


@net_rule("piolink", "N-11")
def p11(R, code, b):
    on = _g(R, r"^logging server-status enable")
    srv = _g(R, r"^logging server \d+\.\d+\.\d+\.\d+")
    if on and srv:
        return V(code, GOOD, f"원격 로그 서버가 설정됨({srv[0].split()[2]})", b.block_id)
    return V(code, BAD, "원격 로그 서버(logging server)가 설정되어 있지 않음", b.block_id)


@net_rule("piolink", "N-13")
def p13(R, code, b):
    return interview(code, "Piolink 설정에 로깅 버퍼 크기 항목이 없음: 저장되는 로그량 대비 버퍼 용량을 장비에서 확인 필요", b.block_id)


@net_rule("piolink", "N-17")
def p17(R, code, b):
    if _g(R, r"^snmp status enable"):
        return interview(code, "SNMP 서비스가 활성화되어 있음: 사용 목적이 없으면 비활성화해야 하므로 사용 여부 확인 필요", b.block_id)
    return V(code, GOOD, "SNMP 서비스가 활성화되어 있지 않음", b.block_id)


@net_rule("piolink", "N-18")
def p18(R, code, b):
    if not _g(R, r"^snmp status enable"):
        return V(code, GOOD, "SNMP 가 비활성화되어 있음", b.block_id)
    comm = [l.split("community", 1)[1].split()[0] for l in _g(R, r"^snmp .*community \S+")]
    if not comm:
        return V(code, GOOD, "SNMP community string 을 쓰지 않음(SNMPv3 사용자만 설정)", b.block_id)
    weak = [c for c in comm if c.lower() in ("public", "private") or not _cplx(c)]
    if weak:
        return V(code, BAD, f"SNMP community string 이 복잡성 기준에 맞지 않음: {', '.join(weak[:3])}", b.block_id)
    return V(code, GOOD, f"SNMP community string {len(comm)}개가 복잡성 기준을 만족함", b.block_id)


@net_rule("piolink", "N-19")
def p19(R, code, b):
    if not _g(R, r"^snmp status enable"):
        return V(code, GOOD, "SNMP 가 비활성화되어 있음", b.block_id)
    rules = _pio_rules(R)
    snmp = [r for r in rules if "161" in r.get("destination-port", "") and r.get("policy") == "accept" and r.get("source-ip") not in (None, "0.0.0.0/0")]
    if snmp and _pio_default(R) == "deny":
        return V(code, GOOD, f"SNMP(161) 접근이 허용 IP 로 제한됨(기본 정책 deny, 규칙 {len(snmp)}건)", b.block_id)
    return V(code, BAD, "SNMP(161) 접근을 제한하는 접근 규칙(+ 기본 정책 deny)이 없음", b.block_id)


@net_rule("piolink", "N-20")
def p20(R, code, b):
    if not _g(R, r"^snmp status enable"):
        return V(code, GOOD, "SNMP 가 비활성화되어 있음", b.block_id)
    if _g(R, r"^snmp .*policy read-write"):
        return V(code, BAD, "SNMP 정책이 읽기/쓰기(read-write)로 설정됨", b.block_id)
    if _g(R, r"^snmp .*policy read-only"):
        return V(code, GOOD, "SNMP 정책이 읽기 전용(read-only)", b.block_id)
    return interview(code, "SNMP 가 활성화되어 있으나 정책(read-only/read-write)이 설정에 출력되지 않음: 장비에서 확인 필요", b.block_id)


@net_rule("piolink", "N-24")
def p24(R, code, b):
    ports = {m.group(1) for l in R.cfg.lines for m in [re.match(r"^port (ge\d+|xe\d+|fe\d+|te\d+) status", l)] if m}
    if not ports:
        return interview(code, "설정에서 물리 포트를 찾지 못함", b.block_id)
    dis = {m.group(1) for l in R.cfg.lines for m in [re.match(r"^port (\S+) status disable", l)] if m}
    desc = {m.group(1) for l in R.cfg.lines for m in [re.match(r"^port (\S+) description", l)] if m}
    inv = {p for l in R.cfg.lines for m in [re.match(r"^vlan \S+ port (\S+)", l)] if m for p in [m.group(1)]}
    trunk = {p for l in R.cfg.lines for m in [re.match(r"^trunk \d+ port (\S+)", l)] if m for p in m.group(1).split(",")}
    unused = sorted(p for p in ports if p not in dis and p not in desc and p not in inv and p not in trunk)
    if unused:
        return V(code, BAD, f"구성상 미사용으로 보이는(설명/VLAN 없음) 포트 {len(unused)}개가 비활성화(status disable)되지 않음: {', '.join(unused[:8])}", b.block_id)
    return V(code, GOOD, f"포트 {len(ports)}개 중 미사용으로 보이는 활성 포트가 없음", b.block_id)


# ====================================================================== Passport
@net_rule("passport", "N-01")
def pp01(R, code, b):
    return interview(code, "Passport 기본 계정(rwa, rw, ro 등)의 비밀번호는 설정 파일에서 변경 여부를 확인할 수 없음: 장비에서 확인 필요", b.block_id)


@net_rule("passport", "N-02")
def pp02(R, code, b):
    return interview(code, "Passport 의 비밀번호 복잡성 정책은 설정 파일로 확인할 수 없음: 기관 정책 준수 여부 확인 필요", b.block_id)


@net_rule("passport", "N-04")
def pp04(R, code, b):
    return interview(code, "Passport 로그인 실패 임계값 설정을 설정 파일에서 확인하지 못함: 장비에서 확인 필요", b.block_id)


@net_rule("passport", "N-06")
def pp06(R, code, b):
    pol = _g(R, r"access-policy")
    host = _g(R, r"access-policy.*host|policy \d+ .*host")
    if pol and host:
        return V(code, GOOD, "시스템 접근 정책(access-policy)이 설정되고 허용 호스트가 지정됨", b.block_id)
    if pol:
        return interview(code, "access-policy 가 있으나 허용 호스트(host) 지정을 확인하지 못함", b.block_id)
    return V(code, BAD, "시스템 접근 정책(config sys access-policy)이 설정되어 있지 않음", b.block_id)


def _pp_comm(R):
    out = []
    for l in _g(R, r"community"):
        m = re.search(r'community\s+(?:create\s+\d+\s+)?"?([^"\s]+)"?', l, re.I)
        if m and not re.match(r"^(create|commname)$", m.group(1), re.I):
            out.append((m.group(1), l))
    return out


@net_rule("passport", "N-17")
def pp17(R, code, b):
    if _g(R, r"snmp"):
        return interview(code, "SNMP 설정이 있음: 사용 목적이 없으면 비활성화해야 하므로 사용 여부 확인 필요", b.block_id)
    return V(code, GOOD, "SNMP 설정이 없음", b.block_id)


@net_rule("passport", "N-18")
def pp18(R, code, b):
    c = _pp_comm(R)
    if not c:
        return V(code, GOOD, "SNMP community string 설정이 없음", b.block_id)
    weak = [n for n, _ in c if n.lower() in ("public", "private") or not _cplx(n)]
    if weak:
        return V(code, BAD, f"SNMP community string 이 복잡성 기준에 맞지 않음: {', '.join(weak[:3])}", b.block_id)
    return V(code, GOOD, f"SNMP community string {len(c)}개가 복잡성 기준을 만족함", b.block_id)


@net_rule("passport", "N-19")
def pp19(R, code, b):
    if not _g(R, r"snmp"):
        return V(code, GOOD, "SNMP 설정이 없음", b.block_id)
    if _g(R, r"group-access|group-member|access-policy.*snmp|service snmp enable"):
        return interview(code, "SNMP 접근 제어 항목(group-access/access-policy)이 있음: 허용 대상의 적정성 확인 필요", b.block_id)
    return V(code, BAD, "SNMP 가 설정되어 있으나 접근을 제한하는 설정(snmp-v3 group-access / access-policy)이 없음", b.block_id)


@net_rule("passport", "N-20")
def pp20(R, code, b):
    rw = [l for l in _g(R, r"community|group-access") if re.search(r"\b(rw|rwa|read-write|write\s+\S+)\b", l, re.I)]
    if rw:
        return V(code, BAD, f"SNMP 쓰기 권한이 설정됨({rw[0][:60]})", b.block_id)
    if _g(R, r"snmp"):
        return interview(code, "SNMP 설정에서 쓰기 권한 여부를 단정할 수 없음: 권한(RO/RW) 확인 필요", b.block_id)
    return V(code, GOOD, "SNMP 설정이 없음", b.block_id)


@net_rule("passport", "N-31")
def pp31(R, code, b):
    on = _g(R, r"directed-broadcast\s+(enable|true)")
    off = _g(R, r"directed-broadcast\s+(disable|false)")
    if on:
        return V(code, BAD, "Directed broadcast 가 활성화된 VLAN/인터페이스가 있음", b.block_id)
    if off:
        return V(code, GOOD, "Directed broadcast 가 비활성화됨", b.block_id)
    return interview(code, "Directed broadcast 설정이 출력되지 않음: 기본값은 장비에서 확인 필요", b.block_id)
