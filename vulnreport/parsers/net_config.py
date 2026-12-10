"""네트워크 장비 설정 파일(running-config / Junos configuration) 파서.
네트워크 장비는 설정 파일 자체가 결과 파일이다. 설정을 구조(전역 줄 / 인터페이스·라인 구역)로 읽고,
항목(N-xx)마다 관련 설정 줄을 '현황' 증거로 뽑아 둔다. 판정은 judge/net_*.py 가 구조화된 설정(R.cfg)으로 한다.

지원: Cisco IOS 계열 구문(IOS/IOS-XE/NX-OS 및 같은 구문을 쓰는 국산 장비), Juniper Junos(중괄호/set 형식).
"""
import os
import re

from .linux_kisa import Block, LinuxResult

_CISCO_MARK = re.compile(r"^(interface |line (?:con|vty|aux)|ip route |no ip |no service |service |snmp-server |logging |ntp |aaa |enable (?:secret|password)|username |access-list |banner |ip domain|spanning-tree|vlan \d)", re.M)
_JUNOS_SET = re.compile(r"^set (?:system|interfaces|protocols|snmp|firewall|security|routing-options|policy-options) ", re.M)


def vendor_of(text: str):
    from .net_vendors import is_alteon, is_passport, is_piolink
    if is_alteon(text):
        return "alteon"
    if is_piolink(text):
        return "piolink"
    if is_passport(text):
        return "passport"
    if len(_JUNOS_SET.findall(text)) >= 3 or (re.search(r"^system \{", text, re.M) and re.search(r"^\s+host-name \S+;", text, re.M)):
        return "juniper"
    if re.search(r"^hostname \S+", text, re.M) and len(_CISCO_MARK.findall(text)) >= 5:
        return "cisco"
    return None


def is_net_config(text: str) -> bool:
    return vendor_of(text) is not None


# ------------------------------------------------------------------ Junos: 중괄호 형식 -> set 줄
def junos_flatten(text: str):
    out, path = [], []
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    for raw in text.replace("\r\n", "\n").split("\n"):
        l = raw.strip()
        if not l or l.startswith(("#", "##")) or l.startswith("version "):
            continue
        if l.startswith("set "):
            l = re.sub(r"^set groups \S+ ", "set ", l)          # 이중화(RE0/RE1, member0) 그룹 설정은 장비 자체 설정으로 본다
            if l.startswith(("set apply-groups", "set groups ")):
                continue
            out.append(l)
            continue
        if l.endswith("{"):
            path.append(re.sub(r"^(inactive|protect):\s*", "", l[:-1].strip()))
            continue
        if l == "}":
            if path:
                path.pop()
            continue
        if l.endswith(";"):
            out.append("set " + " ".join(path + [l[:-1].strip()]))
    return out


# ------------------------------------------------------------------ Cisco 계열: 구역 나누기
def _extract_banners(lines):
    """banner <type> <구분문자> ... <구분문자> 여러 줄을 한 줄 'banner <type> <본문>' 으로 줄이고 (종류, 본문) 목록을 돌려준다."""
    out, banners, i = [], [], 0
    while i < len(lines):
        l = lines[i]
        m = re.match(r"^banner\s+(\S+)\s+(\S)(.*)$", l)
        if m:
            kind, d, rest = m.group(1), m.group(2), m.group(3)
            body = [rest]
            if d in rest:                       # 한 줄에서 닫힘: ^Ctext^C
                body = [rest.split(d, 1)[0]]
            else:
                i += 1
                while i < len(lines) and d not in lines[i]:
                    body.append(lines[i])
                    i += 1
                if i < len(lines):
                    body.append(lines[i].split(d, 1)[0])
            text = " ".join(x.strip() for x in body if x.strip())
            banners.append((kind, text))
            out.append(f"banner {kind} {text}")
        else:
            out.append(l)
        i += 1
    return out, banners


class NetConfig:
    def __init__(self, text: str, vendor: str):
        self.vendor = vendor
        self.raw = text.replace("\r\n", "\n").replace("\r", "\n")
        self.banners = []
        self.users = []
        if vendor in ("alteon", "piolink", "passport"):
            from . import net_vendors as nv
            self.sections = []
            self.version = None
            if vendor == "alteon":
                self.lines, bn = nv.alteon_flatten(self.raw)
                self.banners = [("notice", " ".join(bn))] if bn else []
                self.hostname, self.version, self.model = nv.alteon_info(self.raw)
            elif vendor == "piolink":
                self.lines = nv.piolink_flatten(self.raw)
                self.users = nv.piolink_users(self.raw)
                self.hostname = next((m.group(1) for l in self.lines for m in [re.match(r"^hostname (\S+)", l)] if m), None)
                vm = re.search(r"Application switch configuration \(v([\d.]+)\)", self.raw)
                self.version = vm.group(1) if vm else None
                bm = re.search(r'^banner "(.*)"\s*$', self.raw, re.M)
                self.banners = [("banner", bm.group(1))] if bm else []
            else:
                self.lines = [l.strip() for l in self.raw.split(chr(10)) if l.strip() and not l.strip().startswith("#")]
                m = re.search(r"^config sys set name (\S+)|^sys name (\S+)|^snmp-server name (\S+)", self.raw, re.M)
                self.hostname = next((g for g in (m.groups() if m else ()) if g), None)
            self.globals = self.lines
            return
        if vendor == "juniper":
            self.lines = junos_flatten(self.raw)
            self.sections = []          # [(header, [body])] — Junos 는 set 줄 평면 구조
            self.globals = self.lines
            self.hostname = next((m.group(1) for l in self.lines for m in [re.match(r"^set system host-name (\S+)", l)] if m), None)
            vm = re.search(r"^(?:set )?version (\S+?);?\s*$", self.raw, re.M)
            self.version = vm.group(1) if vm else None
            self.banners = [("login", m.group(1)) for l in self.lines for m in [re.match(r"^set system login message \"?(.*?)\"?$", l)] if m]
            return
        lines = [l.rstrip() for l in self.raw.split("\n")]
        lines, self.banners = _extract_banners(lines)
        self.globals, self.sections = [], []
        cur = None
        for l in lines:
            s = l.strip()
            if not s or s.startswith("!"):
                if not l.startswith(" "):
                    cur = None
                continue
            if l[0] not in " \t":
                cur = None
                if re.match(r"^(interface|line|ip access-list|class-map|policy-map|router|control-plane|vlan|aaa group|crypto|ip dhcp pool|route-map|vrf)\b", s):
                    cur = (s, [])
                    self.sections.append(cur)
                else:
                    self.globals.append(s)
            elif cur is not None:
                cur[1].append(s)
        self.lines = self.globals
        self.hostname = next((m.group(1) for l in self.globals for m in [re.match(r"^hostname (\S+)", l)] if m), None)
        vm = re.search(r"^version (\d+(?:\.\d+)*)", self.raw, re.M) or re.search(r"Version (\d+\.\d+(?:\(\w+\))?)", self.raw)
        self.version = vm.group(1) if vm else None

    # ---- 조회 도우미
    def gl(self, pat):
        """전역 줄 중 정규식에 맞는 것."""
        rx = re.compile(pat, re.I)
        return [l for l in self.globals if rx.search(l)]

    def sec(self, header_pat):
        rx = re.compile(header_pat, re.I)
        return [s for s in self.sections if rx.search(s[0])]

    def ifaces(self):
        return self.sec(r"^interface ")

    def lines_of(self, kind):
        return self.sec(rf"^line {kind}")

    def ip_of(self):
        """관리용으로 보이는 첫 IPv4 주소(Loopback → Vlan → 그 외 순)."""
        if self.vendor == "alteon":
            ips = [m.group(1) for l in self.lines for m in [re.match(r"^/c/l3/if \d+ addr (\d+\.\d+\.\d+\.\d+)", l)] if m]
            return ips[0] if ips else None
        if self.vendor == "piolink":
            for pat in (r"^interface mgmt ip (\d+\.\d+\.\d+\.\d+)", r"^interface (?:lan|wan) ip (\d+\.\d+\.\d+\.\d+)"):
                for l in self.lines:
                    m = re.match(pat, l)
                    if m:
                        return m.group(1)
            return None
        if self.vendor == "passport":
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", self.raw)
            return None
        if self.vendor == "juniper":
            for l in self.lines:
                m = re.match(r"^set interfaces \S+ unit \d+ family inet address (\d+\.\d+\.\d+\.\d+)", l)
                if m and not m.group(1).startswith("127."):
                    return m.group(1)
            return None
        best = None
        for h, body in self.ifaces():
            for b in body:
                m = re.match(r"^ip address (\d+\.\d+\.\d+\.\d+)\s+\d", b)
                if m:
                    rank = 0 if re.search(r"loopback", h, re.I) else 1 if re.search(r"vlan|mgmt|management", h, re.I) else 2
                    if best is None or rank < best[0]:
                        best = (rank, m.group(1))
        return best[1] if best else None


# ------------------------------------------------------------------ 항목별 '현황' 증거 줄
# (구역 종류, 줄 정규식): 구역 종류 None 은 전역 줄, 'line'/'iface'/'acl' 은 해당 구역 안의 줄(구역 머리글과 함께 출력)
_C_EXC = {
    "N-01": [(None, r"^(no )?enable (secret|password)|^username |^service password-encryption|^aaa authentication login"), ("line", r"^(login|no login|password|login authentication)\b")],
    "N-02": [(None, r"^security passwords|^security authentication|^aaa new-model|^password-policy|^passwd")],
    "N-03": [(None, r"^(no )?enable (secret|password)|^username |^service password-encryption"), ("line", r"^password\b")],
    "N-04": [(None, r"^login block-for|^aaa local authentication attempts|^login delay|^security authentication failure|^login on-failure")],
    "N-05": [(None, r"^username .*privilege|^privilege |^aaa authorization|^enable secret level|^username "), ("line", r"^privilege level")],
    "N-06": [("line", r"^(access-class|ip access-class)\b"), (None, r"^access-list \S+ ")],
    "N-07": [("line", r"^(exec-timeout|session-timeout)\b")],
    "N-08": [("line", r"^transport input\b"), (None, r"^ip ssh|^crypto key|^no ip ssh|^ip domain")],
    "N-09": [("auxline", r".*")],
    "N-10": [(None, r"^banner ")],
    "N-11": [(None, r"^(no )?logging (host|server|\d+\.|source|facility|trap|on)\b|^logging \d")],
    "N-12": [(None, r"^version |^boot system|^boot-start|^license")],
    "N-13": [(None, r"^(no )?logging buffered")],
    "N-14": [(None, r"^(no )?logging |^archive|^login on-")],
    "N-15": [(None, r"^(no )?(ntp|sntp) |^clock timezone")],
    "N-16": [(None, r"^(no )?service timestamps")],
    "N-17": [(None, r"^(no )?snmp-server")],
    "N-18": [(None, r"^snmp-server (community|user|group)")],
    "N-19": [(None, r"^snmp-server (community|group|user)|^snmp-server host")],
    "N-20": [(None, r"^snmp-server (community|group)")],
    "N-21": [(None, r"^(no )?tftp-server|^(no )?service tftp|^(no )?feature tftp")],
    "N-22": [("iface", r"^ip access-group .* in|^ip verify unicast"), (None, r"^access-list 1\d\d .*(deny|permit)"), ("acl", r".*")],
    "N-23": [(None, r"^ip tcp intercept|^rate-limit|^ip verify unicast|^mls rate-limit"), ("iface", r"^(rate-limit|service-policy|ip verify unicast|police)"), ("ctrl", r".*"), ("policy", r"^(police|class|rate)")],
    "N-24": [("ifaceall", r"^(shutdown|no shutdown|ip address|no ip address|switchport|description|channel-group)")],
    "N-25": [(None, r"^(no )?service tcp-keepalives")],
    "N-26": [(None, r"^(no )?service finger|^(no )?ip finger")],
    "N-27": [(None, r"^(no )?ip http ")],
    "N-28": [(None, r"^(no )?service (tcp|udp)-small-servers")],
    "N-29": [(None, r"^(no )?ip bootp|^ip dhcp bootp")],
    "N-30": [(None, r"^(no )?cdp run"), ("iface", r"^(no )?cdp enable")],
    "N-31": [("iface", r"^(no )?ip directed-broadcast")],
    "N-32": [(None, r"^(no )?ip source-route")],
    "N-33": [("iface", r"^(no )?ip proxy-arp")],
    "N-34": [("iface", r"^(no )?ip (unreachables|redirects)")],
    "N-35": [(None, r"^(no )?ip identd")],
    "N-36": [(None, r"^(no )?ip domain[- ]lookup|^(no )?ip name-server")],
    "N-37": [(None, r"^(no )?service pad")],
    "N-38": [("iface", r"^(no )?ip mask-reply")],
}

_J_EXC = {
    "N-01": r"^set system root-authentication|^set system login user",
    "N-02": r"^set system login password",
    "N-03": r"^set system root-authentication|^set system login user .* authentication",
    "N-04": r"^set system login retry-options",
    "N-05": r"^set system login (class|user)",
    "N-06": r"^set firewall|^set interfaces lo0|^set policy-options prefix-list|^set system services ssh .*(allow|connection)",
    "N-07": r"^set system login class .* idle-timeout",
    "N-08": r"^set system services (ssh|telnet|netconf|ftp|rlogin|rsh|web-management)",
    "N-09": r"^set system ports",
    "N-10": r"^set system login (message|announcement)",
    "N-11": r"^set system syslog (host|file)",
    "N-12": r"^set version",
    "N-14": r"^set system syslog",
    "N-15": r"^set system ntp",
    "N-17": r"^set snmp",
    "N-18": r"^set snmp (community|v3)",
    "N-19": r"^set snmp (community|client-list)",
    "N-20": r"^set snmp (community|v3)",
    "N-22": r"^set firewall|^set policy-options prefix-list|^set interfaces .* filter",
    "N-23": r"^set firewall .*(policer|then)|^set interfaces .*policer|^set system .*ddos",
    "N-24": r"^set interfaces .*(disable|address)",
    "N-26": r"^set system services finger",
    "N-29": r"^set forwarding-options helpers bootp",
    "N-32": r"^set chassis no-source-route",
    "N-33": r"^set interfaces .* proxy-arp",
    "N-34": r"^set (system no-redirects|interfaces .* no-redirects)",
}

_ALT_EXC = {
    "N-01": r"^/c/sys/access/user (admpw|usrpw)|^/c/sys/access/user/uid \d+ (name|ena)",
    "N-02": r"^/c/sys/access/user/pwscrit",
    "N-04": r"^/c/sys/access/user/lockout",
    "N-05": r"^/c/sys/access/user/uid \d+ (name|cos|ena)",
    "N-06": r"^/c/sys/access/mgmt/add",
    "N-07": r"^/c/sys idle",
    "N-08": r"^/c/sys/access/(sshd|tnet|telnet)",
    "N-10": r"^/c/sys (bannr)|^/c/sys/notice",
    "N-11": r"^/c/sys/syslog",
    "N-15": r"^/c/sys/ntp",
    "N-17": r"^/c/sys/access snmp|^/c/sys/ssnmp",
    "N-18": r"^/c/sys/ssnmp (rcomm|wcomm)",
    "N-19": r"^/c/sys/access/mgmt/add .*snmp|^/c/sys/access snmp",
    "N-20": r"^/c/sys/access snmp|^/c/sys/ssnmp (rcomm|wcomm)",
    "N-24": r"^/c/port \d+ |^/c/sys/access/port/add",
    "N-29": r"^/c/sys bootp|^/c/sys/bootp",
    "N-31": r"^/c/l3/frwd",
    "N-12": r"^/c/sys/ntp",
}
_PIO_EXC = {
    "N-01": r"^user ",
    "N-04": r"^(security|user).*(lock|fail|retry)|^tacacs-plus|^radius",
    "N-05": r"^user ",
    "N-06": r"^security access|^management-access",
    "N-07": r"^terminal timeout",
    "N-08": r"^management-access",
    "N-10": r"^banner",
    "N-11": r"^logging",
    "N-17": r"^snmp",
    "N-18": r"^snmp .*(community|user)",
    "N-19": r"^security access|^snmp status",
    "N-20": r"^snmp .*(policy|community|user)",
    "N-24": r"^port \S+ (status|description)|^vlan \S+ port|^trunk",
}
_PAS_EXC = {
    "N-01": r"^config cli|^cli password",
    "N-04": r"^config (sys|cli) .*(login|fail|retry|lock)",
    "N-06": r"^config sys access-policy|^access-policy",
    "N-17": r"snmp",
    "N-18": r"snmp.*community|community",
    "N-19": r"snmp-v3|access-policy",
    "N-20": r"snmp.*community|community|group-access",
    "N-31": r"directed-broadcast",
}

_CAP = 40


def _cisco_excerpt(cfg: NetConfig, code: str):
    out = []
    for kind, pat in _C_EXC.get(code, []):
        rx = re.compile(pat, re.I)
        if kind is None:
            out += [l for l in cfg.globals if rx.search(l)]
            continue
        if kind == "acl":
            secs = cfg.sec(r"^ip access-list ")
        elif kind == "ctrl":
            secs = cfg.sec(r"^control-plane")
        elif kind == "policy":
            secs = cfg.sec(r"^policy-map ")
        elif kind == "auxline":
            secs = cfg.sec(r"^line aux")
        elif kind == "line":
            secs = cfg.sec(r"^line (con|vty|aux)")
        else:
            secs = cfg.ifaces()
        for h, body in secs:
            hit = [b for b in body if rx.search(b)]
            if kind == "ifaceall":
                if hit or True:
                    if re.search(r"loopback|vlan|tunnel|null|port-channel|mgmt|management", h, re.I):
                        continue
                    out.append(h)
                    out += ["  " + b for b in hit]
            elif hit or kind in ("auxline", "ctrl"):
                out.append(h)
                out += ["  " + b for b in hit]
    return out


def _junos_excerpt(cfg: NetConfig, code: str):
    pat = _J_EXC.get(code)
    if not pat:
        return []
    rx = re.compile(pat)
    return [l for l in cfg.lines if rx.search(l)]


def _flat_excerpt(cfg: NetConfig, code: str):
    pat = {"alteon": _ALT_EXC, "piolink": _PIO_EXC, "passport": _PAS_EXC}[cfg.vendor].get(code)
    if not pat:
        return []
    rx = re.compile(pat, re.I)
    out = [l for l in cfg.lines if rx.search(l)]
    return [re.sub(r'("[0-9a-f]{20,}")', '"(해시 생략)"', l) for l in out]


def excerpt(cfg: NetConfig, code: str):
    lines = _junos_excerpt(cfg, code) if cfg.vendor == "juniper" else _flat_excerpt(cfg, code) if cfg.vendor in ("alteon", "piolink", "passport") else _cisco_excerpt(cfg, code)
    if code == "N-10":
        lines = [f"banner {k} {t}"[:200] for k, t in cfg.banners] or lines
    if len(lines) > _CAP:
        lines = lines[:_CAP] + [f"... (이하 {len(lines) - _CAP}줄 생략)"]
    return lines


def _junos_member_host(text: str, filename: str = ""):
    """Virtual Chassis/이중화 RE 설정은 한 파일에 구성원별 host-name 이 여러 개 있다(구성원마다 같은 설정을 받음).
    그중 어느 장비에서 받은 파일인지는 파일 이름, 없으면 CLI 프롬프트(user@host>)로 고른다. 설정에 있는 이름 중에서만 고른다."""
    cands = []
    for m in re.finditer(r"^set groups \S+ system host-name (\S+)", text, re.M):
        if m.group(1) not in cands:
            cands.append(m.group(1))
    if len(cands) < 2:
        return None
    stem = re.sub(r"\.\w+$", "", os.path.basename(filename or ""))
    hit = [c for c in cands if re.search(rf"(?<![A-Za-z0-9]){re.escape(c)}(?![A-Za-z0-9])", stem)]
    if hit:
        return max(hit, key=len)
    pm = re.search(r"^\S+@([\w.-]+)[>#%]", text, re.M)
    if pm and pm.group(1) in cands:
        return pm.group(1)
    return None


def parse_text(text: str, filename: str = ""):
    from ..data.kisa_net import ITEMS
    vendor = vendor_of(text)
    if vendor is None:
        return None
    cfg = NetConfig(text, vendor)
    blocks = {}
    for code, (title, _a, _r) in ITEMS.items():
        ev = excerpt(cfg, code) or ["(설정 파일에서 이 항목과 관련된 명령어를 찾지 못함)"]
        blocks[code] = Block(code, title, [], [code], [], ev, None, "\n".join(ev))
    r = LinuxResult(None, None, None, blocks, dict(blocks), fmt="unit")
    r.net = True
    r.cfg = cfg
    r.product = vendor
    host = cfg.hostname
    if vendor == "juniper":
        host = _junos_member_host(text, filename) or host
    if not host and filename:
        m = re.match(r"^(.+?)[_.-](?:config|running|conf|cfg)", filename, re.I)
        host = m.group(1) if m else re.sub(r"\.\w+$", "", filename)
    r.hostname = host
    r.ip = cfg.ip_of()
    label = {"cisco": "Cisco IOS ", "juniper": "Junos ", "alteon": "Alteon ", "piolink": "Piolink PLOS ", "passport": "Passport "}[vendor]
    r.os_version = label + (cfg.version or "")
    r.os_version = r.os_version.strip()
    r.text = text
    return r


def read_file(path: str) -> str:
    raw = open(path, "rb").read()
    for enc in ("utf-8-sig", "cp949"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")
