"""Cisco·Junos 이외의 네트워크 장비 설정 읽기: Radware Alteon(cfg/dump), Piolink PLOS(show running-config), Avaya/Nortel Passport.
설정을 '경로 값' 한 줄씩(평면 줄)으로 펼쳐 항목별 판정 룰이 같은 방식으로 찾을 수 있게 한다."""
import re

_ALTEON_HDR = re.compile(r"^/(?:c|cfg)/\S*")


def is_alteon(text: str) -> bool:
    return bool(re.search(r'^script start "Alteon', text, re.M)) or len(re.findall(r"^/c/(?:sys|l3|l2|port|slb)\b", text, re.M)) >= 4


def is_piolink(text: str) -> bool:
    return bool(re.search(r"^! Application switch configuration", text, re.M)) or (
        bool(re.search(r"^hostname \S+", text, re.M)) and bool(re.search(r"^management-access\s*$", text, re.M)) and bool(re.search(r"^! \w[\w-]* configuration", text, re.M)))


def is_passport(text: str) -> bool:
    return len(re.findall(r"^config (?:sys|cli|ethernet|snmp-v3|vlan|ip|diag)\b", text, re.M)) >= 3 or bool(re.search(r"Passport|ERS-?8\d{3}|\bERS 8", text[:5000]) and re.search(r"^(?:snmp-server|config) ", text, re.M))


def alteon_flatten(text: str):
    """'/c/경로 인수' 줄과 그 아래 들여쓴 설정 줄을 '경로 설정' 한 줄로 합친다. 배너(bannr / notice)는 본문을 따로 모은다."""
    out, banner = [], []
    path = None
    in_banner = False
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        l = raw.rstrip()
        if not l.strip():
            continue
        if re.match(r"^/\*\*\*\* The previous line must be a single", l.strip()):
            in_banner = False
            continue
        if re.match(r"^/\*", l.strip()):
            continue
        if in_banner:
            if l.strip() == ".":
                in_banner = False
            else:
                banner.append(l.strip())
            continue
        if l.startswith("/"):
            if l.startswith("/maint") or l == "/":
                path = None
                continue
            m = re.match(r"^(/(?:c|cfg)/\S+)(?:\s+(.*))?$", l)
            if m:
                path = re.sub(r"^/cfg/", "/c/", m.group(1))
                arg = (m.group(2) or "").strip()
                if re.search(r"/(add|apply)$", path):
                    out.append(f"{path} {arg}".strip())
                    path = None
                    continue
                out.append(f"{path} {arg}".strip())
                if arg and not re.search(r"/notice$", path):
                    path = f"{path} {arg}"
                if re.search(r"/notice$", path):
                    in_banner = True
                    path = None
            continue
        if path is None:
            continue
        s = l.strip()
        if s.startswith("bannr"):
            in_banner = True
            continue
        out.append(f"{path} {s}")
    return out, banner


def piolink_flatten(text: str):
    """들여쓰기 구조를 '상위 하위 설정' 한 줄로 펼친다. apply/exit 는 버린다."""
    lines = [l.rstrip() for l in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    lines = [l for l in lines if l.strip() and not l.strip().startswith("!")]
    out, stack = [], []
    for i, l in enumerate(lines):
        ind = len(l) - len(l.lstrip())
        t = l.strip()
        if t in ("apply", "exit"):
            continue
        while stack and stack[-1][0] >= ind:
            stack.pop()
        out.append(" ".join([s[1] for s in stack] + [t]))
        nxt = lines[i + 1] if i + 1 < len(lines) else ""
        if (len(nxt) - len(nxt.lstrip())) > ind and nxt.strip():
            stack.append((ind, t))
    return out


def piolink_users(text: str):
    """[(계정, 권한 레벨)] — 들여쓰기가 어긋난 'user X / level Y' 출력도 순서대로 짝짓는다."""
    users, cur = [], None
    for l in text.replace("\r", "").split("\n"):
        m = re.match(r"^\s*user (\S+)\s*$", l)
        if m:
            cur = [m.group(1), None]
            users.append(cur)
            continue
        m = re.match(r"^\s*level (\S+)\s*$", l)
        if m and cur is not None and cur[1] is None:
            cur[1] = m.group(1)
    return [tuple(u) for u in users]


def alteon_info(text: str):
    host = None
    m = re.search(r'^/c/sys/ssnmp\s*\n(?:\s+.*\n)*?\s+name "([^"]+)"', text, re.M)
    if m:
        host = m.group(1)
    if not host:
        m = re.search(r"^/\* (\S+)\s*$", text, re.M)
        host = m.group(1) if m and not m.group(1).startswith(("Configuration", "Version", "To", "it")) else None
    if not host:
        m = re.search(r"^>> (\S+) - ", text, re.M)
        host = m.group(1) if m else None
    ver = re.search(r"/\* Version (\S+?),", text)
    model = re.search(r'script start "(Alteon[^"]*)"', text)
    return host, (ver.group(1) if ver else None), (model.group(1) if model else None)
