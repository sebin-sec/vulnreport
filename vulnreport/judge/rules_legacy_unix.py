"""AIX / HP-UX / Solaris 판정 룰. 각 OS 의 설정 파일·명령 출력(ls, /etc/security/user, /etc/default/login 등)을 읽는다.
결과 파일에 적힌 양호/취약 표기는 판정에 쓰지 않고, 증거 원문만으로 판단한다. 증거가 모자라면 인터뷰."""
import re

from .base import BAD, GOOD, V, ev_lines, interview, perm_octal

LEGACY_OS = ("aix", "hpux", "solaris")
LEGACY = {}      # code -> fn(R, code, b, os)


def _t(b):
    return "\n".join(ev_lines(b))


def lrule(*codes):
    def deco(fn):
        for c in codes:
            LEGACY[c] = fn
        return fn
    return deco


def _ls(t, path):
    """'ls -l' 결과에서 path 한 줄을 찾아 (모드, 소유자) 반환."""
    for l in t.split("\n"):
        m = re.match(r"^\s*([-dlrwxsStT]{10})[.+@]?\s+\d+\s+(\S+)\s+\S+\s+.*\s" + re.escape(path) + r"\s*$", l)
        if m:
            return m.group(1), m.group(2)
    return None


def _perm_rule(path_alts, maxperm, owners=("root",)):
    def fn(R, code, b, os):
        t = _t(b)
        got, path = None, path_alts[0]
        for p in path_alts:
            got = _ls(t, p)
            if got:
                path = p
                break
        if not got:
            if re.search(r"파일이 없습니다|No such file", t):
                return interview(code, f"{path} 파일이 없어 권한 점검 대상이 아님(존재 여부 확인 필요)", b.block_id)
            return interview(code, "파일 권한 증거(ls 결과)를 확인하지 못함", b.block_id)
        mode, owner = got
        bits = perm_octal(mode)
        if owner not in owners:
            return V(code, BAD, f"{path} 소유자가 {owner}(허용: {'/'.join(owners)})", b.block_id)
        if bits & ~maxperm:
            return V(code, BAD, f"{path} 권한 {oct(bits)[2:]}: {oct(maxperm)[2:]} 이하가 아님", b.block_id)
        return V(code, GOOD, f"{path} 소유자 {owner}, 권한 {oct(bits)[2:]}({oct(maxperm)[2:]} 이하)", b.block_id)
    return fn


for _c, _p, _m, _o in (
    ("U-16", ["/etc/passwd"], 0o644, ("root",)),
    ("U-18", ["/etc/security/passwd", "/etc/shadow"], 0o400, ("root",)),
    ("U-19", ["/etc/hosts"], 0o644, ("root",)),
    ("U-20", ["/etc/inetd.conf", "/etc/xinetd.conf"], 0o600, ("root",)),
    ("U-21", ["/etc/syslog.conf", "/etc/rsyslog.conf"], 0o640, ("root", "bin", "sys")),
    ("U-22", ["/etc/services"], 0o644, ("root", "bin", "sys")),
):
    LEGACY[_c] = _perm_rule(_p, _m, _o)


@lrule("U-01")
def u01(R, code, b, os):
    t = _t(b)
    if re.search(r"Telnet Service Disable", t) or re.search(r"telnet[^\n]*(비활성|Disable)", t, re.I):
        telnet_off = True
    elif re.search(r"^\s*tcp\S*\s+.*[.*:]23\s+.*LISTEN", t, re.M):
        telnet_off = False
    else:
        telnet_off = None
    pr = re.findall(r"^\s*PermitRootLogin\s+(\S+)", t, re.M | re.I)
    rl = [v.strip().lower() for v in re.findall(r"^\s*(?:default|root)\s*설정:\s*\S*rlogin\s*=\s*(\S+)", t, re.M | re.I)]
    ssh_block = bool(pr) and pr[-1].lower() in ("no", "prohibit-password", "without-password", "forced-commands-only")
    if telnet_off is False:
        if ssh_block or ("false" in rl and "true" not in rl):
            return V(code, GOOD, "telnet 이 활성이나 root 직접 접속이 차단됨", b.block_id)
        return V(code, BAD, "telnet 서비스가 활성화되어 있고 root 직접 접속 차단 설정이 없음", b.block_id)
    if pr and not ssh_block:
        return V(code, BAD, f"SSH PermitRootLogin {pr[-1]}: root 직접 접속 허용", b.block_id)
    if telnet_off:
        return V(code, GOOD, "telnet 미사용" + (f", SSH PermitRootLogin {pr[-1]}" if pr else ""), b.block_id)
    return interview(code, "원격 접속 서비스 사용 여부/root 접속 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-02")
def u02(R, code, b, os):
    t = _t(b)
    if os == "aix":
        ml = [int(x) for x in re.findall(r"^\s*minlen\s*=\s*(-?\d+)", t, re.M)]
        if not ml:
            if "/etc/security/user" in t and not re.search(r"파일이 없습니다", t):
                return V(code, BAD, "/etc/security/user 에 비밀번호 최소 길이(minlen) 설정이 없음", b.block_id)
            return interview(code, "비밀번호 정책을 증거에서 확인하지 못함", b.block_id)
        if min(ml) < 8:
            return V(code, BAD, f"비밀번호 최소 길이 minlen {min(ml)}(8 이상 필요)", b.block_id)
        return V(code, GOOD, f"비밀번호 최소 길이 minlen {min(ml)}", b.block_id)
    key = {"hpux": r"MIN_PASSWORD_LENGTH", "solaris": r"PASSLENGTH"}.get(os)
    if key:
        ml = [int(x) for x in re.findall(r"^\s*" + key + r"\s*=\s*(\d+)", t, re.M | re.I)]
        if ml:
            return V(code, GOOD if ml[-1] >= 8 else BAD, f"비밀번호 최소 길이 {key}={ml[-1]}" + ("" if ml[-1] >= 8 else "(8 이상 필요)"), b.block_id)
        if re.search(r"파일이 없습니다", t) or key.lower() not in t.lower():
            return V(code, BAD, f"비밀번호 최소 길이({key}) 설정이 없음", b.block_id)
    return interview(code, "비밀번호 관리 정책(길이/복잡도/사용기간)은 증거 원문을 확인해 판단 필요", b.block_id)


@lrule("U-03")
def u03(R, code, b, os):
    t = _t(b)
    if os == "aix":
        body = "\n".join(l for l in t.split("\n") if not l.strip().startswith("*"))
        vals = [int(x) for x in re.findall(r"loginretries\s*=\s*(\d+)", body)]
        if not vals:
            if "loginretries" in t or "/etc/security/user" in t:
                return V(code, BAD, "loginretries(계정 잠금 임계값)가 설정되어 있지 않음", b.block_id)
            return interview(code, "계정 잠금 설정을 증거에서 확인하지 못함", b.block_id)
        if any(v == 0 or v > 10 for v in vals):
            return V(code, BAD, f"loginretries {max(vals)}회(0이거나 10회 초과)", b.block_id)
        return V(code, GOOD, f"loginretries {max(vals)}회(10회 이하)", b.block_id)
    if os == "hpux":
        v = re.findall(r"u_maxtries#(\d+)", t) + re.findall(r"^\s*AUTH_MAXTRIES\s*=\s*(\d+)", t, re.M)
        if not v:
            return V(code, BAD, "계정 잠금 임계값(u_maxtries/AUTH_MAXTRIES)이 설정되어 있지 않음", b.block_id)
        n = int(v[-1])
        return V(code, BAD if n == 0 or n > 10 else GOOD, f"계정 잠금 임계값 {n}회" + ("(10회 초과)" if n > 10 else "(10회 이하)"), b.block_id)
    if os == "solaris":
        ret = re.findall(r"^\s*RETRIES\s*=\s*(\d+)", t, re.M)
        lock = re.findall(r"^\s*LOCK_AFTER_RETRIES\s*=\s*(\w+)", t, re.M | re.I)
        un = re.search(r"SunOS\s+\S+\s+(\d+(?:\.\d+)*)", t)
        ver = [int(x) for x in un.group(1).split(".")] if un else None
        if not ret:
            return V(code, BAD, "/etc/default/login 에 RETRIES(계정 잠금 임계값)가 설정되어 있지 않음", b.block_id) if "RETRIES" in t or "/etc/default/login" in t else interview(code, "계정 잠금 설정을 증거에서 확인하지 못함", b.block_id)
        n = int(ret[-1])
        if n == 0 or n > 10:
            return V(code, BAD, f"RETRIES {n}회(0이거나 10회 초과)", b.block_id)
        if ver is None:
            return interview(code, f"RETRIES {n}회이나 Solaris 버전을 확인하지 못해 LOCK_AFTER_RETRIES 요구 여부 판단 불가", b.block_id)
        if ver[0] > 5 or (ver[0] == 5 and (ver[1:2] or [0])[0] > 9):
            if not lock or lock[-1].upper() != "YES":
                return V(code, BAD, f"RETRIES {n}회이나 Solaris 5.10 이상에서 필요한 LOCK_AFTER_RETRIES=YES 가 설정되어 있지 않음", b.block_id)
            return V(code, GOOD, f"RETRIES {n}회, LOCK_AFTER_RETRIES=YES", b.block_id)
        return V(code, GOOD, f"RETRIES {n}회(10회 이하, Solaris 5.9 이하)", b.block_id)
    vals = [int(x) for x in re.findall(r"^\s*(?:RETRIES|retry|deny)\s*=\s*(\d+)", t, re.M | re.I)]
    if not vals:
        return interview(code, "계정 잠금 임계값을 증거에서 확인하지 못함", b.block_id)
    if any(v == 0 or v > 10 for v in vals):
        return V(code, BAD, f"계정 잠금 임계값 {max(vals)}회(10회 초과)", b.block_id)
    return V(code, GOOD, f"계정 잠금 임계값 {max(vals)}회(10회 이하)", b.block_id)


@lrule("U-04")
def u04(R, code, b, os):
    t = _t(b)
    if os == "hpux":
        if re.search(r"\[Trusted Mode\]로 동작 중|Shadow Password 적용 중", t):
            return V(code, GOOD, "Trusted Mode 또는 shadow 패스워드로 암호화 관리됨", b.block_id)
        if re.search(r"UnTrusted Mode", t) and re.search(r"shadow[^\n]*(없|미)", t):
            return V(code, BAD, "Trusted Mode 와 shadow 패스워드를 모두 사용하지 않음", b.block_id)
    if os == "solaris":
        if re.search(r"/etc/passwd 파일에 패스워드가 암호화 되어 있습니다", t):
            return V(code, GOOD, "/etc/passwd 가 shadow 비밀번호('x')를 사용함", b.block_id)
        if re.search(r"/etc/passwd 파일에 패스워드가 암호화 되어 있지 않습니다", t):
            return V(code, BAD, "/etc/passwd 가 shadow 비밀번호를 사용하지 않음", b.block_id)
    if re.search(r"/etc/security/passwd 파일에 패스워드가 암호화 되어 있습니다", t):
        return V(code, GOOD, "/etc/security/passwd 에 암호화 저장(/etc/passwd 의 두 번째 필드 '!')", b.block_id)
    rows = [l.split(":") for l in t.split("\n") if re.match(r"^[\w.-]+:[^:]*:\d+:\d+:", l)]
    if rows:
        bad = [r[0] for r in rows if r[1] not in ("x", "!", "*", "!!", "NP", "")]
        if bad:
            return V(code, BAD, f"/etc/passwd 에 해시가 직접 저장된 계정: {', '.join(bad[:5])}", b.block_id)
        return V(code, GOOD, "/etc/passwd 에 패스워드가 저장되지 않고 별도 파일(shadow)을 사용함", b.block_id)
    if re.search(r"패스워드가 암호화 되어 있지 않습니다", t):
        return V(code, BAD, "패스워드가 암호화되어 있지 않음", b.block_id)
    return interview(code, "패스워드 저장 방식을 증거에서 확인하지 못함", b.block_id)


@lrule("U-05")
def u05(R, code, b, os):
    t = _t(b)
    names = re.findall(r"^\s*(\S+)\s*->\s*UID=0", t, re.M)
    if names:
        extra = [n for n in names if n != "root"]
        if extra:
            return V(code, BAD, f"root 이외에 UID 0 계정이 존재함: {', '.join(extra)}", b.block_id)
        return V(code, GOOD, "UID 0 계정은 root 뿐임", b.block_id)
    return interview(code, "UID 0 계정 목록을 증거에서 확인하지 못함", b.block_id)


@lrule("U-12")
def u12(R, code, b, os):
    t = _t(b)
    tm = [int(x) for x in re.findall(r"TMOUT\s*=\s*(\d+)", t, re.I)]
    al = [int(x) for x in re.findall(r"autologout\s*(?:=|\s)\s*(\d+)", t, re.I)]
    if (tm and 0 < min(tm) <= 600) or (al and 0 < min(al) <= 10):
        return V(code, GOOD, "세션 타임아웃 설정됨(" + (f"TMOUT={min(tm)}" if tm else f"autologout={min(al)}") + ")", b.block_id)
    if tm or al:
        return V(code, BAD, "세션 타임아웃이 기준(TMOUT 600초/autologout 10분) 이하로 설정되어 있지 않음", b.block_id)
    if re.search(r"TMOUT 이 설정되어 있지 않습니다", t) and re.search(r"autologout 이 설정되어 있지 않습니다|csh\.login 파일이 없습니다|csh\.cshrc 파일이 없습니다", t):
        return V(code, BAD, "TMOUT/autologout 설정이 없음", b.block_id)
    return interview(code, "세션 타임아웃 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-14")
def u14(R, code, b, os):
    t = _t(b)
    m = next((l.strip() for l in t.split("\n") if re.match(r"^\s*[\w./:-]*:[\w./:-]+\s*$", l) or l.strip().startswith(("/", "."))), None)
    if not m or "=" in m:
        return interview(code, "PATH 값을 증거에서 확인하지 못함", b.block_id)
    parts = m.split(":")
    dot = [i for i, p in enumerate(parts) if p in (".", "")]
    if any(i < len(parts) - 1 for i in dot):
        return V(code, BAD, "PATH 의 맨 앞 또는 중간에 '.'(현재 디렉터리)이 포함됨", b.block_id)
    return V(code, GOOD, "PATH 의 맨 앞/중간에 '.' 이 없음", b.block_id)


@lrule("U-17")
def u17(R, code, b, os):
    t = _t(b)
    i = t.find("소유자가 root가 아니거나")
    if i < 0:
        return interview(code, "시작 스크립트 점검 결과를 증거에서 확인하지 못함", b.block_id)
    rest = [l for l in t[i:].split("\n")[1:] if re.match(r"^\s*[-dl][-rwxsStT]{9}", l)]
    if rest:
        return V(code, BAD, f"소유자가 root 가 아니거나 일반 사용자에게 쓰기 권한이 있는 시작 스크립트 {len(rest)}개", b.block_id)
    return V(code, GOOD, "소유자가 root 가 아니거나 일반 사용자에게 쓰기 권한이 있는 시작 스크립트가 없음", b.block_id)


from . import rules_legacy_unix2  # noqa: E402,F401  (U-23~U-32 룰 등록)
from . import rules_legacy_unix3  # noqa: E402,F401  (U-34~U-38 룰 등록)
from . import rules_legacy_unix4  # noqa: E402,F401  (U-39~U-44 룰 등록)
from . import rules_legacy_unix5  # noqa: E402,F401  (U-45~U-48 룰 등록)
from . import rules_legacy_unix6  # noqa: E402,F401  (U-52~U-67 일부 룰 등록)
from . import rules_legacy_unix7  # noqa: E402,F401  (U-06 등 룰 등록)
