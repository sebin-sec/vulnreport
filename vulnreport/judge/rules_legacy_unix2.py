"""AIX / HP-UX / Solaris 판정 룰 2: 파일·디렉터리 권한, r 계열, umask, 홈 디렉터리 등(U-23~U-33)."""
import re

from .base import BAD, GOOD, V, interview
from .rules_legacy_unix import _ls, _t, lrule

_LSLINE = re.compile(r"^\s*([-dlrwxsStT]{10})[.+@]?\s+\d+\s+(\S+)\s+(\S+)\s+.*?(\S+)\s*$")


@lrule("U-23")
def u23(R, code, b, os):
    t = _t(b)
    if re.search(r"SUID/SGID로 설정된 파일이 발견되지 않았습니다", t):
        return V(code, GOOD, "SUID/SGID 가 설정된 파일이 없음", b.block_id)
    i = t.find("가이드 부록 기준")
    seg = t[i:].split("\n")[1:] if i >= 0 else []
    seg = seg[:next((n for n, l in enumerate(seg) if "SUID,SGID,Sticky" in l), len(seg))]
    hits = [l.split()[-1] for l in seg if _LSLINE.match(l)]
    if hits:
        return V(code, BAD, f"가이드 부록의 불필요한 SUID/SGID 파일이 존재함: {', '.join(hits[:5])}", b.block_id)
    if re.search(r"총\s*\d+\s*개 파일", t) or "등 총" in t:
        n = re.search(r"총\s*(\d+)\s*개", t)
        return interview(code, f"SUID/SGID 설정 파일 {n.group(1) if n else ''}개: 가이드 부록 기준 불필요 파일은 없으나 업무상 필요 여부 확인 필요", b.block_id)
    return interview(code, "SUID/SGID 점검 결과를 증거에서 확인하지 못함", b.block_id)


@lrule("U-24")
def u24(R, code, b, os):
    t = _t(b)
    rows = [m for m in (_LSLINE.match(l) for l in t.split("\n")) if m]
    if not rows:
        return interview(code, "홈 디렉터리 환경변수 파일이 증거에 없음(파일 없음 여부 확인 필요)", b.block_id)
    bad = [m.group(4) for m in rows if m.group(1)[5] == "w" or m.group(1)[8] == "w"]
    if bad:
        return V(code, BAD, f"소유자 이외에 쓰기 권한이 있는 환경변수 파일: {', '.join(bad[:4])}", b.block_id)
    return V(code, GOOD, f"환경변수 파일 {len(rows)}개 모두 소유자 이외의 쓰기 권한이 없음(소유자는 계정 대조 필요)", b.block_id)


@lrule("U-25")
def u25(R, code, b, os):
    t = _t(b)
    if re.search(r"World Writable 권한이 부여된 파일이 발견되지 않았습니다", t):
        return V(code, GOOD, "world writable 파일이 없음", b.block_id)
    n = re.search(r"총\s*(\d+)\s*개 파일", t)
    return interview(code, f"world writable 파일 존재{f'({n.group(1)}개)' if n else ''}: 설정 이유 인지 여부 확인 필요", b.block_id)


@lrule("U-26")
def u26(R, code, b, os):
    t = _t(b)
    if re.search(r"존재하지 않은 Device 파일이 발견되지 않았습니다", t):
        return V(code, GOOD, "/dev 에 major/minor 번호가 없는 일반 파일이 없음", b.block_id)
    files = [l.split()[-1] for l in t.split("\n") if re.match(r"^\s*-[-rwxsStT]{9}", l)]
    files = [f for f in files if not re.search(r"\.devlink_db_lock|\.devfsadm_daemon\.lock|\.devfsadm_synch_door|\.devlink_db$", f)]
    if files:
        return V(code, BAD, f"/dev 에 존재하지 않아야 할 일반 파일이 있음: {', '.join(files[:4])}", b.block_id)
    return interview(code, "/dev 점검 결과를 증거에서 확인하지 못함", b.block_id)


@lrule("U-27")
def u27(R, code, b, os):
    t = _t(b)
    plus = re.search(r"설정 내용:\s*\n-+\s*\n(?:.*\n)*?\s*\+\s*(?:\+|\S*)\s*$", t, re.M)
    if re.search(r"r-command Service Disable", t):
        return V(code, GOOD, "rlogin/rsh/rexec 서비스를 사용하지 않음", b.block_id)
    if re.search(r"^\s*tcp\S*\s+.*LISTEN", t, re.M):
        if re.search(r"^\s*\+(\s|$)", t, re.M):
            return V(code, BAD, "r 계열 서비스가 활성이고 hosts.equiv/.rhosts 에 '+' 설정이 있음", b.block_id)
        return interview(code, "r 계열 서비스가 활성: hosts.equiv/.rhosts 소유자·권한(600 이하) 확인 필요", b.block_id)
    return interview(code, "r 계열 서비스 사용 여부를 증거에서 확인하지 못함", b.block_id)


@lrule("U-28")
def u28(R, code, b, os):
    t = _t(b)
    allow = re.search(r"hosts\.allow 파일 설정\s*\n((?:.*\n)*?)\s*/etc/hosts\.deny", t)
    deny = re.search(r"hosts\.deny 파일 설정\s*\n((?:.*\n)*?)\s*IPfilter", t)
    act = lambda m: [l for l in (m.group(1).split("\n") if m else []) if l.strip() and not l.strip().startswith("#") and "파일이 없습니다" not in l]
    a, d = act(allow), act(deny)
    if a and any(re.search(r"ALL\s*:\s*ALL", x, re.I) for x in d):
        return V(code, GOOD, "hosts.allow 로 허용 호스트를 지정하고 hosts.deny 로 나머지를 차단함", b.block_id)
    ipf = re.search(r"IPfilter 파일 설정\s*\n((?:.*\n)*)", t)
    if ipf and any(re.match(r"^\s*(pass|block)\b", l) for l in ipf.group(1).split("\n")):
        return V(code, GOOD, "IPfilter 로 접속 호스트/포트가 제한됨", b.block_id)
    if not a and not d and re.search(r"hosts\.allow 파일이 없습니다", t) and re.search(r"hosts\.deny 파일이 없습니다", t) and ipf and "파일이 없습니다" in ipf.group(1):
        return V(code, BAD, "접속 제한 설정(hosts.allow/deny, IPfilter)이 없음", b.block_id)
    return interview(code, "접속 제한 설정의 적정성은 증거 원문 확인 필요(방화벽 등 다른 수단 포함)", b.block_id)


@lrule("U-29")
def u29(R, code, b, os):
    t = _t(b)
    if re.search(r"hosts\.lpd 파일이 없습니다", t):
        return V(code, GOOD, "/etc/hosts.lpd 파일이 없음", b.block_id)
    got = _ls(t, "/etc/hosts.lpd")
    if got:
        from .base import perm_octal
        bits = perm_octal(got[0])
        if got[1] == "root" and not bits & ~0o600:
            return V(code, GOOD, f"/etc/hosts.lpd 소유자 root, 권한 {oct(bits)[2:]}", b.block_id)
        return V(code, BAD, f"/etc/hosts.lpd 소유자 {got[1]}, 권한 {oct(bits)[2:]}(root 600 이하 필요)", b.block_id)
    return interview(code, "hosts.lpd 점검 결과를 증거에서 확인하지 못함", b.block_id)


def _umasks(text):
    return [int(x, 8) for x in re.findall(r"umask\s*(?:=\s*|\s+)(0?[0-7]{3,4})\b", text, re.I)]


@lrule("U-30")
def u30(R, code, b, os):
    t = _t(b)
    prof = re.search(r"/etc/profile 파일[^\n]*\n((?:.*\n)*?)\s*\[②\]", t + "\n[②]")
    ps = _umasks(prof.group(1)) if prof else []
    rest = t.split("[②]", 1)[1] if "[②]" in t else ""
    others = _umasks(rest) if not ps else []
    vals = ps or others
    if not vals:
        if re.search(r"umask 설정이 없습니다", t):
            return V(code, BAD, "UMASK 설정이 없음", b.block_id)
        return interview(code, "UMASK 설정을 증거에서 확인하지 못함", b.block_id)
    v = vals[0] & 0o777
    if (v & 0o022) == 0o022:
        return V(code, GOOD, f"umask {v:03o}(022 이상)", b.block_id)
    return V(code, BAD, f"umask {v:03o}(022 이상이 아님)", b.block_id)


@lrule("U-31")
def u31(R, code, b, os):
    t = _t(b)
    rows = [m for m in (_LSLINE.match(l) for l in t.split("\n")) if m and m.group(1)[0] == "d"]
    if not rows:
        return interview(code, "홈 디렉터리 권한 증거를 확인하지 못함", b.block_id)
    bad = [f"{m.group(4)}({m.group(1)})" for m in rows if m.group(1)[8] == "w"]
    if bad:
        return V(code, BAD, f"타 사용자 쓰기 권한이 있는 홈 디렉터리: {', '.join(bad[:4])}", b.block_id)
    return V(code, GOOD, f"홈 디렉터리 {len(rows)}개 모두 타 사용자 쓰기 권한이 없음(소유자는 계정 대조 필요)", b.block_id)


@lrule("U-32")
def u32(R, code, b, os):
    t = _t(b)
    miss = re.findall(r"●\s*계정명\(홈디렉토리\):(\S+)", t)
    if miss:
        return V(code, BAD, f"홈 디렉터리가 존재하지 않는 계정: {', '.join(miss[:5])}", b.block_id)
    if re.search(r"존재하지 않은 계정이 발견되지 않았습니다", t):
        return V(code, GOOD, "홈 디렉터리가 없는 계정이 없음", b.block_id)
    return interview(code, "홈 디렉터리 점검 결과를 증거에서 확인하지 못함", b.block_id)
