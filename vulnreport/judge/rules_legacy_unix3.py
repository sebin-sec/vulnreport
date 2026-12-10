"""AIX / HP-UX / Solaris 판정 룰 3: 서비스 점검(U-34~U-38)."""
import re

from .base import BAD, GOOD, perm_octal, V, interview
from .rules_legacy_unix import _t, lrule
from .rules_legacy_unix2 import _LSLINE

_NETSTAT = re.compile(r"^\s*(tcp|udp)\S*\s+\d+\s+\d+\s+\S+\s+\S+", re.M | re.I)


@lrule("U-34")
def u34(R, code, b, os):
    t = _t(b)
    if re.search(r"Finger 서비스가 활성화 되어 있습니다", t) or re.search(r"\.79\s+.*LISTEN", t):
        return V(code, BAD, "Finger 서비스가 활성화되어 있음", b.block_id)
    if re.search(r"Finger Service Port\(79\)가 닫혀", t) and re.search(r"주석 처리|찾을 수 없습니다", t):
        return V(code, GOOD, "Finger 서비스가 비활성화되어 있음(inetd 주석 처리, 79 포트 닫힘)", b.block_id)
    return interview(code, "Finger 서비스 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-35")
def u35(R, code, b, os):
    t = _t(b)
    if re.search(r"VsFTP 설정:.*anonymous_enable\s*=\s*YES", t, re.I):
        return V(code, BAD, "vsftpd 익명 접속(anonymous_enable=YES)이 허용됨", b.block_id)
    acct = re.search(r"^\s*(ftp|anonymous):", t, re.M)
    if acct and re.search(r"ProFTP, 기본FTP 설정:\s*\n", t):
        return V(code, BAD, f"FTP 서비스가 활성이고 /etc/passwd 에 {acct.group(1)} 계정이 존재함", b.block_id)
    ftp_off = re.search(r"FTP Service Disable", t)
    ftp_ok = ftp_off or re.search(r"ftp 또는 anonymous 계정이 없습니다", t) or re.search(r"VsFTP 설정:.*anonymous_enable\s*=\s*NO", t, re.I)
    anon = [l for l in t.split("\n") if re.search(r"\banon", l, re.I) and "설정이 없습니다" not in l and "③" not in l and "파일이 없습니다" not in l
            and "VsFTP" not in l and "anonymous 계정" not in l and "Anonymous FTP" not in l]
    if ftp_ok and anon:
        return interview(code, "FTP 는 익명 접근이 없으나 NFS/Samba 설정에 anon 항목이 있어 값 확인 필요: " + anon[0].strip()[:60], b.block_id)
    if ftp_ok:
        return V(code, GOOD, "FTP 서비스 미사용 또는 익명 접근 불가, NFS/Samba 익명 접근 설정 없음", b.block_id)
    return interview(code, "공유 서비스 익명 접근 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-36")
def u36(R, code, b, os):
    t = _t(b)
    if re.search(r"r-commands? Service Disable", t):
        return V(code, GOOD, "rlogin/rsh/rexec 서비스가 비활성화되어 있음", b.block_id)
    if _NETSTAT.search(t):
        return V(code, BAD, "r 계열 서비스(login/shell/exec) 포트가 열려 있음", b.block_id)
    return interview(code, "r 계열 서비스 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-37")
def u37(R, code, b, os):
    t = _t(b)
    rows = [m for m in (_LSLINE.match(l) for l in t.split("\n")) if m and m.group(1)[0] != "d"]
    if not rows:
        return interview(code, "cron/at 파일 권한 증거를 확인하지 못함", b.block_id)
    bad = []
    for m in rows:
        mode, owner, name = m.group(1), m.group(2), m.group(4)
        bits = perm_octal(mode)
        if name.endswith(("/crontab", "/at")) or name in ("crontab", "at"):
            if "s" in mode[:9].lower() or bits & ~0o750:
                bad.append(f"{name}({mode})")
        elif owner != "root" or bits & ~0o640:
            bad.append(f"{name}({owner} {mode})")
    if bad:
        return V(code, BAD, f"cron/at 관련 파일의 소유자 또는 권한이 기준에 맞지 않음: {', '.join(bad[:4])}", b.block_id)
    return V(code, GOOD, f"cron/at 관련 파일 {len(rows)}개가 root 소유, 기준 권한 이내", b.block_id)


@lrule("U-38")
def u38(R, code, b, os):
    t = _t(b)
    if re.search(r"불필요한 서비스가 동작하고 있지 않습니다", t):
        return V(code, GOOD, "echo/discard/daytime/chargen 서비스가 동작하지 않음", b.block_id)
    if _NETSTAT.search(t):
        return V(code, BAD, "DoS 에 취약한 서비스(echo/discard/daytime/chargen) 포트가 열려 있음", b.block_id)
    return interview(code, "DoS 취약 서비스 상태를 증거에서 확인하지 못함", b.block_id)
