"""AIX / HP-UX / Solaris 판정 룰 6: telnet/FTP/SNMP/sudoers/로그 파일(U-52, U-54, U-55, U-58~U-60, U-63, U-67)."""
import re

from .base import BAD, GOOD, perm_octal, V, interview
from .rules_legacy_unix import _ls, _perm_rule, _t, lrule
from .rules_legacy_unix2 import _LSLINE
from .rules_legacy_unix3 import _NETSTAT


@lrule("U-52")
def u52(R, code, b, os):
    t = _t(b)
    if re.search(r"\[취약\] Telnet 서비스가 활성화|^\s*tcp\S*\s+.*[.*:]23\s+.*LISTEN", t, re.M):
        return V(code, BAD, "Telnet 서비스가 활성화되어 있음", b.block_id)
    if re.search(r"Telnet 서비스가 주석 처리|inetd\.conf 파일을 찾을 수 없습니다", t) and re.search(r"Port 23 is NOT LISTEN", t):
        ssh = " (SSH 구동 중)" if re.search(r"SSH 서비스가 .*active", t) else ""
        return V(code, GOOD, "Telnet 서비스가 비활성화되어 있음" + ssh, b.block_id)
    return interview(code, "Telnet 서비스 상태를 증거에서 확인하지 못함", b.block_id)


def _ftp_rule(code_, label):
    def fn(R, code, b, os):
        t = _t(b)
        if re.search(r"FTP[^\n]*(Service )?Disable", t, re.I):
            return V(code, GOOD, f"FTP 서비스가 비활성화되어 있음({label})", b.block_id)
        if re.search(r"^\s*tcp\S*\s+.*[.*:]21\s+.*LISTEN", t, re.M):
            return V(code, BAD, f"FTP 서비스(21 포트)가 활성화되어 있음({label})", b.block_id)
        return interview(code, "FTP 서비스 상태를 증거에서 확인하지 못함", b.block_id)
    return fn


from .rules_legacy_unix import LEGACY  # noqa: E402
LEGACY["U-54"] = _ftp_rule("U-54", "암호화되지 않은 FTP 미사용")
LEGACY["U-55"] = _ftp_rule("U-55", "FTP 비활성화")


@lrule("U-58")
def u58(R, code, b, os):
    t = _t(b)
    if re.search(r"SNMP Service Disable", t):
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    if re.search(r"^\s*udp\S*\s+.*[.*:]161\s", t, re.M):
        return interview(code, "SNMP 서비스(UDP 161)가 동작: 불필요한 용도로 사용 중인지 확인 필요", b.block_id)
    return interview(code, "SNMP 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-59")
def u59(R, code, b, os):
    t = _t(b)
    if re.search(r"SNMP 서비스가 비활성화\(inoperative\)", t) and not re.search(r"자동 실행 설정이 활성화", t):
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    com = re.findall(r"^\s*(?:rocommunity|rwcommunity)\s+(\S+)", t, re.M | re.I)
    v3 = re.findall(r"^\s*(?:createUser|rouser|rwuser)\b", t, re.M | re.I)
    if com:
        return V(code, BAD, "SNMP 가 v1/v2c(community 기반)로 설정되어 있음", b.block_id)
    if v3:
        return V(code, GOOD, "SNMP v3(createUser/rouser) 설정만 사용함", b.block_id)
    return interview(code, "SNMP 서비스가 동작: 사용 버전(v3 여부)을 증거에서 확인하지 못함", b.block_id)


@lrule("U-60")
def u60(R, code, b, os):
    t = _t(b)
    if re.search(r"SNMP[^\n]*(Disable|비활성)", t, re.I):
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    com = re.findall(r"^\s*(?:rocommunity|rwcommunity|community)\s+(\S+)", t, re.M | re.I)
    if com:
        weak = [c for c in com if c.lower() in ("public", "private")
                or not ((re.search(r"[A-Za-z]", c) and re.search(r"\d", c) and (len(c) >= 10 or (re.search(r"[^A-Za-z0-9]", c) and len(c) >= 8))))]
        if weak:
            return V(code, BAD, f"SNMP Community 이름이 복잡도 기준을 만족하지 않음: {', '.join(weak[:3])}", b.block_id)
        return V(code, GOOD, f"SNMP Community 이름 {len(com)}개가 복잡도 기준을 만족함", b.block_id)
    return interview(code, "SNMP Community 설정을 증거에서 확인하지 못함", b.block_id)


LEGACY["U-63"] = _perm_rule(["/etc/sudoers"], 0o640, ("root",))


@lrule("U-67")
def u67(R, code, b, os):
    t = _t(b)
    i = t.find("소유자가 root가 아니거나")
    if i >= 0:
        bad = [m.group(4) for m in (_LSLINE.match(l) for l in t[i:].split("\n")[1:]) if m]
        if bad:
            return V(code, BAD, f"소유자가 root 가 아니거나 권한이 644 초과인 로그 파일: {', '.join(bad[:4])}", b.block_id)
    if re.search(r"로그파일 리스트", t):
        return V(code, GOOD, "/var/adm 의 로그 파일이 모두 root 소유이고 644 이하임", b.block_id)
    return interview(code, "로그 파일 권한 증거를 확인하지 못함", b.block_id)
