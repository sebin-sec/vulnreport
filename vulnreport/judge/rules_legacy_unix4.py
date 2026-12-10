"""AIX / HP-UX / Solaris 판정 룰 4: NFS, automountd, RPC, NIS, tftp/talk(U-39~U-44)."""
import re

from .base import BAD, GOOD, V, interview
from .rules_legacy_unix import _ls, _t, lrule
from .rules_legacy_unix3 import _NETSTAT

_PS = re.compile(r"^\s*\w+\s+\d+\s+\d+\s+.*", re.M)


def _lines(t, *needles):
    return [l for l in t.split("\n") if any(n in l for n in needles) and re.match(r"^\s*\S+\s+\d+\s+\d+", l)]


@lrule("U-39")
def u39(R, code, b, os):
    t = _t(b)
    srv_off = re.search(r"NFS Service Disable", t)
    cli_off = re.search(r"NFS Client\(statd,lockd\) Disable", t)
    if srv_off and cli_off:
        return V(code, GOOD, "NFS 서버/클라이언트 데몬(nfsd, statd, lockd)이 동작하지 않음", b.block_id)
    if not srv_off and re.search(r"nfsd", t):
        return V(code, BAD, "불필요한 NFS 서버 데몬(nfsd)이 동작 중임", b.block_id)
    if srv_off and re.search(r"statd|lockd", t) and not cli_off:
        return interview(code, "NFS 서버는 미사용이나 클라이언트 데몬(statd/lockd)이 동작: 사용 여부 확인 필요", b.block_id)
    return interview(code, "NFS 데몬 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-40")
def u40(R, code, b, os):
    t = _t(b)
    if re.search(r"NFS Service Disable", t):
        return V(code, GOOD, "NFS 서버 데몬이 동작하지 않음", b.block_id)
    if not re.search(r"nfsd", t):
        return interview(code, "NFS 서버 상태를 증거에서 확인하지 못함", b.block_id)
    got = _ls(t, "/etc/exports")
    cfg = [l for l in t.split("\n") if re.match(r"^\s*/\S+\s+\S+", l)]
    if re.search(r"설정 내용이 없습니다|/etc/exports 파일이 없습니다", t) or not cfg:
        return V(code, BAD, "NFS 서버가 동작하나 /etc/exports 접근 통제 설정이 없음", b.block_id)
    if any(re.search(r"(^|[\s(,=:])(\*|everyone)([\s(,]|$)", l) for l in cfg):
        return V(code, BAD, "/etc/exports 에 모든 호스트(*) 허용 설정이 있음", b.block_id)
    return interview(code, "NFS 서버가 동작: /etc/exports 접근 통제와 설정 파일 권한(644 이하) 확인 필요", b.block_id)


@lrule("U-41")
def u41(R, code, b, os):
    t = _t(b)
    if re.search(r"Automountd Daemon Disable", t):
        return V(code, GOOD, "automountd 데몬이 동작하지 않음", b.block_id)
    if _lines(t, "automount", "autofs"):
        return V(code, BAD, "automountd 데몬이 동작 중임", b.block_id)
    return interview(code, "automountd 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-42")
def u42(R, code, b, os):
    t = _t(b)
    if re.search(r"활성화된 RPC 서비스 미존재", t):
        return V(code, GOOD, "불필요한 RPC 서비스가 비활성화되어 있음", b.block_id)
    if re.search(r"활성화된 RPC 서비스가 발견", t):
        return V(code, BAD, "inetd.conf 에 활성화된 불필요한 RPC 서비스가 있음", b.block_id)
    return interview(code, "RPC 서비스 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-43")
def u43(R, code, b, os):
    t = _t(b)
    if re.search(r"rpc\.nids", t) and re.search(r"활성화된 데몬/서비스 발견", t):
        return V(code, GOOD, "NIS+(rpc.nids)를 사용 중", b.block_id)
    found = re.search(r"활성화된 데몬/서비스 발견|자동 실행 스크립트 존재|/etc/inittab에 활성화된 설정 존재", t)
    if found:
        return V(code, BAD, "NIS 서비스(ypserv/ypbind 등)가 동작 중이거나 부팅 시 자동 실행되도록 설정됨", b.block_id)
    if re.search(r"NIS 관련 프로세스 및 서비스가 미존재", t) and re.search(r"시작 스크립트 미존재", t) and re.search(r"NIS 관련 설정 미존재", t):
        return V(code, GOOD, "NIS 서비스가 비활성화되어 있음", b.block_id)
    return interview(code, "NIS 서비스 상태를 증거에서 확인하지 못함", b.block_id)


@lrule("U-44")
def u44(R, code, b, os):
    t = _t(b)
    if re.search(r"tftp, talk, ntalk Service Disable", t):
        return V(code, GOOD, "tftp/talk/ntalk 서비스가 비활성화되어 있음", b.block_id)
    if _NETSTAT.search(t):
        return V(code, BAD, "tftp/talk/ntalk 서비스 포트가 열려 있음", b.block_id)
    return interview(code, "tftp/talk 서비스 상태를 증거에서 확인하지 못함", b.block_id)
