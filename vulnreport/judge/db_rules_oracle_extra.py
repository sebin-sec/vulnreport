"""Oracle 판정 룰 보충: sqlnet.ora 접속 제한(D-10), 리스너 비밀번호(D-12), 감사 설정(D-26)."""
import re

from .base import BAD, GOOD, V, ev_lines, interview
from .db_rules import drule
from .db_rules_oracle import _param


@drule("oracle", "D-10")
def ora_d10(R, code):
    ev = ev_lines(R.ev(code))
    txt = "\n".join(ev)
    chk = re.search(r"tcp\.validnode_checking\s*=\s*(\w+)", txt, re.I)
    inv = re.search(r"tcp\.invited_nodes\s*=\s*(.+)", txt, re.I)
    if chk and chk.group(1).lower() == "yes" and inv:
        return V(code, GOOD, f"sqlnet.ora 에 접속 허용 IP 제한(TCP.VALIDNODE_CHECKING=yes, INVITED_NODES={inv.group(1).strip()[:60]})이 설정됨")
    if re.search(r"sqlnet\.ora", txt, re.I) and (chk or len(ev) > 3):
        return V(code, BAD, "sqlnet.ora 에 TCP.VALIDNODE_CHECKING/TCP.INVITED_NODES 접속 허용 IP 제한이 설정되어 있지 않음")
    return interview(code, "sqlnet.ora 의 접속 제한(TCP.VALIDNODE_CHECKING/INVITED_NODES) 설정을 증거에서 확인하지 못함")


@drule("oracle", "D-12")
def ora_d12(R, code):
    ev = ev_lines(R.ev(code))
    m = re.search(r"PASSWORDS_(\w+)\s*=\s*(\S+)", "\n".join(ev), re.I)
    if m:
        return V(code, GOOD, f"리스너 비밀번호(PASSWORDS_{m.group(1)})가 설정됨")
    return interview(code, "리스너 비밀번호 설정 여부를 증거에서 확인하지 못함: lsnrctl/listener.ora 확인 필요(11g 이하만 해당)")


@drule("oracle", "D-26")
def ora_d26(R, code):
    ev = ev_lines(R.ev(code))
    p = _param(ev, "audit_trail")
    if p and p.upper() not in ("NONE", "FALSE"):
        return V(code, GOOD, f"audit_trail = {p}(감사 기록이 활성화됨)")
    if p:
        return V(code, BAD, f"audit_trail = {p}(감사 기록이 꺼져 있음)")
    return interview(code, "감사 기록 설정(audit_trail)과 보관·백업 정책을 증거에서 확인하지 못함: 정책 문서/데이터 확인 필요")
