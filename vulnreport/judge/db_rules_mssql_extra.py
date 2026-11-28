"""MSSQL 판정 룰 보충: 인증 모드(D-16), xp_cmdshell(D-23)."""
import re

from .base import BAD, GOOD, V, ev_lines, interview
from .db_rules import drule
from .db_rules_mssql import _has_error, _sa_row, records

_SYSTEM_LOGIN = ("NT SERVICE\\", "NT AUTHORITY\\SYSTEM", "BUILTIN\\")


@drule("mssql", "D-16")
def ms_d16(R, code):
    ev = [l for l in ev_lines(R.ev(code)) if not l.strip().startswith("※")]       # '※' 줄은 안내 문구라 증거로 쓰지 않는다
    txt = "\n".join(ev)
    m = re.search(r"LoginMode\s*=\s*(\d)", txt) or re.search(r"LoginMode\s+REG_DWORD\s+0x(\d+)", txt, re.I)
    if not m:
        if _has_error(ev):
            return interview(code, "인증 모드/sa 상태 조회가 오류로 실패함: 재조회 필요")
        return interview(code, "인증 모드(LoginMode)를 증거에서 확인하지 못함")
    if int(m.group(1)) == 1:
        return V(code, GOOD, "Windows 인증 모드(LoginMode=1)만 사용함")
    sa = _sa_row(ev)
    if sa and sa.get("is_disabled") == "1":
        return V(code, GOOD, "혼합 인증 모드이나 sa 계정이 비활성화되어 있음")
    if sa and sa.get("is_policy_checked") == "1":
        return interview(code, "혼합 인증 모드이고 sa 가 활성이나 비밀번호 정책이 적용됨: 비밀번호 강도 확인 필요")
    return V(code, BAD, "혼합 인증 모드(LoginMode=0)이고 활성 sa 계정에 강력한 비밀번호 정책이 적용되지 않음")


@drule("mssql", "D-23")
def ms_d23(R, code):
    ev = ev_lines(R.ev(code))
    if _has_error(ev):
        return interview(code, "xp_cmdshell 설정/권한 조회가 오류로 실패함: 재조회 필요")
    recs = records(ev)
    cfg = next((r for r in recs if r.get("name", "").lower() == "xp_cmdshell" and ("run_value" in r or "value_in_use" in r)), None)
    if cfg is None:
        return interview(code, "xp_cmdshell 설정을 증거에서 확인하지 못함")
    if cfg.get("run_value", cfg.get("value_in_use", "")) == "0":
        return V(code, GOOD, "xp_cmdshell 이 비활성화되어 있음")
    if [r for r in recs if r.get("grantee", "").lower() == "public"]:
        return V(code, BAD, "xp_cmdshell 이 활성화되어 있고 public 에 EXECUTE 권한이 부여되어 있음")
    admins = [r["loginname"] for r in recs if "loginname" in r and r["loginname"].lower() != "sa"
              and not r["loginname"].upper().startswith(_SYSTEM_LOGIN)]
    return interview(code, "xp_cmdshell 이 활성화되어 있음(public EXECUTE 는 없음): 서비스/연동 계정에 sysadmin 이 부여되어 있는지 확인 필요"
                     + (f" - sysadmin 계정: {', '.join(admins[:4])}" if admins else ""))
