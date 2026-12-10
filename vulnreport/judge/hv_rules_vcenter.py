"""VMware vCenter 판정 룰(PowerCLI Get-AdvancedSetting / Get-CisService 출력)."""
import re

from .base import BAD, GOOD, V, interview
from .hv_rules import _text, hv_rule


@hv_rule("vcenter", "HV-01")
def vc01(R, code, b):
    m = re.search(r"vpxd\.httpClientIdleTimeout\s*설정값\s*:\s*(\d+)", _text(b))
    if m:
        v = int(m.group(1))
        return V(code, GOOD if 0 < v <= 600 else BAD, f"vCenter 웹 콘솔 유휴 세션 타임아웃 {v}초" + ("(600초 이하)" if 0 < v <= 600 else "(600초 초과 또는 0)"), b.block_id)
    if re.search(r"기본값 900초", _text(b)):
        return V(code, BAD, "세션 타임아웃이 명시되지 않아 기본값 900초(600초 초과)가 적용됨", b.block_id)
    return interview(code, "세션 타임아웃 설정을 증거에서 확인하지 못함", b.block_id)


@hv_rule("vcenter", "HV-11")
def vc11(R, code, b):
    t = _text(b)
    m = re.search(r"enableDebugBrowse\s+(\S+)", t, re.I)
    if m:
        return V(code, GOOD if m.group(1).lower() == "false" else BAD, "MOB(enableDebugBrowse) " + ("비활성화(false)" if m.group(1).lower() == "false" else "활성화(true)"), b.block_id)
    if re.search(r"enableDebugBrowse", t):      # 표 형태 출력: 이름과 값이 다른 열
        v = re.search(r"\b(true|false)\b", t, re.I)
        if v:
            return V(code, GOOD if v.group(1).lower() == "false" else BAD, "MOB(enableDebugBrowse) " + ("비활성화(false)" if v.group(1).lower() == "false" else "활성화(true)"), b.block_id)
    return interview(code, "MOB(enableDebugBrowse) 설정을 증거에서 확인하지 못함(설정이 없으면 기본값 비활성)", b.block_id)


@hv_rule("vcenter", "HV-14")
def vc14(R, code, b):
    t = _text(b)
    if re.search(r"hostname\s*:\s*\S+\s*/\s*port", t):
        return V(code, GOOD, "vCenter 로그 전달(원격 로그 서버)이 설정됨", b.block_id)
    if re.search(r"설정되어 있지 않|미설정|없음|not configured", t, re.I):
        return V(code, BAD, "원격 로그 서버 전달이 설정되어 있지 않음", b.block_id)
    return interview(code, "원격 로그 전달 설정을 증거에서 확인하지 못함", b.block_id)
