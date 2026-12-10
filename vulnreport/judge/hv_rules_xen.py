"""XenServer 전용 판정 룰(xe 명령 출력, OVS 설정)."""
import re

from .base import BAD, GOOD, V, interview
from .hv_rules import _text, hv_rule


@hv_rule("xenserver", "HV-14")
def xn14(R, code, b):
    t = _text(b)
    if re.search(r"설정된 원격 로그 서버 없음|Log destination\)가 설정되지 않음", t) and not re.search(r"원격 서버 발견", t):
        return V(code, BAD, "XenServer 원격 로그 서버(syslog-destination)가 설정되어 있지 않음", b.block_id)
    if re.search(r"Log destination\)가 설정됨|설정된 원격 로그 서버:|원격 서버 발견", t):
        return V(code, GOOD, "원격 로그 서버가 설정됨(syslog-destination 또는 rsyslog)", b.block_id)
    return interview(code, "원격 로그 서버 설정을 증거에서 확인하지 못함", b.block_id)


@hv_rule("xenserver", "HV-19")
def xn19(R, code, b):
    t = _text(b)
    if re.search(r"CD/DVD 매체가 삽입된 상태|불필요한 플랫폼 옵션", t):
        return V(code, BAD, "가상 머신에 CD/DVD 매체 또는 USB·플로피·직렬·병렬 장치 옵션이 연결되어 있음", b.block_id)
    if re.search(r"불필요한 장치가 가상머신에 연결되어 있지 않음|불필요한 장치가 가상 머신에 연결되어 있지 않음", t):
        return V(code, GOOD, "가상 머신에 연결된 불필요한 장치가 없음", b.block_id)
    return interview(code, "가상 머신 장치 연결 현황을 증거에서 확인하지 못함(가상 머신이 없을 수 있음)", b.block_id)


@hv_rule("xenserver", "HV-23")
def xn23(R, code, b):
    t = _text(b)
    if re.search(r"트래픽 미러링\(Mirror\) 설정 발견|전체 VLAN Trunk\(0-4095\) 설정 발견", t):
        return V(code, BAD, "OVS 에 트래픽 미러링 또는 전체 VLAN Trunk(0-4095) 설정이 있어 무차별 수신이 가능함", b.block_id)
    if re.search(r"트래픽 미러링\(Mirror\) 설정 없음", t) and re.search(r"전체 VLAN Trunk 설정 없음", t):
        return V(code, GOOD, "OVS 트래픽 미러링과 전체 VLAN Trunk 설정이 없음(무차별 모드 간접 판단)", b.block_id)
    return interview(code, "OVS 정책 설정을 증거에서 확인하지 못함", b.block_id)
