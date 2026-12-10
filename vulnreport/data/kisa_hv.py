"""KISA 2026 가상화 장비 점검 항목(HV-01~HV-25)과 항목별 점검 대상 제품(VMware ESXi, vCenter, XenServer, KVM, Nutanix)."""
import re

# 코드: (점검항목, 점검영역, 위험도)
ITEMS = {
    'HV-01': ('계정 로그오프/세션 관리', '계정 관리', '상'),
    'HV-02': ('가상화 장비 외부접속 차단', '계정 관리', '상'),
    'HV-03': ('가상화 장비 루트계정 관리', '계정 관리', '상'),
    'HV-04': ('가상화 장비 계정 권한 관리', '계정 관리', '상'),
    'HV-05': ('가상화 장비 사용자 인증 강화', '계정 관리', '상'),
    'HV-06': ('비밀번호 관리정책 설정', '계정 관리', '상'),
    'HV-07': ('계정 잠금 임계값 설정', '계정 관리', '상'),
    'HV-08': ('시스템 사용 주의사항 출력 설정', '시스템 서비스 관리', '중'),
    'HV-09': ('NTP 및 시각 동기화 설정', '시스템 서비스 관리', '중'),
    'HV-10': ('SNMP Community String 복잡성 적용', '시스템 서비스 관리', '중'),
    'HV-11': ('MOB(Managed Object Browser) 서비스 비활성화', '시스템 서비스 관리', '상'),
    'HV-12': ('ESXi Shell 비활성화', '시스템 서비스 관리', '상'),
    'HV-13': ('ESXi Shell 세션 종료 시간 설정', '시스템 서비스 관리', '상'),
    'HV-14': ('원격 로그 서버 이용', '시스템 서비스 관리', '중'),
    'HV-15': ('시스템 주요 이벤트 로그 설정', '시스템 서비스 관리', '상'),
    'HV-16': ('비휘발성 경로 내 로그 파일 저장', '시스템 서비스 관리', '상'),
    'HV-17': ('코어덤프 수집 기능 활성화', '가상 머신 관리', '상'),
    'HV-18': ('가상 머신의 장치 변경 제한 설정', '가상 머신 관리', '상'),
    'HV-19': ('가상 머신의 불필요한 장치 제거', '가상 머신 관리', '상'),
    'HV-20': ('가상 머신 콘솔 클립보드 복사&붙여넣기 기능 비활성화', '가상 머신 관리', '상'),
    'HV-21': ('가상 머신 콘솔 드래그 앤 드롭 기능 비활성화', '가상 머신 관리', '상'),
    'HV-22': ('가상 스위치 MAC 주소 변경 정책 비활성화', '가상 네트워크 관리', '상'),
    'HV-23': ('가상 스위치 무차별(Promiscuous) 모드 정책 비활성화', '가상 네트워크 관리', '상'),
    'HV-24': ('가상 스위치 위조전송(Forged Transmits) 모드 정책 비활성화', '가상 네트워크 관리', '상'),
    'HV-25': ('주기적 보안 패치 및 벤더 권고사항 적용', '가상 네트워크 관리', '상'),
}
NAMES_HV = {k: v[0] for k, v in ITEMS.items()}

PRODUCTS = ("esxi", "vcenter", "xenserver", "kvm", "nutanix")
PRODUCT_LABEL = {"esxi": "VMware ESXi", "vcenter": "VMware vCenter", "xenserver": "XenServer", "kvm": "KVM", "nutanix": "Nutanix"}
_ALL = set(PRODUCTS)
_E = {"esxi"}
# 가이드의 항목별 '대상'
TARGETS = {
    'HV-01': _ALL, 'HV-02': _ALL, 'HV-03': {"esxi", "vcenter"}, 'HV-04': _ALL, 'HV-05': _ALL, 'HV-06': _ALL,
    'HV-07': {"esxi", "vcenter", "kvm"}, 'HV-08': _ALL, 'HV-09': _ALL, 'HV-10': _ALL, 'HV-11': {"esxi", "vcenter"},
    'HV-12': _E, 'HV-13': _E, 'HV-14': _ALL, 'HV-15': {"esxi", "vcenter", "kvm"}, 'HV-16': _E, 'HV-17': _E, 'HV-18': _E,
    'HV-19': {"esxi", "xenserver"}, 'HV-20': _E, 'HV-21': _E, 'HV-22': _E, 'HV-23': {"esxi", "xenserver"}, 'HV-24': _E,
    'HV-25': _ALL,
}


def applies(product: str, code: str) -> bool:
    return product in TARGETS.get(code, _ALL)


def _norm(s):
    return re.sub(r"[^0-9a-z가-힣]", "", str(s or "").lower())


_NH = {_norm(v[0]): k for k, v in ITEMS.items()}
_ALIASES = {
    'HV-01': ['계정로그오프세션관리'], 'HV-03': ['관리자계정관리'], 'HV-09': ['ntp'], 'HV-11': ['mob'], 'HV-12': ['esxishell비활성'],
    'HV-13': ['esxishell세션'], 'HV-20': ['클립보드'], 'HV-21': ['드래그'], 'HV-22': ['mac주소'], 'HV-23': ['promiscuous', '무차별'],
    'HV-24': ['forged', '위조전송'], 'HV-25': ['주기적보안패치'],
}


def resolve_item(name: str):
    import difflib
    n = _norm(name)
    if not n:
        return None, "이름 없음"
    if n in _NH:
        return _NH[n], "이름(2026판)"
    best = difflib.get_close_matches(n, list(_NH), n=1, cutoff=0.88)
    if best:
        return _NH[best[0]], "이름 유사"
    for k, al in _ALIASES.items():
        if any(a in n for a in al):
            return k, "이름 유사"
    return None, "매칭 실패"
