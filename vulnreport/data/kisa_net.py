"""KISA 2026 네트워크 장비 점검 항목(N-01~N-38)과 항목별 점검 대상 장비(가이드의 '점검 대상' 기준).
보고서 양식(구판)은 항목 번호 순서와 이름이 2026 가이드와 달라서, 항목 이름으로 짝짓는다."""
import re

# 코드: (점검항목, 점검영역, 위험도)
ITEMS = {
    'N-01': ('비밀번호 설정', '계정 관리', '상'),
    'N-02': ('비밀번호 복잡성 설정', '계정 관리', '상'),
    'N-03': ('암호화된 비밀번호 사용', '계정 관리', '상'),
    'N-04': ('계정 잠금 임계값 설정', '계정 관리', '상'),
    'N-05': ('사용자·명령어별 권한 수준 설정', '계정 관리', '중'),
    'N-06': ('VTY 접근(ACL) 설정', '접근 관리', '상'),
    'N-07': ('세션 종료 시간 설정', '접근 관리', '상'),
    'N-08': ('VTY 접속 시 안전한 프로토콜 사용', '접근 관리', '중'),
    'N-09': ('불필요한 보조 입출력 포트 사용 금지', '접근 관리', '중'),
    'N-10': ('로그온 시 경고 메시지 설정', '접근 관리', '중'),
    'N-11': ('원격 로그서버 사용', '접근 관리', '중'),
    'N-12': ('주기적 보안 패치 및 벤더 권고사항 적용', '패치 관리', '상'),
    'N-13': ('로깅 버퍼 크기 설정', '로그 관리', '중'),
    'N-14': ('정책에 따른 로깅 설정', '로그 관리', '중'),
    'N-15': ('NTP 및 시각 동기화 설정', '로그 관리', '중'),
    'N-16': ('Timestamp 로그 설정', '로그 관리', '하'),
    'N-17': ('SNMP 서비스 확인', '기능 관리', '상'),
    'N-18': ('SNMP Community String 복잡성 설정', '기능 관리', '상'),
    'N-19': ('SNMP ACL 설정', '기능 관리', '상'),
    'N-20': ('SNMP Community 권한 설정', '기능 관리', '상'),
    'N-21': ('TFTP 서비스 차단', '기능 관리', '상'),
    'N-22': ('Spoofing 방지 필터링 적용', '기능 관리', '상'),
    'N-23': ('DDoS 공격 방어 설정 또는 DDoS 장비 사용', '기능 관리', '상'),
    'N-24': ('사용하지 않는 인터페이스 비활성화', '기능 관리', '상'),
    'N-25': ('TCP Keepalive 서비스 설정', '기능 관리', '중'),
    'N-26': ('Finger 서비스 차단', '기능 관리', '중'),
    'N-27': ('웹 서비스 차단', '기능 관리', '중'),
    'N-28': ('TCP/UDP small 서비스 차단', '기능 관리', '중'),
    'N-29': ('Bootp 서비스 차단', '기능 관리', '중'),
    'N-30': ('CDP 서비스 차단', '기능 관리', '중'),
    'N-31': ('Directed-broadcast 차단', '기능 관리', '중'),
    'N-32': ('Source 라우팅 차단', '기능 관리', '중'),
    'N-33': ('Proxy ARP 차단', '기능 관리', '중'),
    'N-34': ('ICMP unreachable, Redirect 차단', '기능 관리', '중'),
    'N-35': ('identd 서비스 차단', '기능 관리', '중'),
    'N-36': ('Domain Lookup 차단', '기능 관리', '중'),
    'N-37': ('pad 차단', '기능 관리', '중'),
    'N-38': ('mask-reply 차단', '기능 관리', '중'),
}
NAMES_NET = {k: v[0] for k, v in ITEMS.items()}

PRODUCT_LABEL = {"cisco": "Cisco IOS 계열", "juniper": "Juniper Junos", "alteon": "Radware Alteon", "piolink": "Piolink PLOS", "passport": "Passport"}

# 가이드 '점검 대상': 항목별 대상 장비 계열(대상이 아니면 N/A)
_A = {"cisco", "juniper", "alteon", "piolink", "passport"}
_C = {"cisco"}
_CJ = {"cisco", "juniper"}
_CAJ = {"cisco", "alteon", "juniper"}
TARGETS = {
    'N-01': _A, 'N-02': _A, 'N-03': _CJ, 'N-04': _A, 'N-05': {"cisco", "alteon", "juniper", "piolink"}, 'N-06': _A,
    'N-07': {"cisco", "alteon", "juniper", "piolink"}, 'N-08': {"cisco", "alteon", "juniper", "piolink"}, 'N-09': _CJ, 'N-10': _CAJ,
    'N-11': {"cisco", "alteon", "juniper", "piolink"}, 'N-12': _A, 'N-13': {"cisco", "piolink"}, 'N-14': _CJ, 'N-15': _CAJ, 'N-16': _C,
    'N-17': _A, 'N-18': _A, 'N-19': _A, 'N-20': _A, 'N-21': _C, 'N-22': _CJ, 'N-23': _CJ,
    'N-24': {"cisco", "alteon", "juniper", "piolink"}, 'N-25': _C, 'N-26': _CJ, 'N-27': _C, 'N-28': _C, 'N-29': _CAJ, 'N-30': _C,
    'N-31': {"cisco", "alteon", "passport"}, 'N-32': _CJ, 'N-33': _CJ, 'N-34': _CJ, 'N-35': _C, 'N-36': _C, 'N-37': _C, 'N-38': _C,
}


def applies(product: str, code: str) -> bool:
    return product in TARGETS.get(code, _A)


def _norm(s):
    s = str(s or "").lower().replace("패스워드", "비밀번호").replace("mask-rely", "maskreply")
    return re.sub(r"[^0-9a-z가-힣]", "", s)


_NN = {_norm(v[0]): k for k, v in ITEMS.items()}
# 구판 양식·결과 파일이 쓰는 다른 이름(핵심어)
_ALIASES = {
    'N-01': ['비밀번호설정'], 'N-03': ['암호화된비밀번호'], 'N-05': ['사용자명령어별권한'], 'N-07': ['sessiontimeout', '세션종료시간'],
    'N-08': ['안전한프로토콜'], 'N-09': ['보조입출력포트', '보조입출력'], 'N-10': ['경고메시지'], 'N-11': ['원격로그서버'],
    'N-12': ['보안패치및벤더권고', '최신보안패치'], 'N-13': ['로깅버퍼'], 'N-14': ['정책에따른로깅'], 'N-15': ['ntp'],
    'N-16': ['timestamp'], 'N-17': ['snmp서비스'], 'N-18': ['snmpcommunitystring', 'snmpcommunity복잡성'], 'N-19': ['snmpacl'],
    'N-20': ['snmp커뮤니티권한', 'snmpcommunity권한'], 'N-21': ['tftp'], 'N-22': ['spoofing'], 'N-23': ['ddos'],
    'N-24': ['사용하지않는인터페이스'], 'N-25': ['tcpkeepalive'], 'N-26': ['finger'], 'N-27': ['웹서비스차단'],
    'N-28': ['small서비스', 'smallservice'], 'N-29': ['bootp'], 'N-30': ['cdp'], 'N-31': ['directedbroadcast'],
    'N-32': ['source라우팅', 'sourcerouting'], 'N-33': ['proxyarp'], 'N-34': ['icmpunreachable'], 'N-35': ['identd'],
    'N-36': ['domainlookup'], 'N-37': ['pad차단'], 'N-38': ['maskreply'],
}


def resolve_item(name: str):
    import difflib
    n = _norm(name)
    if not n:
        return None, "이름 없음"
    if n in _NN:
        return _NN[n], "이름(2026판)"
    best = difflib.get_close_matches(n, list(_NN), n=1, cutoff=0.88)
    if best:
        return _NN[best[0]], "이름 유사"
    for k, al in _ALIASES.items():
        if any(a in n for a in al):
            return k, "이름 유사"
    return None, "매칭 실패"
