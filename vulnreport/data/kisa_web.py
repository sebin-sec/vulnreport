"""KISA 2026 웹 서비스 점검 항목(WEB-01~WEB-26)과 항목별 점검 대상 제품(Apache, Tomcat, Nginx, IIS, JEUS, WebtoB)."""
import re

# 코드: (점검항목, 점검영역, 위험도)
ITEMS = {
    'WEB-01': ('Default 관리자 계정명 변경', '계정 관리', '상'),
    'WEB-02': ('취약한 비밀번호 사용 제한', '계정 관리', '상'),
    'WEB-03': ('비밀번호 파일 권한 관리', '계정 관리', '상'),
    'WEB-04': ('웹 서비스 디렉터리 리스팅 방지 설정', '서비스 관리', '상'),
    'WEB-05': ('지정하지 않은 CGI/ISAPI 실행 제한', '서비스 관리', '상'),
    'WEB-06': ('웹 서비스 상위 디렉터리 접근 제한 설정', '서비스 관리', '상'),
    'WEB-07': ('웹 서비스 경로 내 불필요한 파일 제거', '서비스 관리', '중'),
    'WEB-08': ('웹 서비스 파일 업로드 및 다운로드 용량 제한', '서비스 관리', '하'),
    'WEB-09': ('웹 서비스 프로세스 권한 제한', '서비스 관리', '상'),
    'WEB-10': ('불필요한 프록시 설정 제한', '서비스 관리', '상'),
    'WEB-11': ('웹 서비스 경로 설정', '서비스 관리', '중'),
    'WEB-12': ('웹 서비스 링크 사용 금지', '서비스 관리', '중'),
    'WEB-13': ('웹 서비스 설정 파일 노출 제한', '서비스 관리', '상'),
    'WEB-14': ('웹 서비스 경로 내 파일의 접근 통제', '서비스 관리', '상'),
    'WEB-15': ('웹 서비스의 불필요한 스크립트 매핑 제거', '서비스 관리', '상'),
    'WEB-16': ('웹 서비스 헤더 정보 노출 제한', '서비스 관리', '중'),
    'WEB-17': ('웹 서비스 가상 디렉토리 삭제', '서비스 관리', '중'),
    'WEB-18': ('웹 서비스 WebDAV 비활성화', '서비스 관리', '상'),
    'WEB-19': ('웹 서비스 SSI(Server Side Includes) 사용 제한', '보안 설정', '중'),
    'WEB-20': ('SSL/TLS 활성화', '보안 설정', '상'),
    'WEB-21': ('HTTP 리디렉션', '보안 설정', '중'),
    'WEB-22': ('에러 페이지 관리', '보안 설정', '하'),
    'WEB-23': ('LDAP 알고리즘 적절하게 구성', '보안 설정', '중'),
    'WEB-24': ('별도의 업로드 경로 사용 및 권한 설정', '패치 및 로그 관리', '중'),
    'WEB-25': ('주기적 보안 패치 및 벤더 권고사항 적용', '패치 및 로그 관리', '상'),
    'WEB-26': ('로그 디렉터리 및 파일 권한 설정', '패치 및 로그 관리', '중'),
}
NAMES_WEB = {k: v[0] for k, v in ITEMS.items()}

PRODUCTS = ("apache", "tomcat", "nginx", "iis", "jeus", "webtob")
PRODUCT_LABEL = {"apache": "Apache", "tomcat": "Tomcat", "nginx": "Nginx", "iis": "IIS", "jeus": "JEUS", "webtob": "WebtoB"}
_ALL = set(PRODUCTS)
# 가이드의 항목별 '대상'
TARGETS = {
    'WEB-01': {"tomcat", "jeus"}, 'WEB-02': {"tomcat", "iis", "jeus"}, 'WEB-03': {"tomcat", "iis", "jeus"},
    'WEB-04': _ALL, 'WEB-05': _ALL - {"jeus"}, 'WEB-06': _ALL - {"jeus"},
    'WEB-07': _ALL, 'WEB-08': _ALL, 'WEB-09': _ALL, 'WEB-10': _ALL, 'WEB-11': _ALL, 'WEB-12': _ALL,
    'WEB-13': {"tomcat", "iis", "jeus"}, 'WEB-14': _ALL, 'WEB-15': {"tomcat", "iis", "jeus"}, 'WEB-16': _ALL,
    'WEB-17': {"apache", "tomcat", "nginx", "webtob"}, 'WEB-18': {"apache", "nginx", "iis", "webtob"},
    'WEB-19': _ALL - {"jeus"}, 'WEB-20': {"apache", "nginx", "iis", "webtob"}, 'WEB-21': {"apache", "nginx", "iis", "webtob"},
    'WEB-22': _ALL, 'WEB-23': {"tomcat"}, 'WEB-24': _ALL, 'WEB-25': _ALL, 'WEB-26': _ALL,
}


def applies(product: str, code: str) -> bool:
    """가이드가 이 제품을 점검 대상으로 하는 항목인가(아니면 N/A)."""
    return product in TARGETS.get(code, _ALL)


def _norm(s):
    return re.sub(r"[^0-9a-z가-힣]", "", str(s or "").lower())


_NW = {_norm(v[0]): k for k, v in ITEMS.items()}
_ALIASES = {
    'WEB-02': ['관리자비밀번호복잡성'], 'WEB-05': ['cgi실행제한', 'cgiisapi'], 'WEB-12': ['링크사용금지'],
    'WEB-13': ['설정파일노출'], 'WEB-15': ['스크립트매핑'], 'WEB-17': ['가상디렉터리삭제', '가상디렉토리삭제'],
    'WEB-19': ['ssi'], 'WEB-20': ['ssltls'], 'WEB-26': ['로그디렉터리및파일권한'],
}


def resolve_item(name: str):
    """보고서 항목 이름 -> (키 'WEB-xx', 방식). 매칭 못하면 (None, 사유)."""
    import difflib
    n = _norm(name)
    if not n:
        return None, "이름 없음"
    if n in _NW:
        return _NW[n], "이름(2026판)"
    best = difflib.get_close_matches(n, list(_NW), n=1, cutoff=0.88)
    if best:
        return _NW[best[0]], "이름 유사"
    for k, al in _ALIASES.items():
        if any(a in n for a in al):
            return k, "이름 유사"
    return None, "매칭 실패"
