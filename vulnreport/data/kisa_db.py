"""KISA 2026 DBMS 점검 항목(D-01~D-26): 항목 이름/영역/위험도와 가이드가 정한 점검 대상 DBMS."""
import re

# 코드: (점검항목, 점검영역, 위험도, 가이드의 대상)
ITEMS = {
    'D-01': ('기본 계정의 비밀번호, 정책 등을 변경하여 사용', '계정 관리', '상', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL, Cubrid 등'),
    'D-02': ('데이터베이스의 불필요 계정을 제거하거나, 잠금설정 후 사용', '계정 관리', '상', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL, Cubrid 등'),
    'D-03': ('비밀번호 사용 기간 및 복잡도를 기관의 정책에 맞도록 설정', '계정 관리', '상', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL 등'),
    'D-04': ('데이터베이스 관리자 권한을 꼭 필요한 계정 및 그룹에 대해서만 허용', '계정 관리', '상', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL, Cubrid 등'),
    'D-05': ('비밀번호 재사용에 대한 제약 설정', '계정 관리', '중', 'Oracle DB, Altibase, Tibero 등'),
    'D-06': ('DB 사용자 계정을 개별적으로 부여하여 사용', '계정 관리', '중', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL 등'),
    'D-07': ('root 권한으로 서비스 구동 제한', '계정 관리', '중', 'Oracle DB, MySQL, Altibase, Cubrid 등'),
    'D-08': ('안전한 암호화 알고리즘 사용', '계정 관리', '상', 'Oracle DB, MSSQL, MySQL, Tibero, PostgreSQL 등'),
    'D-09': ('일정 횟수의 로그인 실패 시 이에 대한 잠금정책 설정', '계정 관리', '중', 'Oracle DB, Altibase, Tibero 등'),
    'D-10': ('원격에서 DB 서버로의 접속 제한', '접근 관리', '상', 'Windows OS, Oracle DB, MySQL, Altibase, Tibero, PostgreSQL 등'),
    'D-11': ('DBA 이외의 인가되지 않은 사용자가 시스템 테이블에 접근할 수 없도록 설정', '접근 관리', '상', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL 등'),
    'D-12': ('안전한 리스너 비밀번호 설정 및 사용', '접근 관리', '상', 'Oracle DB'),
    'D-13': ('불필요한 ODBC/OLE-DB 데이터 소스와 드라이브를 제거하여 사용', '접근 관리', '중', 'Windows OS'),
    'D-14': ('데이터베이스의 주요 설정 파일, 비밀번호 파일 등과 같은 주요 파일들의 접근 권한이 적절하게 설정', '접근 관리', '중', 'Oracle DB, PostgreSQL, Cubrid 등'),
    'D-15': ('관리자 이외의 사용자가 오라클 리스너의 접속을 통해 리스너 로그 및 trace 파일에 대한 변경 제한', '접근 관리', '하', 'Oracle DB'),
    'D-16': ('Windows 인증 모드 사용', '접근 관리', '하', 'MSSQL'),
    'D-17': ('Audit Table은 데이터베이스 관리자 계정으로 접근하도록 제한', '옵션 관리', '하', 'Oracle DB, Altibase, Tibero 등'),
    'D-18': ('응용프로그램 또는 DBA 계정의 Role이 Public으로 설정되지 않도록 조정', '옵션 관리', '상', 'Oracle DB, Altibase, Tibero, Cubrid 등'),
    'D-19': ('OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정', '옵션 관리', '상', 'Oracle DB'),
    'D-20': ('인가되지 않은 Object Owner의 제한', '옵션 관리', '하', 'Oracle DB, Altibase, Tibero, PostgreSQL 등'),
    'D-21': ('인가되지 않은 GRANT OPTION 사용 제한', '옵션 관리', '중', 'Oracle DB,  MySQL, Altibase, Tibero 등'),
    'D-22': ('데이터베이스의 자원 제한 기능을 TRUE로 설정', '옵션 관리', '하', 'Oracle DB'),
    'D-23': ('xp_cmdshell 사용 제한', '옵션 관리', '상', 'MSSQL'),
    'D-24': ('Registry Procedure 권한 제한', '옵션 관리', '상', 'MSSQL'),
    'D-25': ('주기적 보안 패치 및 벤더 권고 사항 적용', '패치 관리', '상', 'Oracle DB, MSSQL, MySQL, Altibase, Tibero, PostgreSQL, Cubrid 등'),
    'D-26': ('데이터베이스의 접근, 변경, 삭제 등의 감사 기록이 기관의 감사 기록 정책에 적합하도록 설정', '패치 관리', '상', 'Oracle DB, MSSQL, Altibase, Tibero, PostgreSQL 등'),
}
NAMES_D = {k: v[0] for k, v in ITEMS.items()}

# 가이드 대상 문구에 나오는 이름 -> DBMS 키
_DBMS_WORDS = {"oracle": "oracle", "mssql": "mssql", "mysql": "mysql", "altibase": "altibase", "tibero": "tibero",
               "postgresql": "postgresql", "cubrid": "cubrid", "windows os": "windows_os", "mongodb": "mongodb"}


def targets(code: str) -> set:
    """가이드가 해당 항목의 점검 대상으로 적은 DBMS 키 집합."""
    t = ITEMS[code][3].lower()
    return {v for k, v in _DBMS_WORDS.items() if k in t}


def applies(code: str, dbms: str) -> bool:
    """가이드의 점검 대상에 해당 DBMS 가 들어 있는가. (Windows OS 대상 항목은 Windows 에서 돌리는 모든 DBMS 에 해당)"""
    return dbms in targets(code)


def _norm(s):
    from .kisa_unix import norm
    return norm(s)


_ND = {_norm(v[0]): k for k, v in ITEMS.items()}


def resolve_item(name: str):
    """보고서 항목 이름 -> (판정 키 'D-xx', 방식). 매칭 못하면 (None, 사유)."""
    import difflib
    n = _norm(name)
    if n in _ND:
        return _ND[n], "이름(2026판)"
    best = difflib.get_close_matches(n, list(_ND), n=1, cutoff=0.88)
    if best:
        return _ND[best[0]], "이름 유사"
    return None, "매칭 실패"


# 이름이 조금 다르게 적히는 항목의 표기(제목에 키워드가 들어 있으면 그 항목으로 본다). 앞에서부터 먼저 맞는 것.
ALIASES = (
    ("불필요한 계정", "D-02"), ("취약한 패스워드", "D-03"), ("취약한 비밀번호", "D-03"), ("패스워드 사용", "D-03"), ("권한 부여 옵션", "D-21"),
    ("grant option", "D-21"), ("root 권한", "D-07"), ("서버 구동", "D-07"), ("환경설정 파일", "D-14"), ("설정 파일 권한", "D-14"),
    ("설정파일", "D-14"), ("실행 및 설정", "D-14"), ("암호화 알고리즘", "D-08"), ("로그 활성화", "D-26"), ("감사 기록", "D-26"),
    ("감사 로그", "D-26"), ("최신 패치", "D-25"), ("보안패치", "D-25"), ("보안 패치", "D-25"), ("접근 통제", "D-10"), ("접근 제한", "D-10"),
    ("원격 접속", "D-10"), ("관리자 권한", "D-04"),
)


def match_alias(title: str):
    t = str(title or "").lower()
    for kw, code in ALIASES:
        if kw in t:
            return code
    return None
