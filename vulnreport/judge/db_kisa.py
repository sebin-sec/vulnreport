"""DBMS(D-01~D-26) 판정 엔진 공개 API. 다른 엔진과 같은 규칙: 증거 없이는 양호/취약을 내지 않는다."""
from vulnreport.data.kisa_db import ITEMS, applies as _applies, targets
from vulnreport.parsers.linux_kisa import LinuxResult

from . import db_rules, db_rules_cubrid, db_rules_mssql, db_rules_mongo, db_rules_mssql_extra, db_rules_oracle, db_rules_oracle_extra, db_rules_pg, db_rules_altibase  # noqa: F401  (룰 등록)
from .base import INTERVIEW, NA, Verdict
from .db_rules import DB_RULES, has_na

ALL_CODES = [f"D-{i:02d}" for i in range(1, 27)]
_KNOWN = set().union(*(targets(c) for c in ITEMS))      # 가이드의 점검 대상 목록에 이름이 나오는 DBMS


def applies(code, dbms):
    """가이드의 점검 대상에 해당 DBMS 가 들어 있는가. 가이드에 이름이 없는 DBMS(예: MongoDB)는 Oracle/MSSQL/Windows 전용 항목만 제외한다."""
    if dbms in _KNOWN:
        return _applies(code, dbms)
    return not targets(code) <= {"oracle", "mssql", "windows_os"}      # Oracle/MSSQL/Windows 전용 항목만 해당하지 않는 것으로 본다
_LABEL = {"mysql": "MySQL", "oracle": "Oracle", "mssql": "MSSQL", "postgresql": "PostgreSQL", "mongodb": "MongoDB",
          "cubrid": "Cubrid", "tibero": "Tibero", "altibase": "Altibase"}


def _one(R: LinuxResult, code: str) -> Verdict:
    dbms = getattr(R, "dbms", None)
    label = _LABEL.get(dbms, "해당 DBMS")
    b = R.ev(code)
    lines = [l for l in (list(b.preface) if b is not None else []) if l.strip()]
    if b is None or not lines:
        if dbms and not applies(code, dbms):
            return Verdict(code, NA, f"KISA 가이드의 점검 대상 DBMS({ITEMS[code][3]})에 {label}가 없어 해당하지 않음", (), True)
        return Verdict(code, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
    if has_na(lines) and not any(l.strip().startswith(("|", "+")) for l in lines):
        if dbms and not applies(code, dbms):
            return Verdict(code, NA, f"KISA 가이드의 점검 대상 DBMS({ITEMS[code][3]})에 {label}가 없고 결과 파일도 해당 없음으로 기록함", (b.block_id,), True)
        return Verdict(code, INTERVIEW, f"결과 파일에 해당 없음으로 기록되어 있으나 가이드의 점검 대상({ITEMS[code][3]})에 {label}가 포함됨: 확인 필요", (b.block_id,), False)
    fn = DB_RULES.get((dbms, code))
    if fn is None and dbms and not applies(code, dbms):
        return Verdict(code, NA, f"KISA 가이드의 점검 대상 DBMS({ITEMS[code][3]})에 {label}가 없어 해당하지 않음", (b.block_id,), True)
    if fn is None:
        return Verdict(code, INTERVIEW, f"{label} 용 판정 룰이 아직 없음: 수동 확인 필요", (b.block_id,), False)
    v = fn(R, code)
    if v is not None and not v.block_ids:
        v.block_ids = (b.block_id,)
    return v


def judge(R: LinuxResult) -> dict:
    out = {}
    for c in ALL_CODES:
        try:
            v = _one(R, c)
        except Exception as e:      # 파싱 예외가 전체 판정을 막지 않도록 인터뷰로 격하
            v = Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
        out[c] = v
    return out


def judge_for_report(R: LinuxResult) -> dict:
    return judge(R)
