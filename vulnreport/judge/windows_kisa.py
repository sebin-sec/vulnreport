"""Windows 서버(W-01~W-64) 판정 엔진 공개 API. Linux 엔진과 같은 규칙: 증거 없이는 양호/취약을 내지 않는다."""
from vulnreport.parsers.linux_kisa import LinuxResult

from . import windows_rules  # noqa: F401  (룰 등록)
from .base import INTERVIEW, RULES, Verdict
from .linux_kisa import evidence_gap

_OS_BASED = {"W-26"}
ALL_CODES = [f"W-{i:02d}" for i in range(1, 65)]


def _guarded(R: LinuxResult, code: str, fn):
    b = R.ev(code)
    if b is None:
        return Verdict(code, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
    gap = evidence_gap(b) if code not in _OS_BASED else None      # OS 버전만으로 판정 가능한 항목은 증거 블록이 비어 있어도 룰이 판단한다
    if gap:
        return Verdict(code, INTERVIEW, gap, (b.block_id,), False)
    return fn(R, code)


def judge(R: LinuxResult) -> dict:
    out = {}
    for c in ALL_CODES:
        fn = RULES.get(c)
        try:
            v = _guarded(R, c, fn) if fn else None
        except Exception as e:      # 파싱 예외가 전체 판정을 막지 않도록 인터뷰로 격하
            v = Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
        out[c] = v or Verdict(c, INTERVIEW, "해당 항목 판정 룰이 아직 없음: 수동 확인 필요", (), False)
    return out


def judge_for_report(R: LinuxResult) -> dict:
    return judge(R)
