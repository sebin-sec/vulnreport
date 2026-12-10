"""Windows PC(PC-01~PC-18) 판정 엔진 공개 API. 다른 엔진과 같은 규칙: 증거 없이는 양호/취약을 내지 않는다."""
from vulnreport.parsers.linux_kisa import LinuxResult

from . import pc_rules  # noqa: F401  (룰 등록)
from .base import INTERVIEW, RULES, Verdict

ALL_CODES = [f"PC-{i:02d}" for i in range(1, 19)]
# 항목 블록 밖(파일 전체)의 출력도 증거로 쓰는 항목: 블록이 비어 있어도 룰이 판단한다
_GLOBAL = {"PC-03", "PC-10", "PC-11", "PC-12", "PC-18"}


def judge(R: LinuxResult) -> dict:
    out = {}
    for c in ALL_CODES:
        fn = RULES.get(c)
        b = R.ev(c)
        try:
            if b is None:
                v = Verdict(c, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
            elif not b.evidence_text.strip() and c not in _GLOBAL:
                v = Verdict(c, INTERVIEW, "해당 항목의 증거가 결과 파일에 없음(빈 블록)", (b.block_id,), False)
            else:
                v = fn(R, c) if fn else None
        except Exception as e:
            v = Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
        out[c] = v or Verdict(c, INTERVIEW, "해당 항목 판정 룰이 아직 없음: 수동 확인 필요", (), False)
    return out


def judge_for_report(R: LinuxResult) -> dict:
    return judge(R)
