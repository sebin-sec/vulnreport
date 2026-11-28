"""Linux KISA(U-01~U-67) 판정 엔진 공개 API.

결과 파일의 증거 텍스트를 직접 읽어 항목 코드별로 판정한다.
증거만으로 확정할 수 없는 항목은 억지로 양호/취약을 찍지 않고 '인터뷰'로 남긴다.
"""
import re

from vulnreport.parsers.linux_kisa import LinuxResult

from . import rules  # noqa: F401  (룰 등록)
from .base import BAD, GOOD, INTERVIEW, NA, RULES, Verdict

ALL_CODES = [f"U-{i:02d}" for i in range(1, 68)]


# 출력이 비어 있으면 '없다'는 뜻이 되는 조회 명령(프로세스/서비스 목록, 특정 파일 ls, 디렉터리 find)
_LIST_CMD = re.compile(r"\b(ps\s+-ef|ps\s+aux|chkconfig\s+--list|systemctl\s+list|netstat|ss\s+-|ls\s+-\S+\s+/\S+|find\s+/\S+)")
# 소제목 줄 자체가 점검 결과를 담은 경우(예: [Postfix_VRFY제한미흡:/etc/postfix/main.cf])
_FINDING_TITLE = re.compile(r"미흡|취약|부적절|과도|노출")
_SKIPPED = re.compile(r"수동\s*진단|수동\s*점검|실행\s*안\s*함|수행\s*안\s*함|점검\s*불가|미\s*수행")


def evidence_gap(b):
    """항목 증거가 판정에 쓸 수 없는 상태면 그 사유, 아니면 None.
    - 증거가 한 줄도 없음(빈 블록)
    - 점검을 건너뛰었다고 적혀 있음(수동진단 필요, 실행 안함 등)
    '프로세스/서비스 목록 명령만 있고 출력이 없는' 경우는 해당 서비스가 없다는 증거이므로 증거로 인정한다."""
    body = [l for l in list(b.preface) + [x for s in b.sections for x in s.lines] if l.strip() and not l.strip().startswith("#")]
    if not body:
        if any(_LIST_CMD.search(s.title) or _FINDING_TITLE.search(s.title) for s in b.sections):
            return None
        return "해당 항목의 증거가 결과 파일에 없음(빈 블록)"
    if len(body) <= 3 and any(_SKIPPED.search(l) for l in body):
        return "점검을 수행하지 않았다고 기록되어 있음: " + next(l.strip() for l in body if _SKIPPED.search(l))[:60]
    return None


def _guarded(R: LinuxResult, code: str, fn):
    """증거 공백 안전장치를 거쳐 룰을 실행한다."""
    base = code.split("#")[0]
    b = R.ev(base) if base.startswith("U-") else None
    if b is not None:
        gap = evidence_gap(b)
        if gap:
            return Verdict(code, INTERVIEW, gap, (b.block_id,), False)
    return fn(R, code)


def judge(R: LinuxResult) -> dict:
    out = {}
    for c in ALL_CODES:
        fn = RULES.get(c)
        try:
            v = _guarded(R, c, fn) if fn else None
        except Exception as e:  # 파싱 예외가 전체 판정을 막지 않도록 인터뷰로 격하
            v = Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
        out[c] = v or Verdict(c, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
    return out


def judge_for_report(R: LinuxResult) -> dict:
    """보고서 입력용: 2026 코드 판정 + 구판 양식 대응용 하위/수동 항목('U-02#len', 'MANUAL:...')."""
    out = judge(R)
    for k, fn in RULES.items():
        if k not in out and not k.startswith("W-"):       # W-xx 는 Windows 룰(같은 등록부를 공유)
            try:
                v = _guarded(R, k, fn)
            except Exception as e:
                v = Verdict(k, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
            # 룰이 판정을 내지 못한 보조 키(증거 블록 없음)는 인터뷰로 둔다(None 을 보고서 입력부에 넘기지 않는다)
            out[k] = v if v is not None else Verdict(k, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
    return out
