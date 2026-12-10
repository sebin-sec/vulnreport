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


# Unix 공통 출력(서비스 동작 상태, 계정 목록, 공통 파일 목록/권한)으로 판단하는 항목: AIX/HP-UX/Solaris 에서도 공통 룰을 먼저 쓴다.
# 비밀번호 정책(U-02), 계정 잠금(U-03), shadow 파일(U-18), 환경파일(U-24), 접근통제(U-28), 시각 동기화(U-65) 등 OS 설정은 OS 전용 룰.
COMMON_ON_UNIX = {"U-05", "U-06", "U-13", "U-17", "U-32", "U-34", "U-36", "U-38", "U-42", "U-43", "U-44", "U-45", "U-47",
                  "U-48", "U-50", "U-52", "U-53", "U-56", "U-57", "U-59", "U-62", "U-66", "U-67"}


def _judge_legacy(R: LinuxResult) -> dict:
    """AIX/HP-UX/Solaris: 각 OS 의 설정 파일/명령 출력을 읽는 OS 전용 룰을 쓰고, 룰이 없는 항목은 인터뷰.
    COMMON_ON_UNIX 항목은 OS 전용 룰이 증거를 읽지 못해 인터뷰가 되면 공통 룰(서비스 상태/계정/파일 목록)로 한 번 더 판단한다."""
    from .rules_legacy_unix import LEGACY
    out = {}
    for c in ALL_CODES:
        blk = R.ev(c)
        fn = LEGACY.get(c)
        v = _legacy_one(R, c, blk, fn)
        if v.result == INTERVIEW and c in COMMON_ON_UNIX and RULES.get(c) and blk is not None:
            try:
                vc = _guarded(R, c, RULES[c])
            except Exception:
                vc = None
            if vc is not None and vc.result != INTERVIEW:
                v = vc
        out[c] = v
    return out


def _legacy_one(R, c, blk, fn) -> Verdict:
    if blk is None:
        return Verdict(c, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
    if fn is None:
        return Verdict(c, INTERVIEW, f"{R.os_family.upper()} 전용 자동 판정 룰이 없어 증거 원문 기준 수동 확인 필요", (blk.block_id,), False)
    try:
        return fn(R, c, blk, R.os_family)
    except Exception as e:
        return Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (blk.block_id,), False)


def judge(R: LinuxResult) -> dict:
    if getattr(R, "os_family", None) in ("aix", "hpux", "solaris"):
        return _judge_legacy(R)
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
    if getattr(R, "os_family", None) in ("aix", "hpux", "solaris"):
        return out
    for k, fn in RULES.items():
        if k not in out and not k.startswith("W-"):       # W-xx 는 Windows 룰(같은 등록부를 공유)
            try:
                v = _guarded(R, k, fn)
            except Exception as e:
                v = Verdict(k, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
            # 룰이 판정을 내지 못한 보조 키(증거 블록 없음)는 인터뷰로 둔다(None 을 보고서 입력부에 넘기지 않는다)
            out[k] = v if v is not None else Verdict(k, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
    return out
