"""가상화 장비(HV-01~HV-25) 판정 엔진 공개 API.

가이드가 점검 대상으로 삼지 않는 제품은 N/A, 증거가 없으면 양호/취약을 내지 않는다(인터뷰).
룰은 (제품, 항목) 단위로 등록한다(hv_rules.HV_RULES). 제품 공통 룰은 제품 자리에 None.
"""
from vulnreport.data.kisa_hv import ITEMS, PRODUCT_LABEL, applies
from vulnreport.parsers.linux_kisa import LinuxResult

from . import hv_rules  # noqa: F401  (룰 등록)
from . import hv_rules_kvm  # noqa: F401
from . import hv_rules_xen  # noqa: F401
from . import hv_rules_vcenter  # noqa: F401
from .base import INTERVIEW, NA, Verdict

ALL_CODES = sorted(ITEMS)


def judge(R: LinuxResult) -> dict:
    out = {}
    prod = getattr(R, "product", None)
    for c in ALL_CODES:
        b = R.ev(c)
        try:
            if prod and not applies(prod, c):
                v = Verdict(c, NA, f"가이드상 {PRODUCT_LABEL.get(prod, prod)}은(는) 이 항목의 점검 대상이 아님", (b.block_id,) if b else (), True)
            elif b is None:
                v = Verdict(c, INTERVIEW, "결과 파일에서 해당 항목 증거를 찾지 못함", (), False)
            elif not b.evidence_text.strip():
                v = Verdict(c, INTERVIEW, "해당 항목의 증거가 결과 파일에 없음(빈 블록)", (b.block_id,), False)
            else:
                fn = hv_rules.HV_RULES.get((prod, c)) or hv_rules.HV_RULES.get((None, c))
                v = fn(R, c, b) if fn else None
        except Exception as e:
            v = Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
        out[c] = v or Verdict(c, INTERVIEW, "이 제품의 해당 항목 판정 룰이 아직 없음: 수동 확인 필요", (), False)
    return out


def judge_for_report(R: LinuxResult) -> dict:
    return judge(R)
