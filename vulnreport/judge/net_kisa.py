"""네트워크 장비(N-01~N-38) 판정 엔진 공개 API.
설정 파일(running-config 등)을 그대로 읽고 KISA 2026 가이드의 판단 기준으로 판정한다.
가이드가 점검 대상으로 삼지 않는 장비 계열은 N/A, 설정만으로 알 수 없는 항목은 인터뷰."""
from vulnreport.data.kisa_net import ITEMS, PRODUCT_LABEL, applies
from vulnreport.parsers.linux_kisa import LinuxResult

from . import net_rules
from . import net_rules_junos  # noqa: F401  (룰 등록)
from . import net_rules_other  # noqa: F401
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
            else:
                fn = net_rules.NET_RULES.get((prod, c)) or net_rules.NET_RULES.get((None, c))
                v = fn(R, c, b) if fn else None
        except Exception as e:
            v = Verdict(c, INTERVIEW, f"자동 판정 중 오류({type(e).__name__}): 수동 확인 필요", (), False)
        out[c] = v or Verdict(c, INTERVIEW, "이 장비 계열의 해당 항목 판정 룰이 아직 없음: 수동 확인 필요", (), False)
    return out


def judge_for_report(R: LinuxResult) -> dict:
    return judge(R)
