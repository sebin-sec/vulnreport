"""보고서 '현황' 칸에 넣을 원문: 결과 파일에 실제로 적혀 있던 해당 항목의 증거를 그대로 돌려준다."""

MAX_LEN = 30000


def _flat(b):
    out = list(b.preface)
    for s in b.sections:
        out.append(f"{s.label} {s.title}".strip())
        out.extend(s.lines)
    return out


def status_text(R, code: str) -> str:
    b = R.ev(code.split("#")[0])
    if b is None:
        return ""
    lines = [l.replace("\x00", "").rstrip() for l in _flat(b)]
    text = "\n".join(l for l in lines if l.strip()).strip()
    if len(text) > MAX_LEN:
        text = text[:MAX_LEN].rsplit("\n", 1)[0] + "\n…(이하 생략: 결과 파일 원문 참조)"
    return text


def compose(reason: str, status: str) -> str:
    """'점검내용/현황' 칸: 첫 줄은 판단 이유(코멘트), 둘째 줄부터 '[현황] 결과 파일의 실제 현황'."""
    reason = " ".join((reason or "").split())
    return f"{reason}\n[현황] {status}" if status else f"{reason}\n[현황] (결과 파일에 해당 항목의 현황 내용이 없음)"
