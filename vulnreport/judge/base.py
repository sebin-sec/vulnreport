"""판정 룰 공통 기반: 판정 결과 모델, 룰 등록, 증거 텍스트 도우미."""
import re
from dataclasses import dataclass

GOOD, BAD, NA, INTERVIEW = "양호", "취약", "N/A", "인터뷰"

@dataclass
class Verdict:
    code: str
    result: str
    reason: str                 # 보고서 '점검내용'에 쓸 근거 문장
    block_ids: tuple = ()          # 근거로 사용한 증거 블록
    auto: bool = True            # False면 사람의 판단이 필요(인터뷰)
    status: str = ""             # 보고서 '현황'에 넣을, 결과 파일의 해당 항목 현황 원문(보고서 생성 시 채움)

RULES = {}

def rule(*codes):
    def deco(fn):
        for c in codes:
            RULES[c] = fn
        return fn
    return deco

def ev_lines(b):
    out = list(b.preface)
    for s in b.sections:
        out.append(f"[{s.label}] {s.title}")
        out.extend(s.lines)
    return out

def active(lines):
    """주석/빈 줄 제외."""
    return [l.strip() for l in lines if l.strip() and not l.strip().startswith("#")]


def perm_octal(mode: str) -> int:
    """'-rw-r--r--.' -> 0o644 (setuid 등 특수비트는 별도 반영 안 함)."""
    m = mode[1:10]
    v = 0
    for i, ch in enumerate(m):
        if ch in "rwxsStT" and ch not in "-":
            if i % 3 == 2 and ch in "Tt" and False:
                pass
            v |= 1 << (8 - i)
    return v

def _login_shell(shell):
    """로그인이 가능한 쉘인가(nologin/false/sync/halt/shutdown 은 로그인 불가 계정). 쉘 정보가 없으면 보수적으로 True."""
    if not shell:
        return True
    return shell.rsplit("/", 1)[-1] not in ("nologin", "false", "sync", "halt", "shutdown")

def V(code, result, reason, *srv, auto=None):
    return Verdict(code, result, reason, tuple(srv), auto if auto is not None else result != INTERVIEW)

def interview(code, why, *srv):
    return Verdict(code, INTERVIEW, why, tuple(srv), False)

NEG = re.compile(r"(발견되지\s*않|존재하지\s*않|없습니다|없음|않았습니다|않음)")

_LS = re.compile(
    r"^\s*(?:[0-7]{3,4}\s+)?(?:\d+\s+\d+\s+)?([-dlcbps][-rwxsStT]{9})[.+@]?\s+(\d+)\s+(\S+)\s+(\S+)\s+(?:\d+(?:,\s*\d+)?)\s+\S{1,6}\s+\d+\s+(?:\d{1,2}:\d{2}|\d{4})\s+(.+)$")

def parse_ls(line):
    """ls -l / find -ls 한 줄 -> {mode, owner, group, path}. 그 밖의 줄은 None."""
    m = _LS.match(line)
    if not m:
        return None
    return {"mode": m.group(1), "owner": m.group(3), "group": m.group(4), "path": m.group(5).split(" -> ")[0].strip()}

def entries(b):
    return [e for e in (parse_ls(l) for l in ev_lines(b)) if e]

def text_of(b):
    return "\n".join(ev_lines(b))

def bits(mode):
    return perm_octal(mode)
