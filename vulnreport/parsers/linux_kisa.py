"""결과 파일 모델(구역 -> 증거)과 읽기 진입점. 실제 구역 찾기는 generic.py 가 한다."""
import re
from dataclasses import dataclass, field


class UnsupportedFormat(ValueError):
    """지원하지 않는 결과 파일 형식."""


@dataclass
class Section:
    label: str          # ①, ②, ...
    title: str
    lines: list         # 증거 텍스트(공백 줄 제외)
    head: str = ""      # 결과 파일에 적힌 소제목 줄 원문(예: '[ServerTokens]')


@dataclass
class Block:
    block_id: str                        # 구역 식별자(예: 'U-01')
    title: str
    criteria: list                       # (이 형식에서는 사용하지 않음)
    codes: list                          # 이 구역이 증거를 주는 KISA 코드
    sections: list = field(default_factory=list)
    preface: list = field(default_factory=list)   # 첫 소제목 이전의 증거 텍스트
    flags: str | None = None
    raw: str = ""

    @property
    def evidence_text(self) -> str:
        parts = list(self.preface)
        for s in self.sections:
            parts.append(s.title)
            parts.extend(s.lines)
        return "\n".join(parts)

    @property
    def original_text(self) -> str:
        """결과 파일에 적힌 모양 그대로의 증거(소제목 줄 원문 포함). 설정 파일 원문을 읽는 룰(웹·가상화)용."""
        parts = list(self.preface)
        for s in self.sections:
            parts.append(s.head or s.title)
            parts.extend(s.lines)
        return "\n".join(parts)


@dataclass
class LinuxResult:
    hostname: str | None
    ip: str | None
    os_version: str | None
    blocks: dict                         # block_id -> Block
    by_code: dict                        # 'U-01' -> Block
    fmt: str = "unit"
    build: str | None = None             # Windows 빌드 번호
    start_date: str | None = None        # 점검 일자(YYYY-MM-DD)
    multi: dict = field(default_factory=dict)

    def ev(self, code: str):
        """KISA 항목 코드의 증거 블록."""
        return self.by_code.get(AUX_TO_CODE.get(code, code))


# 여러 항목이 함께 쓰는 보조 증거 키 -> 그 증거를 담은 항목 코드
AUX_TO_CODE = {"SMTP": "U-45", "FTP-FILE": "U-56", "MANUAL:log-review": "U-64"}

def _read(path: str) -> str:
    """UTF-8 을 먼저 시도하고, 안 되면 줄 단위로 UTF-8/CP949 를 섞어 디코딩한다."""
    raw = open(path, "rb").read()
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    out = []
    for line in raw.split(b"\n"):
        for enc in ("utf-8", "cp949"):
            try:
                out.append(line.decode(enc))
                break
            except UnicodeDecodeError:
                continue
        else:
            out.append(line.decode("utf-8", "replace"))
    return "\n".join(out)


def explain_unsupported(text: str) -> str:
    return ("점검 항목 구역을 찾지 못했습니다. 항목 코드(U-01, W-02, D-03 …)나 KISA 항목 이름으로 시작하는 구역이 있어야 합니다. "
            "지원 형식은 README 의 '입력 형식'을 참고하세요.")


def parse_text(text: str) -> "LinuxResult":
    from .generic import parse_text as _p
    return _p(text)


def parse_file(path: str) -> "LinuxResult":
    return parse_text(_read(path))
