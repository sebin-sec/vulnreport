"""결과 파일의 점검 대상 유형(Linux/Windows/DBMS)을 판별하고 읽는다. 파일에서 찾은 항목 구역의 코드(U-/W-/D-)와 항목 이름으로 정한다."""
import os
from functools import lru_cache

from .linux_kisa import UnsupportedFormat, _read, explain_unsupported


@lru_cache(maxsize=256)
def _parsed(path: str, mtime: float):
    """(결과 객체, None) 또는 (None, 오류 문구)."""
    from .generic import parse_text
    try:
        text = _read(path)
    except OSError as e:
        return None, f"파일을 읽을 수 없습니다: {e}"
    try:
        return parse_text(text), None
    except UnsupportedFormat as e:
        return None, str(e)


def _load(path: str):
    try:
        mt = os.path.getmtime(path)
    except OSError:
        mt = 0.0
    return _parsed(path, mt)


def detect_platform(path: str):
    """'linux' | 'windows' | 'db' | None (판별 불가)"""
    r, _ = _load(path)
    return r.platform if r is not None else None


def parse_any(path: str):
    """-> (platform, 결과 객체)"""
    r, err = _load(path)
    if r is None:
        raise UnsupportedFormat(err or explain_unsupported(""))
    return r.platform, r
