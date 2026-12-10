"""JEUS(WAS) 웹 서비스 판정 룰. 결과 파일에 파일별로 적힌 조회 결과(요소 없음, datasource 없음, 권한 줄)로 판단한다."""
import re

from .base import BAD, GOOD, V, interview
from .web_rules import _lines, _text, web_rule


@web_rule("jeus", "WEB-12")
def js12(R, code, b):
    t = _text(b)
    ok = len(re.findall(r"<alias>\s*요소가\s*발견되지\s*않았습니다", t))
    found = [l.strip() for l in _lines(b) if re.search(r"<alias>", l) and not re.search(r"발견되지\s*않", l)]
    if found:
        return interview(code, f"alias 요소가 있음({found[0][:60]}): 링크로 연결된 경로가 불필요한지 확인 필요", b.block_id)
    if ok:
        return V(code, GOOD, f"jeus-web-dd.xml {ok}개 파일에 alias(링크) 요소가 없음", b.block_id)
    return interview(code, "jeus-web-dd.xml 의 alias 요소 점검 결과를 증거에서 확인하지 못함", b.block_id)


@web_rule("jeus", "WEB-13")
def js13(R, code, b):
    t = _text(b)
    none = len(re.findall(r"datasource\s*설정이\s*발견되지\s*않았습니다", t))
    if re.search(r"datasource", t) and not none:
        return interview(code, "datasource(DB 연결) 설정이 있음: 설정 파일의 접근 권한 확인 필요", b.block_id)
    if none:
        return V(code, GOOD, f"domain.xml {none}개 파일에 DB 연결(datasource) 설정이 없어 노출될 연결 정보가 없음", b.block_id)
    return interview(code, "DB 연결 설정 점검 결과를 증거에서 확인하지 못함", b.block_id)


@web_rule("jeus", "WEB-15")
def js15(R, code, b):
    t = _text(b)
    if re.search(r"모든\s*web\.xml\s*설정이\s*기준에\s*부합", t):
        return V(code, GOOD, "점검한 모든 web.xml 에 불필요한 스크립트 매핑이 없음", b.block_id)
    bad = [l.strip() for l in _lines(b) if re.search(r"\[!\]", l)]
    if bad:
        return V(code, BAD, f"불필요한 스크립트 매핑이 있음({bad[0][:60]})", b.block_id)
    return interview(code, "web.xml 스크립트 매핑 점검 결과를 증거에서 확인하지 못함", b.block_id)


@web_rule("jeus", "WEB-22")
def js22(R, code, b):
    t = _text(b)
    miss = len(re.findall(r"<error-page>\s*설정이\s*없습니다", t))
    total = len(re.findall(r"점검\s*대상\s*파일\s*:", t))
    if miss:
        return V(code, BAD, f"점검한 web.xml {total or miss}개 중 {miss}개에 <error-page> 설정이 없어 에러 페이지가 지정되지 않음", b.block_id)
    if total and re.search(r"<error-page>", t):
        return V(code, GOOD, f"점검한 web.xml {total}개 모두 에러 페이지가 지정됨", b.block_id)
    return interview(code, "에러 페이지(<error-page>) 설정을 증거에서 확인하지 못함", b.block_id)


@web_rule("jeus", "WEB-24")
def js24(R, code, b):
    t = _text(b)
    none = len(re.findall(r"업로드\s*관련\s*명시적\s*설정이\s*발견되지\s*않", t))
    found = [l.strip() for l in _lines(b) if re.search(r"(업로드|upload)", l, re.I) and not re.search(r"발견되지\s*않|점검 파일", l)]
    if found:
        return interview(code, f"업로드 관련 설정이 있음({found[0][:60]}): 업로드 경로의 권한과 분리 여부 확인 필요", b.block_id)
    if none:
        return V(code, GOOD, f"점검한 설정 파일 {none}개에 업로드 경로 설정이 없음(웹 루트와 분리된 업로드 경로를 별도로 쓰지 않음)", b.block_id)
    return interview(code, "업로드 경로와 권한을 증거에서 확인하지 못함", b.block_id)


@web_rule("jeus", "WEB-25")
def js25(R, code, b):
    t = _text(b)
    m = re.search(r"JEUS\s*\d+[^\n]*", t)
    if m:
        return interview(code, f"버전 {m.group(0).strip()[:50]}: 최신 보안 패치(Fix) 적용 여부와 패치 관리 정책은 벤더 공지와 대조해 확인 필요", b.block_id)
    return interview(code, "JEUS 버전을 증거에서 확인하지 못함", b.block_id)
