"""점검 결과 파일 일반 읽기.

결과 파일을 특정 형식으로 고쳐 쓰지 않아도 읽을 수 있도록, 파일에서 '항목 구역'을 스스로 찾는다.

구역의 머리는 두 가지로 알아본다.
  1) 항목 코드: 줄 앞(또는 짧은 줄의 끝)에 있는 U-01 / W-02 / D-03 / WEB-04 / PC-05 / HV-06 (구분자는 -, _, 공백, 괄호/점 장식 허용)
  2) 항목 이름: 코드가 없거나 구판 번호를 쓰는 파일은 머리 줄의 제목을 KISA 항목 이름과 대조해 코드를 정한다.
     (코드와 제목이 서로 다른 항목을 가리키면 제목을 따른다)
구역 본문은 다음 머리 전까지의 줄이며, 증거가 아닌 줄(구분선, 기준 문구, 시작/끝 표식, 양호/취약 결론 문장, 안내 문구)은 뺀다.
태그로 감싼 결과(XML 등)는 태그를 줄바꿈으로 풀어 같은 방식으로 읽는다.
유형(Linux/Windows/DBMS/웹 서비스/PC/가상화)은 찾은 머리 줄의 코드 계열(U/W/D/WEB/PC/HV)과 이름이 어느 표에 맞는지를 투표해서 정한다.
"""
import difflib
import html
import re

from ..data import kisa_db, kisa_hv, kisa_pc, kisa_unix, kisa_web, kisa_windows
from .linux_kisa import AUX_TO_CODE, Block, LinuxResult, Section, UnsupportedFormat, _read  # noqa: F401

_BAR = re.compile(r"^\s*[#=*\-_~+]{5,}\s*$")
_TABLE_RULE = re.compile(r"^-+(?:\+-+)+$|^\+(?:-+\+)+$")
_DECOR_START = "#=*■□▣●○◎▶▷◆◇★☆☞[(<"
_CIRC = "①②③④⑤⑥⑦⑧⑨⑩⑪⑫⑬⑭⑮⑯⑰⑱⑲⑳"

_FAM = r"(WEB|PC|HV|[UWD])"
_CODE_START = re.compile(r"^[\s#=*!■□▣●○◎▶▷◆◇★☆☞\[\(<\-–—]*(?:[A-Za-z]{2,8}_)?" + _FAM + r"[-_]?(\d{1,3})(?:_(\d+))?(?![\w]|-\d)(.*)$")
_CODE_END = re.compile(r"^(\S.{2,80}?)\s+\(?" + _FAM + r"[-_]?(\d{1,3})\)?\s*$")
_OLD_CODE_END = re.compile(r"^(\S.{2,100}?)\s+\(?D-\d-\d{2}\)?\s*$")      # D-1-01 처럼 구판 번호가 끝에 붙은 머리 줄
_MAX = {"U": 72, "W": 64, "D": 26, "WEB": 26, "PC": 18, "HV": 25}
_PREFIX = re.compile(r"^[A-Za-z]{1,6}[-_]\d{1,4}[.\s:]+")

_VERDICT_ONLY = re.compile(r"^\s*(양호|취약|인터뷰(\s*필요)?|수동\s*점검|N/?A|PASS|FAIL)\s*[.]?\s*$", re.I)
_CONCLUSION = re.compile(r"(으므로|이므로|하므로|않아|있어|없어|이며|하여)\s*(양호|취약)\s*(함|합니다|하다)?\s*[.]?\s*$|(양호|취약)(함|합니다)\s*[.]?\s*$")
_CRIT_START = re.compile(r"^\s*[■□▣●○◎▶▷◆◇★☆☞①-⑳]?\s*(?:진단|점검|판단)?\s*기준\s*[:：]?")
_GUIDE_TEXT = re.compile(r"판단\s*기준|가이드라인|(양호|취약)\s*(함|합니다|하다)?\s*(\([^)]*\))?\s*[.]?\s*$")
_STATUS_MARK = re.compile(r"^\s*[■□▣●○◎▶▷◆◇★☆☞\[]?\s*(?:시스템\s*)?현황\s*\]?\s*(\([^)]*\))?\s*[:：]?\s*(.*)$")
_GUIDE_OPEN = re.compile(r"^\s*-{3,}\s*\[[^\]]*(참고|기준)[^\]]*\]\s*-{3,}\s*$")
_RESULT_FLAG = re.compile(r"^\s*(?:<[A-Za-z]+>\s*)?(?:Result|결과)\s*[=:]\s*\S|^\s*<[A-Za-z]+>\s*(양호|취약|인터뷰|수동\s*점검|N/?A)\b", re.I)
_RESULT_LINE = re.compile(r"^[\s#=*!■□▣●○◎▶▷◆◇★☆☞\[\(<\-–—]*(?:[A-Za-z]{2,8}_)?(?:WEB|PC|HV|[UWD])[-_]?\d{1,3}[.\]]?\s*결과\s*[:：]")
_BLOCK_END = re.compile(r"^\s*[\w\-]+\s+END\s*$")
_MARKER = re.compile(r"(?i:^\s*(?:[\w\-]+\s+)?(?:START|END)\.?\s*$|^\s*\[(?:START|END)\.?\]\s*$)|^\s*</?[A-Z]+>\s*$")   # 대문자 표식 태그만(설정 파일의 </Directory> 등은 증거)
_LETTER_TABLE = {"U": kisa_unix.NAMES_2026, "W": kisa_windows.ITEMS, "D": kisa_db.ITEMS, "WEB": kisa_web.ITEMS, "PC": kisa_pc.ITEMS, "HV": kisa_hv.ITEMS}
_PLATFORM = {"U": "linux", "W": "windows", "D": "db", "WEB": "web", "PC": "pc", "HV": "hv"}


# ------------------------------------------------------------------ 항목 이름 대조
def _norm(s):
    return re.sub(r"[^0-9A-Za-z가-힣]", "", s or "").lower()


def _grams(s):
    n = _norm(s)
    return {n[i:i + 2] for i in range(len(n) - 1)}


def _db_title(title: str):
    """DBMS 항목 이름 대조: 이름 -> 별칭 키워드 -> 글자 조각 겹침(예전 표기 대응)."""
    k, how = kisa_db.resolve_item(title)
    if k:
        return k, how
    a = kisa_db.match_alias(title)
    if a:
        return a, "이름(별칭)"
    best, score = None, 0.0
    g = _grams(title)
    for c, v in kisa_db.ITEMS.items():
        sc = max(difflib.SequenceMatcher(None, _norm(title), _norm(v[0])).ratio(), 1.2 * len(g & _grams(v[0])) / max(1, len(g | _grams(v[0]))))
        if sc > score:
            best, score = c, sc
    return (best, "이름 유사") if score >= 0.6 and len(_norm(title)) >= 8 else (None, None)


def _resolve(letter: str, title: str):
    """제목 -> (키, 방식). 키: 'U-07', 'U-02#len'(하위 항목), 'W-01', 'D-02'."""
    if len(re.sub(r"\W", "", title)) < 4:
        return None, None
    if letter == "U":
        return kisa_unix.resolve_item(title)
    if letter == "W":
        return kisa_windows.resolve_item(title)
    if letter in ("WEB", "PC", "HV"):
        return {"WEB": kisa_web, "PC": kisa_pc, "HV": kisa_hv}[letter].resolve_item(title)
    return _db_title(title)


def _clean_title(rest: str) -> str:
    t = re.sub(r"^[\s\]\)\.:\-–—#=*■□▣●○◎▶▷◆◇★☆☞]+", "", rest)
    t = re.sub(r"[\s#=*\-_~]+$", "", t)
    t = re.sub(r"\s*\[[상중하]\]\s*$", "", t)
    t = _PREFIX.sub("", t)
    if re.fullmatch(r"(?i)(start|end)\.?", t.strip()):
        return ""
    return t.strip()


def _looks_heading(line: str, prev: str, nxt: str) -> bool:
    """구역 머리 줄처럼 보이는가: 위아래가 모두 구분선이거나, 시작 표식 줄 바로 아래다."""
    return bool(_BAR.match(prev or "") and _BAR.match(nxt or "")) or bool(re.match(r"^\s*(?:[\w\-]+\s+)?START\s*$", prev or ""))


def _looks_code_heading(line: str, prev: str, nxt: str) -> bool:
    s = line.lstrip()
    return (s[:1] in _DECOR_START or s[:1] in _CIRC or bool(re.match(r"^\d{1,3}[.)]\s", s))
            or bool(_BAR.match(prev or "")) or bool(_BAR.match(nxt or "")) or _looks_heading(line, prev, nxt))


def _next_text(lines, i, limit=3):
    """i 번째 줄 다음의 첫 비어 있지 않은 줄(구분선 제외). 코드 줄 다음 줄에 제목이 따로 오는 형식용."""
    for j in range(i + 1, min(len(lines), i + 1 + limit + 3)):
        t = lines[j].strip()
        if t and not _BAR.match(t):
            return t if len(t) <= 120 and "|" not in t else ""
    return ""


def _strong(how) -> bool:
    return bool(how) and "유사" not in how


# ------------------------------------------------------------------ 태그로 감싼 결과
def _flatten_markup(text: str) -> str:
    # 문서 자체가 태그(XML)일 때만 푼다. 텍스트 결과 안에 들어 있는 설정 파일의 태그(Apache <Directory>, Tomcat server.xml 등)는 증거라 그대로 둔다.
    tagged = len(re.findall(r"^\s*</?[A-Za-z_][\w\-.]*>", text, re.M))
    if not re.match(r"\s*<\?xml", text) and not (tagged >= 6 and re.match(r"\s*<[A-Za-z_]", text)):
        # 텍스트 결과의 대문자 표식 태그(<RESULT>, <END> 등)만 줄바꿈으로 바꾼다
        return re.sub(r"</?[A-Z][A-Z0-9_]{1,20}>", "\n", text)
    t = text.replace("<![CDATA[", "\n").replace("]]>", "\n")
    t = re.sub(r"</?[A-Za-z_][\w\-.]*(?:\s[^<>\n]*)?/?>", "\n", t)
    return html.unescape(t)


# ------------------------------------------------------------------ 머리 줄 찾기
def _numbering(lines, pref=None):
    """-> (현행 번호 파일인가, 구판 번호 파일인가).
    코드 머리 줄의 코드와 제목이 대부분 같은 항목을 가리키면 현행 번호를 쓰는 파일이다. 그런 파일에서 몇 개만 어긋나면
    제목을 잘못 적은 것이므로 코드를 따른다. 어긋나는 줄이 더 많으면 구판 번호 파일이라 코드는 믿지 않고 제목을 따른다."""
    agree = disagree = 0
    for line in lines:
        m = _CODE_START.match(line)
        if not m or int(m.group(2)) > _MAX[m.group(1)] or (pref and m.group(1) != pref):
            continue
        title = _clean_title(m.group(4))
        if not title:
            continue
        k, how = _resolve(m.group(1), title)
        if k and _strong(how):
            if k.split("#")[0] == f"{m.group(1)}-{int(m.group(2)):02d}":
                agree += 1
            else:
                disagree += 1
    return agree >= 5 and disagree * 4 <= agree, disagree >= 5 and disagree > agree


def _find_heads(lines, pref=None):
    """-> [(줄 번호, 코드키, 글자, 제목, 코드 줄 여부)]. pref 가 있으면 그 유형(U/W/D)의 머리만 센다."""
    n = len(lines)
    heads = []
    trust_codes, old_numbering = _numbering(lines, pref)
    for i, line in enumerate(lines):
        if not line.strip() or _BAR.match(line) or _RESULT_LINE.match(line):
            continue
        prev = lines[i - 1] if i else ""
        nxt = lines[i + 1] if i + 1 < n else ""
        m = _CODE_START.match(line)
        if m and int(m.group(2)) <= _MAX[m.group(1)]:
            letter, num = m.group(1), int(m.group(2))
            if pref and letter != pref:
                continue
            title = _clean_title(m.group(4))
            token = f"{letter}-{num:02d}"
            key = token
            if title:
                k, how = _resolve(letter, title)
                if k and _strong(how) and k.split("#")[0] != token and not trust_codes:
                    key = k              # 제목이 다른 항목을 가리키면(구판 번호 등) 제목을 따른다
                elif k and k.startswith(token + "#"):
                    key = k
                elif old_numbering:
                    # 구판 번호 파일에서 제목을 현행 항목과 확실히 잇지 못한 구역: 비슷한 이름이 있으면 그 항목,
                    # 없으면 그 번호를 다른 구역이 제목으로 차지하지 않았을 때만 번호대로 둔다(아래에서 정리)
                    key = k if k else token + "?"
            if m.group(3) and "#" not in key:
                key = f"{key}#s{m.group(3)}"
            heads.append((i, key, letter, title, True))
            continue
        me = _CODE_END.match(line)
        if me and "|" not in line and "=" not in line and int(me.group(3)) <= _MAX[me.group(2)] \
                and (_looks_code_heading(line, prev, nxt) or re.search(r"[가-힣(]", me.group(1))) and len(line) <= 90:
            letter = me.group(2)
            if not pref or letter == pref:
                heads.append((i, f"{letter}-{int(me.group(3)):02d}", letter, _next_text(lines, i) or _clean_title(me.group(1)), True))
            continue
        mo = _OLD_CODE_END.match(line)
        if mo and (not pref or pref == "D"):
            t = _next_text(lines, i)
            k, how = _db_title(t) if t else (None, None)
            if k:
                heads.append((i, k, "D", t, True))
            continue
        s = _clean_title(line)
        if 4 <= len(s) <= 100 and "|" not in s and _looks_heading(line, prev, nxt) and not _CRIT_START.match(line):
            for letter in ((pref,) if pref else ("U", "W", "D")):
                k, how = _resolve(letter, s)
                if k and (_strong(how) or len(s) >= 8):
                    if heads and _code_of(heads[-1][1]) == _code_of(k):
                        break          # 같은 항목 구역 안의 소제목(항목 이름과 비슷한 줄)은 새 구역이 아니다
                    heads.append((i, k, letter, s, False))
                    break
    if old_numbering:       # 제목으로 잇지 못한 구판 구역: 그 번호를 제목으로 차지한 구역이 있으면 버리고, 없으면 번호대로
        claimed = {_code_of(h[1]) for h in heads if not _code_of(h[1]).endswith("?")}
        fixed = []
        for h in heads:
            base = _code_of(h[1])
            if base.endswith("?"):
                base = base[:-1]
                key = (h[1].replace(base + "?", base, 1)) if base not in claimed else f"{h[2]}-??"
                h = (h[0], key) + h[2:]
            fixed.append(h)
        heads = fixed
    return heads


def _vote(lines, text) -> str:
    """머리 줄이 가리키는 표(U/W/D)를 세어 유형을 정한다. 코드 줄은 3표, 이름만 맞은 줄은 1표(여러 표에 맞으면 나눈다)."""
    votes = {k: 0.0 for k in _MAX}
    for h in _find_heads(lines):
        votes[h[2]] += 3 if h[4] else 1
    db_hits = len(re.findall(r"mysql|postgres|oracle|sqlplus|mssql|sql server|mongo|cubrid|psql|osql", text[:400000].lower()))
    if db_hits >= 15 and votes["D"] >= 1:
        votes["D"] += 5
    if not any(votes.values()):
        return ""
    return max(votes, key=lambda k: (votes[k], k == "U"))


# ------------------------------------------------------------------ 구역 나누기
def _code_of(key: str):
    return key.split("#")[0]


def _build(lines, heads):
    n = len(lines)
    merged = []
    for h in heads:
        if merged and _code_of(merged[-1][1]) == _code_of(h[1]) and h[0] - merged[-1][5] <= 3 \
                and not [l for l in lines[merged[-1][5] + 1:h[0]] if l.strip() and not _BAR.match(l)]:
            title = merged[-1][3] or h[3]
            merged[-1] = (merged[-1][0], merged[-1][1], merged[-1][2], title, merged[-1][4], h[0])
            continue
        merged.append(h + (h[0],))
    out = []
    for idx, h in enumerate(merged):
        start = h[5] + 1
        end = merged[idx + 1][0] if idx + 1 < len(merged) else n
        body, in_crit, in_guide, closed, in_crit_title = [], False, False, False, False
        for l in lines[start:end]:
            s = l.strip()
            if closed:
                continue
            if _BLOCK_END.match(l):
                closed = True              # '<식별자> END' 뒤의 안내 문구는 증거가 아니다
                continue
            if _TABLE_RULE.match(s):
                body.append(l.rstrip())   # 표 구분선(psql '---+---', mysql '+---+')은 표를 읽는 데 필요하다
                continue
            if not s or _BAR.match(l) or _MARKER.match(l) or _RESULT_LINE.match(l):
                continue
            if in_guide:
                if re.match(r"^\s*-{5,}\s*$", l):
                    in_guide = False
                continue
            if _GUIDE_OPEN.match(l):
                in_guide = True
                continue
            if _CRIT_START.match(l):
                in_crit = True
                if re.match(r"^\s*[①-⑳]", l):
                    in_crit_title = True          # '① 점검기준' 처럼 번호 매긴 해설 소제목은 다음 번호 소제목까지 해설이다
                continue
            if in_crit_title:
                if re.match(r"^\s*[①-⑳]", l):
                    in_crit_title = False
                else:
                    continue
            if in_crit and re.match(r"^\s*[■□▣●○◎▶▷◆◇★☆☞\[]?\s*(?:시스템\s*)?현황(?![가-힣])", l):
                in_crit = False            # 들여쓴 '■ 현황' 줄도 기준 설명의 끝이다(그 아래는 증거)
            if in_crit:
                if l[:1] in (" ", "\t") or re.match(r"^\s*(양호|취약)\s*[:=：]", l)                         or re.match(r"^\s*[A-Za-z_][\w.-]*\s*=?\s*-?\S*\s+:\s+\S", l):
                    continue           # 기준 줄 바로 아래의 '이름=값 : 설명' 해설 줄
                in_crit = False
            ms = _STATUS_MARK.match(l)
            if ms and (len(s) < 60 or s[:1] in "■□▣●○◎▶▷◆◇★☆☞["):
                rest = (ms.group(2) or "").strip()
                if rest:
                    body.append(rest)
                continue
            if _VERDICT_ONLY.match(l) or _RESULT_FLAG.match(l) or re.match(r"^\s*(양호|취약)\s*[:=：]", l):
                continue
            if s.startswith("※"):
                continue
            if re.fullmatch(r"\(?[\w.\-]+(?:\|[\w.\-]+){3,}\)?", s):
                continue               # 검색 패턴 목록('(a|b|c|d)')은 증거가 아니다
            if len(s) < 200 and "|" not in s and (_CONCLUSION.search(s) or _GUIDE_TEXT.search(s)):
                continue
            body.append(l.rstrip())
        out.append((h[1], h[3], body, h[2]))
    return out


# ------------------------------------------------------------------ 구역 안의 소제목
_DASH10 = re.compile(r"^-{10,}\s*$")
_CMD = re.compile(r"^#\s*(cat|ls|ps|grep|egrep|rpm|chkconfig|systemctl|netstat|ss|find|head|tail|more|service|ifconfig|"
                  r"net|reg|sc|secedit|icacls|wmic|powershell|ipconfig|type|dir)\b\s*\S*")
_SUB_DECOR = "■□▣●○◎▶▷◆◇★"


def _split_sub(body):
    """구역 본문 -> (소제목 앞의 줄들, [Section]). 소제목: 아랫줄이 구분선인 줄, '# 명령', '[이름]', '■ 이름', '① 이름' 형태의 짧은 줄."""
    preface, sections, cur, skipping = [], [], None, False
    k = 0
    while k < len(body):
        l = body[k]
        s = l.strip()
        nxt = body[k + 1].strip() if k + 1 < len(body) else ""
        title = None
        skip = 1
        if s and len(s) <= 100 and not _DASH10.match(s):
            if _DASH10.match(nxt):
                title, skip = s, 2
            elif _CMD.match(s):
                title = s.lstrip("# ").strip()
            elif re.match(r"^\[[^\]\n]{2,}\]$", s):
                title = s.strip("[] ").strip()
            elif len(s) <= 80 and s[:1] in _SUB_DECOR and "|" not in s and not re.search(r"[=]\s*\S", s):
                title = s.lstrip(_SUB_DECOR + " ").rstrip(": ").strip()
            elif re.match(r"^[①-⑳]\s+\S", s):
                title = s[1:].strip().rstrip(": ")
        if title:
            skipping = bool(re.search(r"기준", title))       # '점검기준' 소제목 아래는 해설 문구라 버린다
            lab = _CIRC[len(sections)] if len(sections) < len(_CIRC) else str(len(sections) + 1)
            cur = Section(lab, title.lstrip("# ").strip(), [], l.rstrip())
            if not skipping:
                sections.append(cur)
            k += skip
            continue
        if s and not _DASH10.match(s) and not skipping:
            (cur.lines if cur else preface).append(l.rstrip())
        k += 1
    return preface, sections


# ------------------------------------------------------------------ 메타 정보
_DBMS = (("mssql", r"mssql|sql\s*server|osql|sqlcmd|xp_cmdshell"), ("mysql", r"mysql|mariadb"), ("postgresql", r"postgres|psql|pg_hba"),
         ("mongodb", r"mongo"), ("cubrid", r"cubrid|csql"), ("oracle", r"oracle|sqlplus|tnsnames|listener\.ora"),
         ("tibero", r"tibero"), ("altibase", r"altibase"))
DBMS_LABELS = {"mysql": "MySQL", "postgresql": "PostgreSQL", "mssql": "MSSQL", "oracle": "Oracle", "mongodb": "MongoDB",
               "cubrid": "Cubrid", "tibero": "Tibero", "altibase": "Altibase"}


def detect_dbms(text: str):
    low = text[:400000].lower()
    best, score = None, 0
    for key, pat in _DBMS:
        c = len(re.findall(pat, low))
        if c > score:
            best, score = key, c
    return best if score >= 2 else None


def guess_version(blk):
    """패치 항목(D-25) 증거에서 DBMS 버전 문자열을 찾는다(예: 8.0.46, 14.0.1000.169, 11.2.0.4.0)."""
    if blk is None:
        return None
    txt = " ".join(list(blk.preface) + [l for s in blk.sections for l in s.lines])
    m = re.search(r"version\s*[:=]\s*'?(\d+\.\d+(?:\.\d+){0,3})", txt, re.I) or re.search(r"(?<![\d.:/-])(\d{1,2}\.\d+(?:\.\d+){1,3})(?![\d.])", txt)
    return m.group(1) if m else None


def _meta(text: str):
    head = text[:6000]
    host = None
    m = (re.search(r"^\s*(?:Hostname|Host\s*Name|Computer\s*Name)\s*[:=]\s*(\S+)", head, re.M | re.I)
         or re.search(r"^\s*(?:Host Name|호스트 이름)[ .]*:\s*(\S+)", text, re.M)
         or re.search(r"^(?:Linux|SunOS|AIX|HP-UX) (\S+) \d+\.\d+", text, re.M)
         or re.search(r"호스트\s*명\s*:\s*(\S+)", head))
    if m:
        host = m.group(1)
    ips = []
    m = re.search(r"^\s*IP(?:\s*Add?ress)?\s*[:=]\s*([^\r\n]+)", head, re.M | re.I)
    if m:
        ips = re.findall(r"\d{1,3}(?:\.\d{1,3}){3}", m.group(1))
    if not ips:
        skip = re.compile(r"^(127\.|169\.254\.|172\.17\.|192\.168\.122\.)")
        for ip in (re.findall(r"\binet (?:addr:)?(\d{1,3}(?:\.\d{1,3}){3})", text)
                   + re.findall(r"(?:IPv4 Address|IPv4 주소)[ .]*:\s*(\d{1,3}(?:\.\d{1,3}){3})", text)):
            if not skip.match(ip) and ip not in ips:
                ips.append(ip)
    os_ver = None
    m = re.search(r"^\s*OS(?:\s*Version)?\s*[:=]\s*([^\r\n]+)", head, re.M | re.I)
    if m:
        os_ver = m.group(1).strip()
    if os_ver is None:
        m = (re.search(r"^((?:CentOS|Red Hat|RedHat|Rocky|Ubuntu|Debian|SUSE|SLES|Oracle|Fedora|Alma|Amazon)[^\n]*?release\s+[\d.]+[^\n]*)$", text, re.I | re.M)
             or re.search(r'PRETTY_NAME="([^"\n]+)"', text)
             or re.search(r"(?:OS Name|OS 이름)\s*:\s*(?:Microsoft\s+)?(.+)", text))
        os_ver = m.group(1).strip() if m else None
    build = None
    m = re.search(r"^\s*Build\s*[:=]\s*(\S+)", head, re.M | re.I) or re.search(r"(?:OS Version|OS 버전)\s*:\s*(\d+\.\d+\.\d+)", text)
    if m:
        build = m.group(1)
    date = None
    m = re.search(r"^\s*Date\s*[:=]\s*(\d{4}-\d{2}-\d{2})", head, re.M | re.I)
    if m:
        date = m.group(1)
    return host, ips, os_ver, build, date


# 웹 서비스 제품: 항목 제목의 '( 제품 )', 파일 이름, 본문 앞부분의 제품 이름 순으로 정한다
_WEB_WORDS = (("webtob", r"webtob|웹투비"), ("jeus", r"jeus"), ("tomcat", r"tomcat"), ("nginx", r"nginx"),
              ("iis", r"\biis\b|inetsrv|appcmd"), ("apache", r"apache|httpd"))


def detect_web_product(text: str, titles, filename: str = ""):
    joined = " ".join(titles[:60])
    for key, pat in _WEB_WORDS:
        if re.search(r"\(\s*[^)]*(" + pat + r")", joined, re.I):
            return key
    for src in (filename or "", text[:4000]):
        for key, pat in _WEB_WORDS:
            if re.search(pat, src, re.I):
                return key
    return None


def detect_hv_product(text: str, filename: str = ""):
    """가상화 제품: 파일 이름, 아니면 본문의 관리 명령(PowerCLI / xe / esxcli / virsh)."""
    fn = (filename or "").lower()
    for key, name in (("_kvm_", "kvm"), ("xenserver", "xenserver"), ("vcenter", "vcenter"), ("esxi", "esxi")):
        if key in fn:
            return name
    t = text[:200000]
    if re.search(r"Connect-VIServer|Get-AdvancedSetting|Get-CisService|VMware\.VimAutomation", t):
        return "vcenter"
    if re.search(r"\bxe\s+(host|vm|pool|subject)-|ovs-vsctl|XenServer|XCP-ng", t):
        return "xenserver"
    if re.search(r"esxcli\s|vim-cmd\s|/etc/init\.d/ESXShell|vSwitch Name", t):
        return "esxi"
    if re.search(r"\bKVM\b|libvirt|virsh", t):
        return "kvm"
    return None


def detect_os_family(text: str):
    """AIX / HP-UX / Solaris 이면 'aix' | 'hpux' | 'solaris', 아니면 None.
    uname/oslevel 출력, 'OS:' 머리글, 또는 파일 앞부분(머리말)에 적힌 OS 이름으로 정한다(Linux 이름이 먼저 나오면 Linux)."""
    t = text[:300000]
    head = text[:2000]
    if re.search(r"\b(Linux|CentOS|Rocky|Ubuntu|Red\s*Hat|Debian|SUSE)\b", head, re.I):
        head = ""
    if re.search(r"^AIX \S+ \d+ \d+ |^\s*(?:OS(?:\s*Version)?|운영체제)\s*[:=]\s*AIX\b|\boslevel\b", t, re.M) or re.search(r"\bAIX\b", head):
        return "aix"
    if re.search(r"^HP-UX \S+ B\.\d|^\s*(?:OS(?:\s*Version)?|운영체제)\s*[:=]\s*HP-UX\b", t, re.M) or re.search(r"\bHP-?UX\b", head, re.I):
        return "hpux"
    if re.search(r"^SunOS \S+ 5\.\d|^\s*(?:OS(?:\s*Version)?|운영체제)\s*[:=]\s*(?:SunOS|Solaris)\b", t, re.M) or re.search(r"\b(SunOS|Solaris)\b", head):
        return "solaris"
    return None


# ------------------------------------------------------------------ 공개 API
# 항목 코드만 나열한 줄('U-16, U-18, U-19' / 'XX_U-05, XX_U-10'): 한 구역이 여러 항목의 증거를 함께 담는다는 표시
_CODE_LIST = re.compile(r"^[\s#=*!]*(?:[A-Za-z]{2,8}_)?" + _FAM + r"-(\d{1,3})(?:\s+[a-z]{1,2})?(?:\s*[,/]\s*(?:[A-Za-z]{2,8}_)?\1-\d{1,3}(?:\s+[a-z]{1,2})?)+\s*$")


def _link_code_lists(lines, table, by_code):
    """코드 나열 줄의 첫 코드로 시작한 구역을 나머지 코드의 증거로도 쓴다(그 코드에 따로 구역이 없을 때만)."""
    for l in lines:
        m = _CODE_LIST.match(l)
        if not m:
            continue
        codes = [f"{m.group(1)}-{int(n):02d}" for n in re.findall(r"-(\d{1,3})\b", l)]
        first = by_code.get(codes[0])
        if first is None:
            continue
        for c in codes[1:]:
            if c in table and c not in by_code:
                by_code[c] = first
                if c not in first.codes:
                    first.codes.append(c)


def parse_text(text: str, filename: str = "") -> LinuxResult:
    flat = _flatten_markup(text.replace("\r\n", "\n"))
    lines = flat.split("\n")
    letter = _vote(lines, flat)
    if not letter:
        raise UnsupportedFormat("항목 코드(U-01, W-02, D-03, WEB-04, PC-05, HV-06 …) 또는 KISA 항목 이름으로 시작하는 점검 구역을 찾지 못했습니다.")
    secs = _build(lines, _find_heads(lines, letter))
    platform = _PLATFORM[letter]
    table = _LETTER_TABLE[letter]
    blocks, by_code = {}, {}
    for key, title, body, _lt in secs:
        code = _code_of(key)
        if code not in table:
            continue
        body = [l for l in body if l.strip()]
        blk = by_code.get(code)
        if blk is None:
            pre, subs = _split_sub(body)
            blk = Block(code, title or code, [], [code], subs, pre, None, "\n".join(body))
            blocks[code] = blk
            by_code[code] = blk
        else:
            k = len(blk.sections)
            blk.sections.append(Section(_CIRC[k] if k < len(_CIRC) else str(k + 1), title or code, body))
            blk.raw += "\n" + "\n".join(body)
    _link_code_lists(lines, table, by_code)
    if len(by_code) < 3:
        raise UnsupportedFormat("점검 항목 구역을 3개 이상 찾지 못했습니다(항목 코드 또는 KISA 항목 이름이 있는 구역이 필요합니다).")
    host, ips, os_ver, build, date = _meta(flat)
    r = LinuxResult(host, ips[0] if ips else None, os_ver, blocks, by_code, fmt="unit", build=build, start_date=date)
    r.multi = {c: [b] for c, b in by_code.items()}
    r.platform = platform
    r.ips = ips
    r.text = flat
    if platform == "linux":
        r.os_family = detect_os_family(flat)
        if r.os_family and not r.os_version:
            m = re.search(r"^AIX \S+ (\d+) (\d+) ", flat, re.M)
            r.os_version = f"AIX {m.group(2)}.{m.group(1)}" if m else r.os_version
    if platform == "web":
        r.product = detect_web_product(flat, [t for _k, t, _b, _l in secs], filename)
    if platform == "hv":
        r.product = detect_hv_product(flat, filename)
    if platform == "db":
        r.dbms = detect_dbms(flat)
        r.db_version = guess_version(by_code.get("D-25"))
        if r.db_version is None:
            m = (re.search(r"(?:PostgreSQL|MySQL|MariaDB|Oracle Database|SQL Server|MongoDB)\s+v?(\d+\.\d+[\d.]*)", flat[:400000])
                 or re.search(r"(?:Version|버전)\s*[:=]?\s*(\d+\.\d+[\w.\-]*)", flat[:20000]))
            r.db_version = m.group(1) if m else None
    return r


def parse_file(path: str) -> LinuxResult:
    import os
    return parse_text(_read(path), os.path.basename(path))
