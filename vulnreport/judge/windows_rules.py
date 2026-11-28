"""Windows 서버 판정 룰(W-01~W-64, KISA 2026 상세가이드의 판단 기준).

결과 파일의 증거 텍스트(명령 출력)를 직접 읽어 판정한다.
증거가 없거나 증거만으로 확정할 수 없는 항목은 억지로 양호/취약을 찍지 않고 인터뷰로 남긴다.
영어/한글 OS 출력, 구형/신형 reg 출력, secedit 정책 출력을 모두 읽는다.
"""
import re

from .base import BAD, GOOD, INTERVIEW, NA, RULES, V, ev_lines, interview, rule, text_of

BUILTIN_ACCOUNTS = {"administrator", "guest", "defaultaccount", "wdagutilityaccount", "homegroupuser$", "krbtgt"}


# ----------------------------------------------------------------- 증거 읽기 도우미
def policy(b, name):
    """secedit 정책 출력 'Name = value' -> 값(문자열). 없으면 None."""
    for l in ev_lines(b):
        m = re.match(rf"^\s*{re.escape(name)}\s*=\s*(.*?)\s*$", l, re.I)
        if m:
            return m.group(1)
    return None


def polreg(b, name):
    """secedit 보안 옵션 'MACHINE\\경로\\Name=4,1' -> (형식, 값). 없으면 None."""
    for l in ev_lines(b):
        m = re.search(rf"\\{re.escape(name)}\s*=\s*(\d+),(.*?)\s*$", l, re.I)
        if m:
            return int(m.group(1)), m.group(2).strip().strip('"')
    return None


def _num(v):
    v = str(v).strip()
    try:
        return int(v, 16) if v.lower().startswith("0x") else int(v)
    except ValueError:
        return None


_REG_LEGACY = re.compile(r"^(REG_[A-Z_]+|MULTI_SZ)\s*\t\s*([^\t]+?)\s*(?:\t+\s*(.*?))?\s*$")
_REG_MODERN = re.compile(r"^\s{2,}(\S.*?)\s{2,}(REG_[A-Z_]+)\s+(.*?)\s*$")


def regvals(b):
    """구형 reg('REG_DWORD<tab>이름<tab>값'), 신형 reg('이름  REG_DWORD  0x1'), 정책형('...\\이름=4,1') 값을
    {소문자 이름: [값, ...]} 로. DWORD 는 정수로 변환한다."""
    out = {}
    for l in ev_lines(b):
        m = _REG_LEGACY.match(l)
        if m:
            t, name, val = m.group(1), m.group(2), (m.group(3) or "")
        else:
            m = _REG_MODERN.match(l)
            if m:
                name, t, val = m.group(1), m.group(2), m.group(3)
            else:
                m = re.search(r"\\([^\\=]+)=(\d+),(.*?)\s*$", l)
                if not m:
                    continue
                name, t, val = m.group(1), "POLICY", m.group(3)
        v = _num(val) if t in ("REG_DWORD", "POLICY") else val
        out.setdefault(name.strip().lower(), []).append(v if v is not None else val)
    return out


def regval(b, name):
    v = regvals(b).get(name.lower())
    return v[0] if v else None


def active_yes(s):
    return bool(re.search(r"\b(Yes|예)\b", s))


def accounts(b):
    """'[Account: 이름]' 구간 -> [(이름, 활성여부 or None)]"""
    out, cur = [], None
    for l in ev_lines(b):
        m = re.search(r"(?:^|\])\s*Account:\s*(.+?)\s*>?$", l.strip())
        if m and not re.search(r"Account active", l):
            cur = [m.group(1).strip(), None]
            out.append(cur)
            continue
        if cur is not None:
            m = re.match(r"^\s*(?:Account active|계정 활성)\s*[:\s]\s*(\S+)", l)
            if m:
                cur[1] = m.group(1) in ("Yes", "예")
    return [tuple(x) for x in out]


def _g(code, fn):
    return fn


# ----------------------------------------------------------------- 1. 계정 관리
def _net_accounts(b):
    t = text_of(b)
    thr = re.search(r"(?:Lockout threshold|계정 잠금 임계값|잠금 임계값)[^:\n]*:\s*(\S+)", t, re.I)
    dur = re.search(r"(?:Lockout duration|잠금 기간)[^:\n]*:\s*(\S+)", t, re.I)
    win = re.search(r"(?:Lockout observation window|잠금 관찰 창|관찰 창)[^:\n]*:\s*(\S+)", t, re.I)
    return (thr.group(1) if thr else None, dur.group(1) if dur else None, win.group(1) if win else None)


def _minutes(v):
    if v is None:
        return None
    if re.fullmatch(r"\d+", v):
        return int(v)
    return None


@rule("W-04")
def w04(R, code):
    b = R.ev(code)
    thr, _, _ = _net_accounts(b)
    if thr is None:
        v = policy(b, "LockoutBadCount")
        thr = v
    if thr is None:
        return interview(code, "계정 잠금 임계값을 증거에서 확인하지 못함", b.block_id)
    if thr.lower() in ("never", "없음", "0"):
        return V(code, BAD, "계정 잠금 임계값이 설정되지 않음(0/없음)", b.block_id)
    n = _minutes(thr)
    if n is None:
        return interview(code, f"계정 잠금 임계값 값을 해석하지 못함({thr})", b.block_id)
    if n <= 5:
        return V(code, GOOD, f"계정 잠금 임계값 {n}회(5회 이하)", b.block_id)
    return V(code, BAD, f"계정 잠금 임계값 {n}회(5회 초과)", b.block_id)


@rule("W-05")
def w05(R, code):
    b = R.ev(code)
    v = policy(b, "ClearTextPassword")
    if v is None:
        return interview(code, "ClearTextPassword 정책값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v == "0" else BAD, f"해독 가능한 암호화를 사용하여 암호 저장(ClearTextPassword) = {v}", b.block_id)


@rule("W-06")
def w06(R, code):
    b = R.ev(code)
    lines = [l.strip() for l in ev_lines(b)]
    start = next((i for i, l in enumerate(lines) if re.match(r"^(Alias name|별칭)\s+", l)), None)
    if start is None:
        return interview(code, "Administrators 그룹 구성원을 증거에서 확인하지 못함", b.block_id)
    members = []
    for l in lines[start + 1:]:
        if re.match(r"^(The command|명령을 잘)", l) or l.startswith("*") or re.match(r"^(User name|사용자 이름)\s", l):
            break
        if re.match(r"^(Comment|설명|Members|구성원)\b", l):
            continue
        members.append(l)
    members = [m for m in members if m]
    if len(members) <= 1:
        return V(code, GOOD, f"Administrators 그룹 구성원 {len(members)}명({', '.join(members) or '-'})", b.block_id)
    return interview(code, f"Administrators 그룹 구성원 {len(members)}명({', '.join(members[:6])}): 불필요한 관리자 계정 여부 확인 필요", b.block_id)


@rule("W-07")
def w07(R, code):
    b = R.ev(code)
    v = polreg(b, "EveryoneIncludesAnonymous")
    if v is None:
        return interview(code, "EveryoneIncludesAnonymous 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v[1] == "0" else BAD, f"Everyone 사용 권한을 익명 사용자에게 적용 = {v[1]}({'사용 안 함' if v[1] == '0' else '사용'})", b.block_id)


_SID_NAMES = {"S-1-5-32-544": "Administrators", "S-1-5-32-545": "Users", "S-1-5-32-546": "Guests", "S-1-5-32-547": "Power Users",
              "S-1-5-32-551": "Backup Operators", "S-1-5-32-555": "Remote Desktop Users", "S-1-1-0": "Everyone"}


@rule("W-12")
def w12(R, code):
    b = R.ev(code)
    v = policy(b, "LSAAnonymousNameLookup")
    if v is None:
        return interview(code, "LSAAnonymousNameLookup 정책값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v == "0" else BAD, f"익명 SID/이름 변환 허용(LSAAnonymousNameLookup) = {v}", b.block_id)


@rule("W-13")
def w13(R, code):
    b = R.ev(code)
    v = polreg(b, "LimitBlankPasswordUse")
    if v is None:
        return interview(code, "LimitBlankPasswordUse 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v[1] == "1" else BAD, f"콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한(LimitBlankPasswordUse) = {v[1]}", b.block_id)


@rule("W-15")
def w15(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"SSH 서비스 미구동|SSH.*(not running|미구동)", t, re.I) or re.search(r"Win 2016 미만|해당사항 없음", t):
        return V(code, NA, "Windows 2016 미만 또는 SSH 서비스를 사용하지 않아 점검 대상이 아님", b.block_id)
    return interview(code, "SSH 개인키 사용 시 암호 입력 여부는 인터뷰로 확인 필요", b.block_id)


@rule("W-17")
def w17(R, code):
    b = R.ev(code)
    t = text_of(b)
    st = sc_state(b, "lanmanserver")
    rv = regvals(b)
    auto = rv.get("autoshareserver")
    if st == "STOPPED":
        return V(code, GOOD, "Server 서비스가 중지되어 기본 공유가 없음", b.block_id)
    shares = [l.strip() for l in ev_lines(b) if re.match(r"^[A-Z]\$\s*$", l.strip())]
    if shares or (auto and auto[0] == 1):
        why = (f"기본 공유 존재({', '.join(shares)})" if shares else "") + ("; " if shares and auto else "") + \
              (f"AutoShareServer = {auto[0]}" if auto else "")
        return V(code, BAD, f"하드디스크 기본 공유가 제거되지 않음: {why}", b.block_id)
    if auto and auto[0] == 0:
        return V(code, GOOD, "기본 공유가 없고 AutoShareServer = 0", b.block_id)
    if re.search(r"기본 공유 폴더가 존재하지 않", t):
        return interview(code, "기본 공유는 없으나 AutoShareServer 값을 증거에서 확인하지 못함", b.block_id)
    return interview(code, "기본 공유/AutoShareServer 값을 증거에서 확인하지 못함", b.block_id)


# ----------------------------------------------------------------- 2. 서비스 관리
@rule("W-21")
def w21(R, code):
    b = R.ev(code)
    s = svc(b, "ftp")
    if s is False:
        return V(code, GOOD, "FTP 서비스를 사용하지 않음", b.block_id)
    return interview(code, "FTP 서비스 사용 중: 암호화(FTPS/SFTP) 사용 여부 확인 필요" if s else "FTP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


def _ftp_na(code, b):
    s = svc(b, "ftp")
    if s is False:
        return V(code, NA, "FTP 서비스를 사용하지 않아 점검 대상이 아님", b.block_id)
    return interview(code, "FTP 서비스 사용 중: 설정 확인 필요" if s else "FTP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-22")
def w22(R, code):
    return _ftp_na(code, R.ev(code))


@rule("W-24")
def w24(R, code):
    return _ftp_na(code, R.ev(code))


@rule("W-23")
def w23(R, code):
    b = R.ev(code)
    s = svc(b, "ftp")
    if s is False:
        return V(code, GOOD, "공유 서비스(FTP)를 사용하지 않음", b.block_id)
    return interview(code, "FTP 서비스 사용 중: 익명 인증 사용 여부 확인 필요" if s else "FTP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-25")
def w25(R, code):
    b = R.ev(code)
    s = svc(b, "dns")
    if s is False:
        return V(code, GOOD, "DNS 서비스를 사용하지 않음", b.block_id)
    return interview(code, "DNS 서비스 사용 중: 영역 전송 허용 설정 확인 필요" if s else "DNS 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-32")
def w32(R, code):
    b = R.ev(code)
    s = svc(b, "dns")
    if s is False:
        return V(code, GOOD, "DNS 서비스를 사용하지 않음", b.block_id)
    return interview(code, "DNS 서비스 사용 중: 동적 업데이트 설정 확인 필요" if s else "DNS 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


def _snmp_state(b):
    return svc(b, "snmp")


@rule("W-34")
def w34(R, code):
    b = R.ev(code)
    s = svc(b, "telnet")
    if s is False:
        return V(code, GOOD, "Telnet 서비스가 구동 중이지 않음", b.block_id)
    return interview(code, "Telnet 서비스 구동 중: 인증 방법(NTLM) 설정 확인 필요" if s else "Telnet 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


def _hotfixes(b):
    """wmic qfe 출력(UTF-16 이 글자 사이 공백으로 깨져 들어옴)에서 설치일 목록 -> [(KB번호, 'YYYY-MM-DD')]"""
    out = []
    for l in ev_lines(b):
        s = re.sub(r"[\s\x00]+", "", l)
        m = re.search(r"KB(\d{6,8}?)(\d{1,2})/(\d{1,2})/(\d{4})", s)
        if m:
            out.append((m.group(1), f"{m.group(4)}-{int(m.group(2)):02d}-{int(m.group(3)):02d}"))
    return out


def _days_since(date_s, today_s):
    import datetime as _dt
    try:
        a = _dt.date.fromisoformat(date_s)
        b = _dt.date.fromisoformat(today_s)
        return (b - a).days
    except (TypeError, ValueError):
        return None


def _patch(R, code):
    b = R.ev(code)
    hf = _hotfixes(b)
    if not hf:
        return interview(code, "설치된 핫픽스/패치 목록을 증거에서 확인하지 못함: 최신 패치 적용 여부 확인 필요", b.block_id)
    last = max(d for _, d in hf)
    age = _days_since(last, getattr(R, "start_date", None))
    ver = getattr(R, "build", None) or ""
    if age is not None and age > 180:
        return V(code, BAD, f"가장 최근 패치 설치일이 {last}로 점검일 기준 {age}일 경과(최근 6개월 이상 패치 미적용) — OS {ver}", b.block_id)
    return interview(code, f"핫픽스 {len(hf)}건, 가장 최근 설치일 {last}: 최신 Build 적용 및 패치 절차 수립 여부 확인 필요", b.block_id)


@rule("W-27")
def w27(R, code):
    return _patch(R, code)


@rule("W-38")
def w38(R, code):
    return _patch(R, code)


@rule("W-37")
def w37(R, code):
    b = R.ev(code)
    tasks = [l for l in ev_lines(b) if re.search(r"\b(Ready|Running|Disabled|Queued|준비|실행 중|사용 안 함)\s*$", l.strip())]
    if re.search(r"INFO: There are no scheduled tasks|예약된 작업이 없|No tasks", text_of(b), re.I) and not tasks:
        return V(code, GOOD, "예약된 작업이 없음", b.block_id)
    if not tasks:
        return interview(code, "예약된 작업 목록을 증거에서 확인하지 못함", b.block_id)
    return interview(code, f"예약된 작업 {len(tasks)}개: 불필요하거나 의심스러운 명령 등록 여부 확인 필요", b.block_id)


_ACL_PRINCIPAL = re.compile(r"((?:NT AUTHORITY|BUILTIN|NT SERVICE|CREATOR OWNER|Everyone|[\w.-]+)[\\\w .$-]*?):\(?")


def _acl_principals(lines):
    out = []
    for l in lines:
        for m in re.finditer(r"(?:^|\s)((?:[A-Za-z0-9_.$ -]+\\)?[A-Za-z0-9_.$ -]+?):(?=\(|[A-Z]{1,3}\b)", l):
            out.append(m.group(1).strip())
    return out


@rule("W-43")
def w43(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"\bEveryone\b", t, re.I):
        return V(code, BAD, "로그 디렉터리 접근 권한에 Everyone 권한이 있음", b.block_id)
    if re.search(r"(Access is denied|액세스가 거부|cannot find|찾을 수 없)", t, re.I):
        return interview(code, "로그 디렉터리 접근 권한을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD, "로그 디렉터리 접근 권한에 Everyone 권한이 없음", b.block_id)


@rule("W-46")
def w46(R, code):
    b = R.ev(code)
    lines = ev_lines(b)
    pr = [p for p in _acl_principals(lines)]
    if not pr:
        return interview(code, "SAM 파일 접근 권한을 증거에서 확인하지 못함", b.block_id)
    allowed = ("NT AUTHORITY\\SYSTEM", "BUILTIN\\Administrators", "SYSTEM", "Administrators")
    extra = sorted({p for p in pr if not any(p.lower().endswith(a.lower()) for a in allowed)})
    if extra:
        return V(code, BAD, f"SAM 파일 접근 권한에 Administrators/SYSTEM 외 계정·그룹 존재: {', '.join(extra[:5])}", b.block_id)
    return V(code, GOOD, "SAM 파일 접근 권한이 Administrators, SYSTEM 만 존재", b.block_id)


def _per_user(lines, key):
    return [l for l in lines if re.search(key, l, re.I)]


@rule("W-47")
def w47(R, code):
    b = R.ev(code)
    rv = regvals(b)
    act = rv.get("screensaveactive")
    sec = rv.get("screensaverissecure")
    to = rv.get("screensavetimeout")
    if not rv:
        return interview(code, "화면 보호기 설정값을 증거에서 확인하지 못함", b.block_id)
    n = lambda x: _num(x[0]) if x else None
    bad = []
    if n(act) != 1:
        bad.append("화면 보호기 미설정")
    if n(sec) != 1:
        bad.append("화면 보호기 해제 암호 미사용")
    t = n(to)
    if t is None:
        bad.append("대기 시간 미설정")
    elif t > 600:
        bad.append(f"대기 시간 {t}초(600초 이하 필요)")
    if bad:
        return V(code, BAD, "화면 보호기 설정 미흡: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, f"화면 보호기 설정(대기 {t}초, 암호 사용)", b.block_id)


@rule("W-48")
def w48(R, code):
    b = R.ev(code)
    v = regval(b, "ShutdownWithoutLogon")
    if v is None:
        return interview(code, "ShutdownWithoutLogon 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v == 0 else BAD, f"로그온하지 않고 시스템 종료 허용(ShutdownWithoutLogon) = {v}", b.block_id)


@rule("W-49")
def w49(R, code):
    b = R.ev(code)
    v = policy(b, "SeRemoteShutdownPrivilege")
    if v is None:
        return interview(code, "SeRemoteShutdownPrivilege 정책을 증거에서 확인하지 못함", b.block_id)
    ents = [e.strip().lstrip("*") for e in v.split(",") if e.strip()]
    extra = [_SID_NAMES.get(e, e) for e in ents if e != "S-1-5-32-544" and e.lower() != "administrators"]
    if extra:
        return V(code, BAD, f"원격 시스템에서 강제로 시스템 종료 권한에 Administrators 외 존재: {', '.join(extra)}", b.block_id)
    return V(code, GOOD, "원격 시스템에서 강제로 시스템 종료 권한이 Administrators 에만 있음", b.block_id)


@rule("W-50")
def w50(R, code):
    b = R.ev(code)
    v = polreg(b, "CrashOnAuditFail")
    if v is None:
        v2 = regval(b, "CrashOnAuditFail")
        v = (4, str(v2)) if v2 is not None else None
    if v is None:
        return interview(code, "CrashOnAuditFail 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v[1] == "0" else BAD, f"보안 감사를 로그할 수 없는 경우 즉시 시스템 종료(CrashOnAuditFail) = {v[1]}", b.block_id)


@rule("W-51")
def w51(R, code):
    b = R.ev(code)
    rv = regvals(b)
    ra, ras = rv.get("restrictanonymous"), rv.get("restrictanonymoussam")
    if not ra and not ras:
        return interview(code, "RestrictAnonymous/RestrictAnonymousSAM 값을 증거에서 확인하지 못함", b.block_id)
    bad = []
    if not ra or ra[0] < 1:
        bad.append(f"RestrictAnonymous = {ra[0] if ra else '미설정'}")
    if not ras or ras[0] < 1:
        bad.append(f"RestrictAnonymousSAM = {ras[0] if ras else '미설정'}")
    if bad:
        return V(code, BAD, "SAM 계정과 공유의 익명 열거를 허용함: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, "SAM 계정과 공유의 익명 열거 허용 안 함(RestrictAnonymous/SAM = 1)", b.block_id)


@rule("W-55")
def w55(R, code):
    b = R.ev(code)
    v = regval(b, "AddPrinterDrivers")
    if v is None:
        if regvals(b) or re.search(r"Listing of|HKEY", text_of(b)):
            return V(code, BAD, "'사용자가 프린터 드라이버를 설치할 수 없게 함' 정책이 설정되어 있지 않음(AddPrinterDrivers 없음)", b.block_id)
        return interview(code, "AddPrinterDrivers 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if v == 1 else BAD, f"사용자가 프린터 드라이버를 설치할 수 없게 함(AddPrinterDrivers) = {v}", b.block_id)


@rule("W-56")
def w56(R, code):
    b = R.ev(code)
    rv = regvals(b)
    forced = rv.get("enableforcedlogoff")
    idle = rv.get("autodisconnect")
    if not forced and not idle:
        return interview(code, "EnableForcedLogOff/AutoDisconnect 값을 증거에서 확인하지 못함", b.block_id)
    bad = []
    if not forced or forced[0] != 1:
        bad.append(f"EnableForcedLogOff = {forced[0] if forced else '미설정'}")
    if idle and idle[0] > 15:
        bad.append(f"AutoDisconnect = {idle[0]}분(15분 이하 필요)")
    if bad:
        return V(code, BAD, "SMB 세션 중단 관리 미흡: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, "로그온 시간 만료 시 클라이언트 연결 끊기 사용" + (f", 유휴 시간 {idle[0]}분" if idle else ""), b.block_id)


@rule("W-58")
def w58(R, code):
    b = R.ev(code)
    lines = ev_lines(b)
    if not lines:
        return interview(code, "홈 디렉터리 접근 권한을 증거에서 확인하지 못함", b.block_id)
    cur, hits = None, []
    for l in lines:
        m = re.match(r"^(C:\\[^\s]+(?:\s[^\s:]+)*?)\s+(?=\S+:)", l)
        if m:
            cur = m.group(1)
        if re.search(r"\bEveryone\b", l) and cur and not re.search(r"All Users|Default User|Public|Default", cur, re.I):
            hits.append(cur)
    if hits:
        return V(code, BAD, f"홈 디렉터리 접근 권한에 Everyone 권한이 있음: {', '.join(sorted(set(hits))[:4])}", b.block_id)
    return V(code, GOOD, "사용자 홈 디렉터리 접근 권한에 Everyone 권한이 없음", b.block_id)


@rule("W-59")
def w59(R, code):
    b = R.ev(code)
    v = polreg(b, "LmCompatibilityLevel")
    lvl = _num(v[1]) if v else regval(b, "LmCompatibilityLevel")
    if lvl is None:
        osb = getattr(R, "build", "") or ""
        mv = re.match(r"\s*(\d+)\.(\d+)", osb)
        if mv and (int(mv.group(1)), int(mv.group(2))) >= (6, 0) and re.search(r"존재 하지 않|존재하지 않|not exist|not found", text_of(b), re.I):
            return V(code, GOOD, "LmCompatibilityLevel 값이 없음(Windows 2008 이상은 기본값 NTLMv2 응답만 사용)", b.block_id)
        return interview(code, "LAN Manager 인증 수준 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if lvl >= 3 else BAD, f"LAN Manager 인증 수준(LmCompatibilityLevel) = {lvl}" + ("(NTLMv2 응답만 보냄 이상)" if lvl >= 3 else "(LM/NTLM 허용)"), b.block_id)


@rule("W-60")
def w60(R, code):
    b = R.ev(code)
    names = ("RequireSignOrSeal", "SealSecureChannel", "SignSecureChannel")
    vals = {n: polreg(b, n) for n in names}
    if all(v is None for v in vals.values()):
        return interview(code, "보안 채널 데이터 암호화/서명 정책값을 증거에서 확인하지 못함", b.block_id)
    off = [n for n, v in vals.items() if v is None or v[1] != "1"]
    if off:
        return V(code, BAD, f"보안 채널 데이터 디지털 암호화/서명 미사용: {', '.join(off)}", b.block_id)
    return V(code, GOOD, "보안 채널 데이터 암호화/서명 3개 정책이 모두 사용으로 설정됨", b.block_id)


@rule("W-62")
def w62(R, code):
    b = R.ev(code)
    lines = [l for l in ev_lines(b) if l.strip() and not l.strip().startswith("#")]
    entries = [l for l in lines if re.search(r"REG_(SZ|EXPAND_SZ)", l)]
    if not entries and any("Run" in l for l in ev_lines(b)):
        return V(code, GOOD, "시작 프로그램(Run) 등록 항목이 없음", b.block_id)
    if entries:
        return interview(code, f"시작 프로그램 {len(entries)}개: 불필요한 프로그램 여부 확인 필요", b.block_id)
    return interview(code, "시작 프로그램 목록을 증거에서 확인하지 못함", b.block_id)


@rule("W-64")
def w64(R, code):
    b = R.ev(code)
    vals = regvals(b).get("enablefirewall")
    if not vals:
        t = text_of(b)
        m = re.findall(r"State\s+(ON|OFF)", t, re.I)
        if m:
            vals = [1 if x.upper() == "ON" else 0 for x in m]
    if not vals:
        return interview(code, "Windows 방화벽 사용 여부를 증거에서 확인하지 못함", b.block_id)
    if any(v != 1 for v in vals):
        return V(code, BAD, f"Windows 방화벽이 '사용 안 함'인 프로필이 있음(사용 {sum(v == 1 for v in vals)}/{len(vals)})", b.block_id)
    return V(code, GOOD, f"Windows 방화벽이 모든 프로필({len(vals)}개)에서 사용으로 설정됨", b.block_id)


def _win_major(R):
    m = re.match(r"\s*(\d+)\.(\d+)", getattr(R, "build", "") or "")
    return (int(m.group(1)), int(m.group(2))) if m else None


def _legacy_incomplete(R, b, canon):
    """구형 reg 출력('Listing of [..]')은 키의 값을 일부만 나열할 수 있다(예: Winlogon 키에서 27개 중 6개만).
    그 키에 항상 있는 값(canon)이 목록에 없으면 목록이 불완전하다고 보고, '목록에 없음'을 '미설정'으로 해석하지 않는다."""
    t = text_of(b)
    if not re.search(r"Listing of \[", t):
        return False
    mv = _win_major(R)
    if mv is not None and mv < (6, 0):
        return False
    return not any(c.lower() in regvals(b) for c in canon)


def _section_lines(b, title_pat):
    out = []
    for s in b.sections:
        if re.search(title_pat, s.title, re.I):
            out.extend(s.lines)
    return out


def _communities(b):
    """SNMP ValidCommunities 구간의 커뮤니티 이름들(Trap 구간 제외)"""
    names = []
    for l in _section_lines(b, r"ValidCommunities"):
        m = re.match(r"^REG_\w+\s*\t\s*(\S+)\s*\t", l) or re.match(r"^\s*(\S+)\s+REG_\w+\s+\S+", l)
        if m:
            names.append(m.group(1))
    return names


@rule("W-10")
def w10(R, code):
    b = R.ev(code)
    rv = regvals(b)
    v = rv.get("dontdisplaylastusername")
    if v is None:
        v2 = policy(b, "DontDisplayLastUserName")
        if v2 is None:
            pr = polreg(b, "DontDisplayLastUserName")
            v = [_num(pr[1])] if pr else None
        else:
            v = [_num(v2)]
    if v is None:
        if rv and not _legacy_incomplete(R, b, ("EnableLUA", "ConsentPromptBehaviorAdmin")):
            return V(code, BAD, "'마지막 사용자 이름 표시 안 함'(DontDisplayLastUserName) 값이 설정되어 있지 않음(기본값: 표시)", b.block_id)
        return interview(code, "DontDisplayLastUserName 값이 조회 결과에 없음(레지스트리 조회 도구가 값을 일부만 나열했을 수 있음): 설정 여부 확인 필요", b.block_id)
    return V(code, GOOD if v[0] == 1 else BAD, f"마지막 사용자 이름 표시 안 함(DontDisplayLastUserName) = {v[0]}", b.block_id)


@rule("W-52")
def w52(R, code):
    b = R.ev(code)
    v = regval(b, "AutoAdminLogon")
    t = text_of(b)
    dp = [k for k in regvals(b) if k == "defaultpassword"]
    if v is None:
        if not re.search(r"Winlogon", t, re.I):
            return interview(code, "Winlogon 설정을 증거에서 확인하지 못함", b.block_id)
        if _legacy_incomplete(R, b, ("AutoRestartShell", "ReportBootOk", "Background", "ShutdownFlags")):
            return interview(code, "AutoAdminLogon 값이 조회 결과에 없음(레지스트리 조회 도구가 Winlogon 키의 값을 일부만 나열함): 자동 로그온 설정 확인 필요", b.block_id)
        return V(code, GOOD, "AutoAdminLogon 값이 없음(자동 로그온 미사용)" + ("; DefaultPassword 항목 존재(삭제 권고)" if dp else ""), b.block_id)
    s = str(v).strip()
    return V(code, GOOD if s in ("0", "") else BAD, f"AutoAdminLogon = {s}" + ("; DefaultPassword 항목 존재" if dp else ""), b.block_id)


@rule("W-53")
def w53(R, code):
    b = R.ev(code)
    t = text_of(b)
    v = regval(b, "AllocateDASD")
    if v is None:
        m = re.search(r"AllocateDASD\D+(\d)", t, re.I)
        v = m.group(1) if m else None
    if v is None:
        if re.search(r"AllocateDASD registry not found|Administrators Only", t, re.I):
            return V(code, GOOD, "AllocateDASD 값이 없어 기본값(Administrators 만 가능)", b.block_id)
        return interview(code, "AllocateDASD 정책값을 증거에서 확인하지 못함", b.block_id)
    s = str(v).strip().strip('"')
    return V(code, GOOD if s == "0" else BAD, f"이동식 미디어 포맷 및 꺼내기 허용(AllocateDASD) = {s}" + ("(Administrators)" if s == "0" else "(Administrators 외 허용)"), b.block_id)


@rule("W-57")
def w57(R, code):
    b = R.ev(code)
    rv = regvals(b)
    if not any(k.startswith("legalnotice") for k in rv) and not re.search(r"policies\\system", text_of(b), re.I):
        return interview(code, "로그온 경고 메시지 설정을 증거에서 확인하지 못함", b.block_id)
    cap = [x for x in rv.get("legalnoticecaption", []) if str(x).strip()]
    txt = [x for x in rv.get("legalnoticetext", []) if str(x).strip()]
    if cap and txt:
        return V(code, GOOD, f"로그온 경고 메시지 제목·내용이 설정됨(제목: {str(cap[0])[:30]})", b.block_id)
    miss = [n for n, v in (("제목(LegalNoticeCaption)", cap), ("내용(LegalNoticeText)", txt)) if not v]
    if _legacy_incomplete(R, b, ("EnableLUA", "ConsentPromptBehaviorAdmin")):
        return interview(code, f"로그온 경고 메시지 {', '.join(miss)} 값이 조회 결과에 없음(레지스트리 조회 도구가 값을 일부만 나열했을 수 있음): 설정 확인 필요", b.block_id)
    return V(code, BAD, f"로그온 경고 메시지 {', '.join(miss)} 가 설정되어 있지 않음", b.block_id)


@rule("W-29")
def w29(R, code):
    b = R.ev(code)
    s = svc(b, "snmp")
    if s is False:
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    if s:
        com = _communities(b)
        if com and not any(c.lower() in ("public", "private") for c in com):
            return V(code, GOOD, f"SNMP 사용 중이며 Community String 이 설정됨({', '.join(com[:3])})", b.block_id)
        return interview(code, "SNMP 서비스 사용 중: 업무상 필요한 구동인지 확인 필요", b.block_id)
    return interview(code, "SNMP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-30")
def w30(R, code):
    b = R.ev(code)
    s = svc(b, "snmp")
    if s is False:
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    if s:
        com = _communities(b)
        if any(c.lower() in ("public", "private") for c in com):
            return V(code, BAD, f"SNMP Community String 이 기본값(public/private): {', '.join(com[:4])}", b.block_id)
        if com:
            return V(code, GOOD, f"SNMP Community String 이 기본값이 아님({', '.join(com[:3])})", b.block_id)
        return interview(code, "SNMP 서비스 사용 중: Community String 을 증거에서 확인하지 못함", b.block_id)
    return interview(code, "SNMP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-31")
def w31(R, code):
    b = R.ev(code)
    s = svc(b, "snmp")
    if s is False:
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    if not s:
        return interview(code, "SNMP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)
    sec = [x for x in b.sections if re.search(r"Access Control", x.title, re.I)]
    if not sec:
        return interview(code, "SNMP 서비스 사용 중: 허용 호스트(PermittedManagers) 설정을 증거에서 확인하지 못함", b.block_id)
    hosts = []
    for l in sec[0].lines:
        m = re.match(r"^\s*\d+\s+REG_\w+\s+(\S+)", l) or re.match(r"^REG_\w+\s*\t\s*\d+\s*\t\s*(\S+)", l)
        if m:
            hosts.append(m.group(1))
    if hosts:
        return V(code, GOOD, f"SNMP 패킷을 특정 호스트에서만 받도록 설정됨({', '.join(hosts[:4])})", b.block_id)
    return V(code, BAD, "SNMP 서비스 사용 중이며 허용 호스트(PermittedManagers)가 설정되지 않아 모든 호스트에서 패킷을 받음", b.block_id)


@rule("W-33")
def w33_multi(R, code):
    """HTTP/FTP/SMTP 배너: 서비스(W3SVC/FTPSVC/SMTPSVC) 구동 여부를 증거에서 읽고, 구동 중이면 배너 설정은 확인 필요로 남긴다."""
    b = R.ev(code)
    states = {}
    for label, name in (("HTTP", "w3svc"), ("FTP", "ftpsvc"), ("SMTP", "smtpsvc")):
        st = svc(b, name)
        if st is not None:
            states[label] = st
    if not states:
        return interview(code, "HTTP/FTP/SMTP 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)
    on = sorted(k for k, v in states.items() if v)
    if not on:
        return V(code, GOOD, f"{'/'.join(sorted(states))} 서비스를 사용하지 않아 접속 배너가 노출되지 않음", b.block_id)
    return interview(code, f"{', '.join(on)} 서비스 사용 중: 접속 배너 노출 여부 확인 필요", b.block_id)


@rule("W-40")
def w40(R, code):
    """가이드 감사 정책 권고 기준: 계정 관리·디렉터리 서비스 액세스=실패 감사, 계정 로그온 이벤트·권한 사용·로그온 이벤트·정책 변경=성공/실패 감사.
    (값: 1=성공, 2=실패, 3=성공/실패)"""
    b = R.ev(code)
    need = {"AuditAccountManage": ({2, 3}, "계정 관리"), "AuditAccountLogon": ({3}, "계정 로그온 이벤트"),
            "AuditPrivilegeUse": ({3}, "권한 사용"), "AuditDSAccess": ({2, 3}, "디렉터리 서비스 액세스"),
            "AuditLogonEvents": ({3}, "로그온 이벤트"), "AuditPolicyChange": ({3}, "정책 변경")}
    bad, miss, ok = [], [], 0
    for k, (allowed, label) in need.items():
        v = policy(b, k)
        n = _num(v) if v is not None else None
        if n is None:
            miss.append(label)
        elif n not in allowed:
            bad.append(f"{label}({k}={n})")
        else:
            ok += 1
    if bad:
        return V(code, BAD, "감사 정책 권고 기준 미충족: " + ", ".join(bad), b.block_id)
    if ok == 0:
        return interview(code, "감사 정책 값을 증거에서 확인하지 못함", b.block_id)
    note = f"(결과 파일에 없어 확인하지 못한 항목: {', '.join(miss)})" if miss else ""
    return V(code, GOOD, f"확인된 감사 정책 {ok}개가 권고 기준대로 설정됨{note}", b.block_id)


def sc_state(b, name):
    """sc query 출력(영어/한글)에서 서비스 상태: 'RUNNING' / 'STOPPED' / None. 서비스가 없으면 'MISSING'."""
    t = text_of(b)
    m = re.search(rf"SERVICE_NAME:\s*{re.escape(name)}\b.*?(?:STATE|상태)\s*:\s*\d+\s+(\w+)", t, re.S | re.I)
    if m:
        return m.group(1).upper()
    if re.search(r"1060|does not exist as an installed service|지정된 서비스가 설치된 서비스로[는]? 없", t):
        return "MISSING"
    return None


_NOT_FOUND = re.compile(r"찾을 수 없|없습니다|not found|cannot find|could not be found|1060|존재하지 않|오류가 발생했습니다|지정된 서비스")


def svc(b, sub):
    """서비스 구동 여부: True(구동) / False(중지·미설치) / None(정보 없음). sc query 의 STATE 로 판단한다."""
    t = text_of(b)
    st = None
    for m in re.finditer(r"SERVICE_NAME:\s*(\S+)(.*?)(?=SERVICE_NAME:|\Z)", t, re.S):
        if sub.lower() in m.group(1).lower():
            mm = re.search(r"(?:STATE|상태)\s*:\s*\d+\s+(\w+)", m.group(2))
            if mm:
                st = mm.group(1).upper() == "RUNNING"
    if st is not None:
        return st
    if re.search(r"1060|지정된 서비스가 설치된 서비스로[는]? 없|does not exist as an installed service", t):
        return False
    return None


_UNNEEDED = ["Alerter", "Automatic Updates", "ClipBook", "Computer Browser", "Cryptographic Services", "DHCP Client",
             "Distributed Link Tracking Client", "Distributed Link Tracking Server", "DNS Client", "Error reporting Service",
             "Human Interface Device Access", "IMAPI CD-Burning COM Service", "Infrared Monitor", "Messenger",
             "NetMeeting Remote Desktop Sharing", "Print Spooler", "Remote Registry", "Simple TCP/IP Services",
             "Universal Plug and Play Device Host", "Wireless Zero Configuration"]


@rule("W-01")
def w01(R, code):
    b = R.ev(code)
    t = text_of(b)
    m = re.search(r"(?:관리자 계정명|Administrator account name)\s*:\s*(\S+)", t, re.I) or re.search(r'NewAdministratorName\s*=\s*"?([^"\s]+)"?', t)
    if not m:
        return interview(code, "기본 관리자 계정 이름을 증거에서 확인하지 못함", b.block_id)
    name = m.group(1)
    act = re.search(r"Account active\s*:\s*(Yes|No)", t, re.I)
    if act and act.group(1).lower() == "no":
        return V(code, GOOD, f"기본 관리자 계정({name})이 비활성화되어 있음", b.block_id)
    if name.lower() != "administrator":
        return V(code, GOOD, f"기본 관리자 계정 이름을 변경함({name})", b.block_id)
    return V(code, BAD, "기본 관리자 계정 이름(Administrator)을 변경하지 않음(강화된 비밀번호 적용 여부는 증거에 없음)", b.block_id)


@rule("W-02")
def w02(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"could not be found|찾을 수 없|존재하지 않", t):
        return V(code, GOOD, "Guest 계정이 존재하지 않음", b.block_id)
    g = policy(b, "EnableGuestAccount")
    if g is not None:
        return V(code, GOOD if g == "0" else BAD, f"Guest 계정 사용(EnableGuestAccount) = {g}" + ("(비활성화)" if g == "0" else "(활성화)"), b.block_id)
    m = re.search(r"(?:Account active|계정 활성)\s+(\S+)", t)
    if not m:
        return interview(code, "Guest 계정 활성 여부를 증거에서 확인하지 못함", b.block_id)
    if m.group(1) in ("No", "아니요", "아니오"):
        return V(code, GOOD, "Guest 계정이 비활성화되어 있음", b.block_id)
    return V(code, BAD, "Guest 계정이 활성화되어 있음", b.block_id)


@rule("W-03")
def w03(R, code):
    b = R.ev(code)
    acc = list(accounts(b))
    for l in ev_lines(b):          # Get-LocalUser 형식: 'Disabled Name SID' 표
        m = re.match(r"^\s*(TRUE|FALSE)\s+(\S+)\s+S-1-5-21-", l)
        if m:
            acc.append((m.group(2), m.group(1) == "FALSE"))
    if not acc:
        return interview(code, "계정 목록을 증거에서 확인하지 못함", b.block_id)
    extra = [n for n, a in acc if n.lower() not in BUILTIN_ACCOUNTS and a is not False]
    guest_on = [n for n, a in acc if n.lower() == "guest" and a]
    if guest_on:
        return V(code, BAD, "비활성화되어야 할 Guest 계정이 활성 상태임", b.block_id)
    if extra:
        return interview(code, f"기본 제공 계정 외 활성 계정 {len(extra)}개({', '.join(extra[:6])}): 업무상 필요 여부 확인 필요", b.block_id)
    return V(code, GOOD, "기본 제공 계정 외 활성 사용자 계정이 없음", b.block_id)


@rule("W-08")
def w08(R, code):
    b = R.ev(code)
    thr, dur, win = _net_accounts(b)
    if dur is None and win is None:       # secedit 형식: LockoutDuration / ResetLockoutCount / LockoutBadCount
        dur, win = policy(b, "LockoutDuration"), policy(b, "ResetLockoutCount")
        thr = thr or policy(b, "LockoutBadCount")
    if dur is None and win is None:
        return interview(code, "계정 잠금 기간을 증거에서 확인하지 못함", b.block_id)
    if thr is not None and thr.lower() in ("never", "없음", "0"):
        return V(code, BAD, "계정 잠금 임계값이 설정되지 않아 계정 잠금 기간 정책이 적용되지 않음", b.block_id)
    d, w = _minutes(dur), _minutes(win)
    d_ok = d is not None and (d >= 60 or d == -1) or (dur is not None and dur.lower() in ("never", "없음"))
    if d_ok and w is not None and w >= 60:
        return V(code, GOOD, f"계정 잠금 기간 {dur}분, 원래대로 설정 기간 {win}분(60분 이상)", b.block_id)
    return V(code, BAD, f"계정 잠금 기간 {dur}분 / 원래대로 설정 기간 {win}분(둘 다 60분 이상 필요)", b.block_id)


@rule("W-09")
def w09(R, code):
    b = R.ev(code)
    pc, ml, mn, mx, hist = (policy(b, k) for k in ("PasswordComplexity", "MinimumPasswordLength", "MinimumPasswordAge",
                                                     "MaximumPasswordAge", "PasswordHistorySize"))
    if None in (pc, ml, mn, mx):
        return interview(code, "비밀번호 정책값 일부를 증거에서 확인하지 못함", b.block_id)
    n = lambda s: _num(s) if _num(s) is not None else -1
    bad = []
    if pc != "1":
        bad.append("복잡성 미사용")
    if n(ml) < 8:
        bad.append(f"최소 길이 {ml}자(8자 이상 필요)")
    if n(mn) < 1:
        bad.append(f"최소 사용 기간 {mn}일(1일 이상 필요)")
    if not (0 < n(mx) <= 90):
        bad.append(f"최대 사용 기간 {mx}일(90일 이하 필요)")
    if hist is not None and n(hist) < 4:
        bad.append(f"최근 암호 기억 {hist}개(4개 이상 필요)")
    dc = polreg(b, "DisablePasswordChange")
    if dc and dc[1] == "1":
        bad.append("컴퓨터 계정 암호 변경 사용 안 함")
    if bad:
        return V(code, BAD, "비밀번호 관리 정책 미흡: " + "; ".join(bad), b.block_id)
    note = "" if hist is not None else " (최근 암호 기억 개수는 증거에 없어 확인하지 못함)"
    return V(code, GOOD, f"비밀번호 정책 충족(복잡성 사용, 길이 {ml}, 최소 {mn}일, 최대 {mx}일" + (f", 기억 {hist}개" if hist is not None else "") + ")" + note, b.block_id)


@rule("W-11")
def w11(R, code):
    b = R.ev(code)
    v = policy(b, "SeInteractiveLogonRight")
    if v is None:
        return interview(code, "SeInteractiveLogonRight 정책을 증거에서 확인하지 못함", b.block_id)
    ents = [e.strip().lstrip("*") for e in v.split(",") if e.strip()]
    if not ents or not all(re.fullmatch(r"S-1-[\d-]+|[\w$.\\-]+", e) for e in ents):
        return interview(code, "로컬 로그온 허용 대상 값이 증거에 실제 계정/그룹으로 기록되어 있지 않음: 정책 확인 필요", b.block_id)
    extra = []
    for e in ents:
        nm = _SID_NAMES.get(e, e)
        if e == "S-1-5-32-544" or nm.lower().startswith("iusr") or nm.lower() == "administrators":
            continue
        extra.append(nm)
    if extra:
        return V(code, BAD, f"로컬 로그온 허용 정책에 Administrators/IUSR 외 계정·그룹 존재: {', '.join(extra)}", b.block_id)
    return V(code, GOOD, "로컬 로그온 허용 정책에 Administrators(IUSR)만 존재", b.block_id)


def _rdp_enabled(b):
    """원격 데스크톱 사용 여부: 서비스 상태 표시 또는 fDenyTSConnections(0=허용, 1=차단)"""
    s = svc(b, "remote desktop")
    if s is not None:
        return s
    v = regval(b, "fDenyTSConnections")
    if isinstance(v, int):
        return v == 0
    return None


@rule("W-14")
def w14(R, code):
    b = R.ev(code)
    rdp = _rdp_enabled(b)
    if rdp is False:
        return V(code, NA, "원격 데스크톱 서비스를 사용하지 않아 점검 대상이 아님", b.block_id)
    lines = [l.strip() for l in ev_lines(b)]
    start = next((i for i, l in enumerate(lines) if re.match(r"^(Alias name|별칭)\s+(Remote Desktop Users|원격 데스크톱 사용자)", l, re.I)), None)
    if start is None:
        return interview(code, "원격 데스크톱 사용 허용: 원격 접속 허용 그룹(Remote Desktop Users) 구성원을 증거에서 확인하지 못함", b.block_id)
    members = []
    for l in lines[start + 1:]:
        if re.match(r"^(Alias name|별칭|The command|명령을 잘)", l):
            break
        if re.match(r"^(Comment|설명|Members|구성원)\b", l) or not l:
            continue
        members.append(l)
    if not members:
        return V(code, BAD, "원격 접속용 별도 계정/그룹(Remote Desktop Users) 구성원이 없음", b.block_id)
    return interview(code, f"Remote Desktop Users 구성원 {len(members)}명({', '.join(members[:5])}): 불필요한 계정이 포함되어 있는지 확인 필요", b.block_id)


@rule("W-18")
def w18(R, code):
    b = R.ev(code)
    lines = [l.strip() for l in ev_lines(b)]
    if any(re.match(r"^#?\s*net\s+start\s*$", l, re.I) for l in lines):
        low = [l.lower() for l in lines]
        found = [n for n in _UNNEEDED if any(x == n.lower() for x in low)]
        if found:
            return V(code, BAD, f"일반적으로 불필요한 서비스가 구동 중: {', '.join(found[:8])}" + (f" 외 {len(found) - 8}개" if len(found) > 8 else ""), b.block_id)
        return V(code, GOOD, "구동 중인 서비스(net start) 중 일반적으로 불필요한 서비스가 없음", b.block_id)
    return interview(code, "불필요한 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-19")
def w19(R, code):
    b = R.ev(code)
    s = svc(b, "w3svc") if svc(b, "w3svc") is not None else svc(b, "world wide web")
    if s is False:
        return V(code, GOOD, "IIS(World Wide Web Publishing) 서비스가 설치되어 있지 않거나 중지되어 있음", b.block_id)
    if s:
        return interview(code, "IIS 서비스 사용 중: 업무상 필요한 구동인지 확인 필요", b.block_id)
    return interview(code, "IIS 구동 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-20")
def w20(R, code):
    b = R.ev(code)
    t = text_of(b)
    eff = re.findall(r"NetBIOS over Tcpip[\s.]*:\s*(Enabled|Disabled|사용 안 함|사용)\b", t, re.I)
    opts = [int(x, 16) for x in re.findall(r"NetbiosOptions\s+REG_DWORD\s+(0x[0-9a-f]+)", t, re.I)]
    opts += [int(x) for x in re.findall(r"REG_DWORD\s+NetbiosOptions\s+(\d+)", t, re.I)]
    in_tab = False
    for l in ev_lines(b):        # 'Description  TcpipNetbiosOptions' 표(Get-WmiObject 출력): 어댑터별 0/1/2
        if "TcpipNetbiosOptions" in l:
            in_tab = True
            continue
        if in_tab:
            m = re.match(r"^\s*(.+?)\s+(\d)\s*$", l)
            if m:
                opts.append(int(m.group(2)))
            else:
                in_tab = False
    if eff:
        off = [e.lower() in ("disabled", "사용 안 함") for e in eff]
        if all(off):
            return V(code, GOOD, "모든 어댑터에서 NetBIOS over TCP/IP 비활성화", b.block_id)
        return V(code, BAD, f"NetBIOS over TCP/IP 가 활성화된 어댑터 존재({off.count(False)}개)", b.block_id)
    if opts:
        if all(o == 2 for o in opts):
            return V(code, GOOD, "모든 어댑터의 NetbiosOptions = 2(NetBIOS 사용 안 함)", b.block_id)
        return V(code, BAD, f"NetbiosOptions 가 2(사용 안 함)가 아닌 어댑터 존재: {sorted(set(opts))}", b.block_id)
    return interview(code, "NetBIOS 바인딩 상태를 증거에서 확인하지 못함", b.block_id)


@rule("W-26")
def w26(R, code):
    b = R.ev(code)
    if svc(b, "w3svc") is False:
        return V(code, GOOD, "IIS 를 사용하지 않아 RDS(MSADC) 해당 없음", b.block_id)
    mv = _win_major(R)
    if mv is not None and mv >= (6, 0):
        return V(code, GOOD, f"Windows 2008 이상 버전을 사용(OS {getattr(R, 'build', '')}): RDS(MSADC) 해당 없음", b.block_id)
    return interview(code, "RDS(Remote Data Services) 제거 여부를 증거에서 확인하지 못함", b.block_id)


@rule("W-28")
def w28(R, code):
    b = R.ev(code)
    s = _rdp_enabled(b)
    if s is False:
        return V(code, GOOD, "원격 데스크톱(터미널) 서비스를 사용하지 않음", b.block_id)
    lvl = regval(b, "MinEncryptionLevel")
    if lvl is None:
        return interview(code, "원격 데스크톱 서비스 사용 중: MinEncryptionLevel 값을 증거에서 확인하지 못함", b.block_id)
    if isinstance(lvl, int) and lvl >= 2:
        return V(code, GOOD, f"원격 데스크톱 암호화 수준 MinEncryptionLevel = {lvl}(클라이언트 호환 이상)", b.block_id)
    return V(code, BAD, f"원격 데스크톱 암호화 수준 MinEncryptionLevel = {lvl}(낮음)", b.block_id)


@rule("W-35")
def w35(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"등록된 ODBC 데이터 소스가 없", t):
        return V(code, GOOD, "등록된 ODBC 시스템 데이터 소스가 없음", b.block_id)
    data = [l for l in ev_lines(b) if l.strip() and not re.search(r"ODBC\s*리스트|ODBC List|^[-=\s]+$|ODBC Data Sources", l, re.I) and not _NOT_FOUND.search(l)]
    if any(re.search(r"ODBC\s*리스트|ODBC List", l, re.I) for l in ev_lines(b)) and not data:
        return V(code, GOOD, "등록된 ODBC 시스템 데이터 소스가 없음(32/64비트 목록이 비어 있음)", b.block_id)
    return interview(code, "등록된 ODBC 데이터 소스가 있음: 현재 사용 중인 데이터 소스인지 확인 필요", b.block_id)


@rule("W-36")
def w36(R, code):
    b = R.ev(code)
    s = _rdp_enabled(b)
    v = regval(b, "MaxIdleTime")
    t = text_of(b)
    if s is False:
        return V(code, NA, "원격 데스크톱 서비스를 사용하지 않아 점검 대상이 아님", b.block_id)
    if v is None:
        if re.search(r"IdleTime 설정이 되어 있지 않|MaxIdleTime.*(not set|없)", t, re.I):
            return V(code, BAD, "원격 데스크톱 사용 중이며 세션 유휴 시간 제한(MaxIdleTime)이 설정되지 않음", b.block_id)
        return interview(code, "원격 데스크톱 사용 중: 세션 유휴 시간(MaxIdleTime) 설정을 증거에서 확인하지 못함", b.block_id)
    if isinstance(v, int) and 0 < v <= 1800000:
        return V(code, GOOD, f"원격 세션 유휴 시간 제한 {v // 60000}분(30분 이하)", b.block_id)
    return V(code, BAD, f"원격 세션 유휴 시간 제한 MaxIdleTime = {v}(30분 이하 필요)", b.block_id)


@rule("W-41")
def w41(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"서비스가 시작되지 않았|service has not been started|0x80070426", t, re.I):
        return V(code, BAD, "Windows Time 서비스가 구동 중이지 않아 시각 동기화가 설정되어 있지 않음", b.block_id)
    st = sc_state(b, "w32time")
    ty = re.search(r"(?:^|\n)\s*Type:\s*(\S+)", t)
    ntp = re.search(r"(?:^|\n)\s*NtpServer:\s*(\S+)", t)
    kind = ty.group(1) if ty else (str(regval(b, "Type")) if regval(b, "Type") is not None else None)
    srv = ntp.group(1) if ntp else (str(regval(b, "NtpServer")) if regval(b, "NtpServer") is not None else None)
    if st in ("STOPPED", "MISSING"):
        return V(code, BAD, "Windows Time 서비스가 구동 중이지 않아 시각 동기화가 설정되어 있지 않음", b.block_id)
    if kind:
        k = kind.upper()
        if k == "NOSYNC":
            return V(code, BAD, "시각 동기화 유형(Type)이 NoSync 로 동기화하지 않음", b.block_id)
        if k in ("NTP", "ALLSYNC") and srv and srv.strip():
            return V(code, GOOD, f"NTP 서버({srv.split(',')[0]})와 시각 동기화 설정됨(Type: {kind})" + ("" if st else ""), b.block_id)
        if k == "NT5DS":
            return V(code, GOOD, "도메인 계층(NT5DS)으로 시각 동기화 설정됨", b.block_id)
    m = re.search(r"(?:Source|원본)\s*:\s*(.+)", t)
    if m:
        src = m.group(1).strip()
        if re.search(r"Local CMOS Clock|Free-running|로컬 CMOS", src, re.I):
            return V(code, BAD, f"시각 동기화 소스가 로컬 시계({src})로 NTP 서버와 동기화되지 않음", b.block_id)
        return V(code, GOOD, f"시각 동기화 소스: {src}", b.block_id)
    return interview(code, "시각 동기화 상태를 증거에서 확인하지 못함", b.block_id)


@rule("W-42")
def w42(R, code):
    b = R.ev(code)
    t = text_of(b)
    rg = [int(x, 16) for x in re.findall(r"RestrictGuestAccess\s+REG_DWORD\s+(0x[0-9a-f]+)", t, re.I)]
    ms = [(int(x) if x.isdigit() else int(x, 16)) for x in re.findall(r"MaxSize\s+(?:REG_DWORD\s+)?(0x[0-9a-f]+|\d+)", t, re.I)]
    ms += [int(x) for x in re.findall(r"REG_DWORD\s*\t\s*MaxSize\s*\t\s*(\d+)", t, re.I)]
    ret = [int(x, 16) if x.lower().startswith("0x") else int(x) for x in re.findall(r"Retention\s+(?:REG_DWORD\s+)?(0x[0-9a-f]+|\d+)", t, re.I)]
    ret += [int(x) for x in re.findall(r"REG_DWORD\s*\t\s*Retention\s*\t\s*(\d+)", t, re.I)]
    sp = policy(b, "SeSecurityPrivilege") or ""
    bad = []
    if rg and any(v != 1 for v in rg):
        bad.append("이벤트 로그 Guest 접근 제한(RestrictGuestAccess)이 1이 아님")
    if any(x in sp for x in ("S-1-1-0", "S-1-5-32-545")):
        bad.append("감사/보안 로그 관리 권한에 Everyone 또는 Users 그룹 존재")
    if ms and any(v < 10240 * 1024 for v in ms):
        bad.append(f"로그 최대 크기가 10,240KB 미만({min(ms) // 1024}KB)")
    # 가이드: 최대 로그 크기 10,240KB 이상 + '90일 이후 이벤트 덮어씀'(Retention = 7,776,000초). 필요 시 덮어쓰기(0)나 90일 미만은 취약
    if ret and any(0 < r < 7776000 for r in ret):
        bad.append("이벤트 보관 기간이 90일 미만으로 설정됨(Retention)")
    if ret and any(r == 0 for r in ret):
        bad.append("90일 이후 덮어쓰기로 설정되지 않음(Retention=0, 필요 시 덮어쓰기)")
    if bad:
        return V(code, BAD, "이벤트 로그 관리 미흡: " + "; ".join(bad), b.block_id)
    if not ms and not rg:
        return interview(code, "이벤트 로그 접근 제한/최대 크기 설정을 증거에서 확인하지 못함", b.block_id)
    if ms and not ret:
        return interview(code, f"이벤트 로그 최대 크기 {min(ms) // 1024}KB(10,240KB 이상)이나 90일 이후 덮어쓰기(Retention) 설정을 증거에서 확인하지 못함", b.block_id)
    if ret and any(r == 0xFFFFFFFF for r in ret):
        return interview(code, "이벤트를 덮어쓰지 않도록 설정됨(Retention=덮어쓰지 않음): 가이드의 '90일 이후 덮어씀'과 달라 확인 필요", b.block_id)
    missing = [n for n, v in (("Guest 접근 제한", rg), ("최대 크기", ms)) if not v]
    note = f" (증거에 없어 확인하지 못한 항목: {', '.join(missing)})" if missing else ""
    return V(code, GOOD, (f"이벤트 로그 최대 크기 {min(ms) // 1024}KB 이상" if ms else "이벤트 로그 접근 제한 설정")
             + (", 접근 제한 설정" if rg and ms else "") + (f", 90일 이상 보관 후 덮어쓰기(Retention {min(ret) // 86400}일)" if ret else "") + note, b.block_id)


@rule("W-44")
def w44(R, code):
    b = R.ev(code)
    st = sc_state(b, "RemoteRegistry")
    s = svc(b, "remote registry")
    start = regval(b, "Start")
    note = " (시작 유형이 자동(2)이라 재부팅 후 구동될 수 있음)" if start == 2 else ""
    if st == "STOPPED" or s is False:
        return V(code, GOOD, "Remote Registry Service 가 중지되어 있음" + note, b.block_id)
    if st == "RUNNING" or s:
        return V(code, BAD, "Remote Registry Service 가 구동 중임", b.block_id)
    if st == "MISSING":
        return V(code, GOOD, "Remote Registry Service 가 설치되어 있지 않음", b.block_id)
    return interview(code, "Remote Registry Service 상태를 증거에서 확인하지 못함", b.block_id)


_AV = re.compile(r"(v3|ahnlab|asd\.exe|alyac|estsoft|symantec|norton|sep\b|trend|ntrtscan|pccntmon|eset|ekrn|kaspersky|avp\b|mcafee|mfe|bitdefender|"
                 r"windows defender|msmpeng|sentinel|crowdstrike|cylance|sophos|avast|avg|f-secure|carbon black|cb\.exe|malwarebytes)", re.I)


def _av_found(b):
    out = set()
    for l in ev_lines(b):
        s = l.strip()
        if s.startswith(("#", "-", "[", "=")):
            continue
        m = _AV.search(s)
        if m:
            out.add(m.group(1).lower())
    return sorted(out)


@rule("W-39")
def w39(R, code):
    b = R.ev(code)
    found = _av_found(b)
    if found:
        return interview(code, f"백신 프로그램 확인({', '.join(found[:4])}): 최신 엔진 업데이트 적용 여부는 확인 필요", b.block_id)
    return interview(code, "백신 업데이트 일자는 수동 점검 필요(결과에 백신 프로그램이 확인되지 않음)", b.block_id)


@rule("W-45")
def w45(R, code):
    b = R.ev(code)
    found = _av_found(b)
    if found:
        return V(code, GOOD, f"백신 프로그램이 설치/구동 중: {', '.join(found[:4])}", b.block_id)
    return interview(code, "프로세스/서비스 목록에서 알려진 백신 프로그램이 확인되지 않음: 설치 여부 확인 필요", b.block_id)


@rule("W-54")
def w54(R, code):
    b = R.ev(code)
    rv = regvals(b)
    tcpip = bool(re.search(r"Services\\Tcpip\\Parameters", text_of(b), re.I)) and bool(rv)
    if not rv:
        return interview(code, "DoS 방어 레지스트리 점검 결과를 증거에서 확인하지 못함", b.block_id)
    bad, unk = [], []
    syn = rv.get("synattackprotect")
    if syn and syn[0] < 1:
        bad.append(f"SynAttackProtect={syn[0]}")
    dg = rv.get("enabledeadgwdetect")
    if dg and dg[0] != 0:
        bad.append(f"EnableDeadGWDetect={dg[0]}")
    elif not dg:
        (bad if tcpip else unk).append("EnableDeadGWDetect(미설정, 기본값 취약)")
    ka = rv.get("keepalivetime")
    if ka and ka[0] != 300000:
        bad.append(f"KeepAliveTime={ka[0]}")
    elif not ka:
        (bad if tcpip else unk).append("KeepAliveTime(미설정, 기본값 취약)")
    nn = rv.get("nonamereleaseondemand")
    if nn and nn[0] != 1:
        bad.append(f"NoNameReleaseOnDemand={nn[0]}")
    elif not nn:
        unk.append("NoNameReleaseOnDemand(증거에 없음)")
    if bad:
        return V(code, BAD, f"DoS 방어 레지스트리 미설정/미흡: {', '.join(bad)}", b.block_id)
    if unk:
        return interview(code, f"DoS 방어 레지스트리 일부를 증거에서 확인하지 못함: {', '.join(unk)}", b.block_id)
    return V(code, GOOD, "DoS 방어 레지스트리 4개가 모두 설정됨", b.block_id)


@rule("W-61")
def w61(R, code):
    b = R.ev(code)
    t = text_of(b)
    fixed = re.findall(r"^\s*([A-Z]:\\)\s*-\s*Fixed Drive.*?File System Name\s*:\s*(\S+)", t, re.S | re.M)
    if not fixed:
        fs = re.findall(r"File System Name\s*:\s*(\S+)", t)
        fixed = [("?", f) for f in fs if f.upper() not in ("CDFS", "UDF")]
    if fixed:
        bad = [d for d, f in fixed if not f.upper().startswith(("NTFS", "REFS"))]
        if bad:
            return V(code, BAD, f"NTFS 가 아닌 파일 시스템 사용: {', '.join(bad)}", b.block_id)
        return V(code, GOOD, "모든 고정 드라이브가 NTFS 파일 시스템을 사용함", b.block_id)
    if re.search(r"(?:OI|CI|IO|ID)\)\s*[A-Z]|:\([A-Z]{1,2}\)", t) and re.search(r"BUILTIN\\|NT AUTHORITY\\", t):
        return V(code, GOOD, "시스템 드라이브에 NTFS 접근 권한(ACL)이 설정되어 있어 NTFS 파일 시스템을 사용함", b.block_id)
    return interview(code, "파일 시스템 종류를 증거에서 확인하지 못함", b.block_id)


@rule("W-63")
def w63(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"Standalone environment|WORKGROUP|Kerberos check is skipped|도메인 컨트롤러가 아니", t, re.I):
        return V(code, NA, "도메인 컨트롤러/도메인 가입 환경이 아니어서(Kerberos 정책 없음) 점검 대상이 아님", b.block_id)
    m = re.search(r"MaxClockSkew\D+(\d+)", t, re.I)
    if m:
        n = int(m.group(1))
        return V(code, GOOD if n <= 5 else BAD, f"컴퓨터 시계 동기화 최대 허용 오차 {n}분", b.block_id)
    return interview(code, "Kerberos 시계 동기화 허용 오차(MaxClockSkew)를 증거에서 확인하지 못함", b.block_id)


def _net_share_names(b):
    """net share 출력(영어/한글) 표의 공유 이름들. 표를 못 찾으면 None."""
    names, on = [], False
    for l in ev_lines(b):
        if re.match(r"^\s*(공유 이름|Share name)\s", l):
            on = True
            continue
        if on:
            if re.match(r"^\s*(명령을 잘|The command)", l):
                break
            m = re.match(r"^\s*(\S+)", l)
            if m and not re.fullmatch(r"-+", m.group(1)):
                names.append(m.group(1))
    return names if on else None


@rule("W-16")
def w16(R, code):
    b = R.ev(code)
    t = text_of(b)
    if re.search(r"Share directory is not found|공유 디렉터리가 (없|존재하지)", t, re.I):
        return V(code, GOOD, "일반 공유 디렉터리가 없음", b.block_id)
    if re.search(r"LanmanServer is (STOPPED|not running)", t, re.I):
        return V(code, GOOD, "Server 서비스가 중지되어 공유 디렉터리를 사용하지 않음", b.block_id)
    names = _net_share_names(b)
    general = [n for n in (names or []) if not n.endswith("$")]
    if names is not None and not general:
        return V(code, GOOD, f"일반 공유 디렉터리가 없음(기본 관리 공유만 존재: {', '.join(names[:4])})", b.block_id)
    if re.search(r"\bEveryone\b", t, re.I):
        return V(code, BAD, "일반 공유 디렉터리의 접근 권한에 Everyone 권한이 있음", b.block_id)
    if general:
        return interview(code, f"일반 공유 디렉터리 존재({', '.join(general[:4])}): 접근 권한(Everyone 여부)을 증거에서 확인하지 못함", b.block_id)
    return interview(code, "일반 공유 디렉터리 존재 여부를 증거에서 확인하지 못함", b.block_id)
