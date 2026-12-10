"""Linux KISA(U-01~U-67) 판정 룰. 증거는 R.ev(KISA 코드)로 받으며 입력 파일의 형식에 의존하지 않는다.

기준값은 KISA 2026 상세가이드의 판단 기준을 따른다(사용자가 정한 예외는 해당 룰에 주석으로 표시).
"""
import re

from .base import (BAD, GOOD, NA, NEG, RULES, Verdict, V, _login_shell, active, bits, entries,
                   ev_lines, interview, parse_ls, rule, text_of)


@rule("MANUAL:log-review")
def manual_log_review(R, code):
    return interview(code, "로그 정기 검토/보고 절차는 담당자 인터뷰 및 증적 확인 필요(파일 증거로는 판정 불가)")


@rule("U-03")
def u03(R, code):
    b = R.ev("U-03")
    if not b:
        return None
    text = "\n".join(active(ev_lines(b)))
    denies = [int(x) for x in re.findall(r"pam_(?:faillock|tally2?)\.so[^\n]*?\bdeny=(\d+)", text)]
    denies += [int(x) for x in re.findall(r"^deny\s*=\s*(\d+)", text, re.M)]
    if denies and 1 <= min(denies) <= 10:
        return V(code, GOOD, f"계정 잠금 임계값 {min(denies)}회")
    return V(code, BAD, "계정 잠금 임계값(pam_faillock/pam_tally2 deny) 미설정" if not denies
             else f"계정 잠금 임계값 {min(denies)}회(10회 이하 필요)")


@rule("U-07")
def u07(R, code):
    return interview(code, "계정별 최근 로그인/비밀번호 변경 이력의 업무 적정성은 담당자 확인 필요")


@rule("U-08")
def u08(R, code):
    b = R.ev("U-08")
    if not b:
        return None
    members = set()
    for l in ev_lines(b):
        m = re.match(r"^(\w[\w.-]*):[^:]*:\d+:(.*)$", l.strip())
        if m:
            members |= {x for x in m.group(2).split(",") if x}
    if members <= {"root"}:
        return V(code, GOOD, "관리자 그룹(root, GID 0)에 root 외 구성원 없음(wheel 등 다른 관리자 그룹은 증거에 없음)")
    return interview(code, "관리자 그룹 구성원 적정성 확인 필요: " + ", ".join(sorted(members - {"root"})))


@rule("U-14")
def u14(R, code):
    b = R.ev("U-14")
    if not b:
        return None
    paths = [l.strip() for l in ev_lines(b) if "/" in l and ":" in l or l.strip().startswith(".")]
    for p in paths:
        items = p.split(":")
        if p.startswith(":") or "::" in p or "." in items[:-1] or p.endswith(":") and False:
            return V(code, BAD, f"PATH에 '.' 또는 '::' 포함: {p}")
    if not paths:
        return interview(code, "PATH 값을 확인하지 못함")
    return V(code, GOOD, f"PATH에 '.'/'::' 없음: {paths[0]}")


@rule("U-24")
def u24(R, code):
    b = R.ev("U-24")
    if not b:
        return None
    bad, n = [], 0
    for l in ev_lines(b):
        e = parse_ls(l)
        if e and e["mode"][0] == "-":
            n += 1
            home = e["path"].rsplit("/", 1)[0]
            user = home.rstrip("/").split("/")[-1]
            if e["mode"][5] == "w" or e["mode"][8] == "w" or e["owner"] not in ("root", user):
                bad.append(e["path"])
    if bad:
        return V(code, BAD, "환경파일 소유자/쓰기 권한 기준 미충족: " + ", ".join(bad[:5]))
    if n == 0:
        return interview(code, "환경변수 파일 목록을 확인하지 못함")
    return V(code, GOOD, f"환경변수 파일 {n}개의 소유자 및 쓰기 권한 적정")


@rule("U-27")
def u27(R, code):
    b = R.ev("U-27")
    if not b:
        return None
    if svc_state(b, r"rlogin|rshd?\b|rexec", (512, 513, 514)) == "off":
        return V(code, GOOD, "r 계열 서비스 미사용(.rhosts/hosts.equiv 영향 없음)")
    return interview(code, "r 계열 서비스 활성 여부 또는 hosts.equiv/.rhosts 설정 확인 필요")


@rule("U-33")
def u33(R, code):
    return interview(code, "숨겨진 파일/디렉터리 목록(상위 10개)의 불필요 여부 확인 필요")


@rule("U-35")
def u35(R, code):
    b = R.ev("U-35")
    if not b:
        return None
    if svc_state(b, _FTP_RE, (21,)) == "off":
        return V(code, GOOD, "FTP 서비스 미사용(익명 접근 해당 없음)")
    return interview(code, "FTP 서비스 활성: 익명 접속 설정 확인 필요")


@rule("U-39")
def u39(R, code):
    b = R.ev("U-39")
    if not b:
        return None
    if svc_state(b, r"nfsd|rpc\.mountd|nfs-server|rpc\.statd", (2049,)) == "off":
        return V(code, GOOD, "NFS 서버/클라이언트 데몬 비활성")
    return interview(code, "NFS 관련 데몬 활성: 업무상 필요 여부 확인")


@rule("U-41")
def u41(R, code):
    b = R.ev("U-41")
    if b and svc_state(b, r"automount|autofs", ()) == "off":
        return V(code, GOOD, "automountd 미구동")
    return interview(code, "automountd 활성: 필요 여부 확인")


_RPC = re.compile(r"(?<![A-Za-z])(?:rpc\.(?:statd|mountd|nfsd|rquotad|rusersd|rwalld|sprayd|cmsd|ttdbserverd|walld|ypupdated)|rusersd|rwalld|sprayd|cmsd|ttdbserverd|ypserv|ypbind|rexd|walld|rstatd)(?![A-Za-z])", re.I)


@rule("U-42")
def u42(R, code):
    b = R.ev("U-42")
    if not b:
        return None
    hit = [l for l in ev_lines(b) if _RPC.search(l) and not re.search(r"참고\s*\(?불필요|^\s*\S?\s*참고", l)]
    if hit:
        return V(code, BAD, "불필요한 RPC 서비스 동작: " + "; ".join(l.strip()[:60] for l in hit[:3]))
    return V(code, GOOD, "불필요한 RPC 서비스 미동작")


@rule("U-45")
def u45(R, code):
    on = _smtp_on(R)
    if on is None:
        return None
    if not on:
        return V(code, GOOD, "SMTP 서비스 미사용")
    return interview(code, "SMTP 서비스 사용 중: 메일 서비스 버전의 최신 여부 확인 필요")


@rule("U-46")
def u46(R, code):
    on = _smtp_on(R)
    b = R.ev("U-46")
    if on is None or not b:
        return None
    if not on:
        return V(code, GOOD, "SMTP 서비스 미사용")
    for l in ev_lines(b):
        e = parse_ls(l)
        if e and "postsuper" in e["path"]:
            if e["mode"][9] == "x":
                return V(code, BAD, "postsuper 실행 파일에 others 실행 권한 존재")
            return V(code, GOOD, "postsuper others 실행 권한 없음")
    return interview(code, "SMTP 활성: queue 처리 권한 확인 필요")


@rule("U-47")
def u47(R, code):
    on = _smtp_on(R)
    if on is None:
        return None
    if not on:
        return V(code, GOOD, "SMTP 서비스 미사용")
    return interview(code, "SMTP 사용 중: 릴레이 제한 설정 확인 필요")


@rule("U-48")
def u48(R, code):
    on = _smtp_on(R)
    b = R.ev("U-48")
    if on is None or not b:
        return None
    if not on:
        return V(code, GOOD, "SMTP 서비스 미사용")
    t = " ".join(ev_lines(b))
    if re.search(r"disable_vrfy_command\s*=\s*yes", t, re.I):
        return V(code, GOOD, "postfix disable_vrfy_command = yes")
    if re.search(r"disable_vrfy_command\s*=\s*no", t, re.I):
        return V(code, BAD, "postfix disable_vrfy_command = no(VRFY 허용)")
    return interview(code, "expn/vrfy 설정을 판별하지 못함")


def _dns_off(R):
    b = R.ev("U-49")
    return bool(b) and svc_state(b, r"\bnamed\b|bind9|unbound", (53,)) == "off"


@rule("U-49", "U-50", "U-51")
def u_dns(R, code):
    if R.ev(code) is None:
        return None
    if _dns_off(R):
        return V(code, GOOD, "DNS 서비스 미사용")
    return interview(code, "DNS 서비스 사용 중: 설정(패치/Zone Transfer/동적 업데이트) 확인 필요")


@rule("U-52")
def u52(R, code):
    b = R.ev("U-52")
    if not b:
        return None
    st = svc_state(b, r"telnetd?\b|in\.telnetd|telnet\.socket", (23,))
    if st == "off":
        return V(code, GOOD, "Telnet 서비스 비활성(SSH 사용)")
    if st == "on":
        return V(code, BAD, "Telnet 서비스 활성")
    return interview(code, "Telnet 서비스 구동 여부를 판단할 증거가 없음")


def _ftp_off(R):
    """FTP 관련 블록 중 하나라도 FTP 데몬이 구동 중이지 않다는 증거를 보이면 FTP 미사용."""
    return any(svc_state(R.ev(c), _FTP_RE, (21,)) == "off" for c in ("U-35", "U-54", "U-53", "FTP-FILE", "U-57")
               if R.ev(c) is not None)


@rule("U-53", "U-54", "U-56", "U-57")
def u_ftp(R, code):
    if R.ev(code) is None:
        return None
    if _ftp_off(R):
        return V(code, GOOD, "FTP 서비스 미사용")
    if code == "U-54":
        return V(code, BAD, "암호화되지 않은 FTP 서비스 활성")
    return interview(code, "FTP 서비스 활성: 설정 확인 필요")


@rule("U-55")
def u55(R, code):
    b = R.ev("U-55")
    if not b:
        return None
    ftp = [l.strip() for l in ev_lines(b) if l.strip().startswith("ftp:")]
    if not ftp:
        return V(code, GOOD, "ftp 계정이 없거나 쉘 미부여")
    sh = ftp[0].split(":")[-1]
    if sh in ("/sbin/nologin", "/bin/false", "/usr/sbin/nologin"):
        return V(code, GOOD, f"ftp 계정 쉘 제한({sh})")
    return V(code, BAD, f"ftp 계정에 로그인 쉘({sh}) 부여")


def _snmp_off(R, code):
    b = R.ev(code)
    return bool(b) and svc_state(b, r"snmpd", (161,)) == "off"


@rule("U-58", "U-59", "U-60", "U-61")
def u_snmp(R, code):
    if R.ev(code) is None:
        return None
    if _snmp_off(R, code):
        return V(code, GOOD, "SNMP 서비스 미사용")
    t = " ".join(ev_lines(R.ev(code)))
    if code == "U-60" and _default_community(t):
        return V(code, BAD, "SNMP Community String이 기본값(public/private)")
    return interview(code, "SNMP 서비스 사용 중: 버전/Community/접근통제 설정 확인 필요")


@rule("U-64")
def u64(R, code):
    return interview(code, "패치 적용 정책/주기는 담당자 확인 필요(OS 버전 정보만 있음)")


def _u65_servers(R, code):
    b = R.ev("U-65")
    if not b:
        return None
    lines = active(ev_lines(b))
    srv = [l for l in lines if re.match(r"(server|pool)\s+\S+", l)]
    if srv:
        return V(code, GOOD, f"NTP/chrony 서버 설정: {srv[0]}")
    text = "\n".join(ev_lines(b))
    if re.search(r"ntp\.conf[^\n]*No such file", text) and re.search(r"chrony\.conf[^\n]*No such file", text):
        # ntp/chrony 설정이 모두 없으면 systemd-timesyncd(Ubuntu 기본) 등 다른 방식일 수 있다
        return interview(code, "ntp/chrony 설정 파일 없음: systemd-timesyncd 등 다른 시각 동기화 방식 사용 여부 확인 필요")
    return V(code, BAD, "NTP 서버 동기화 설정 미확인")


@rule("U-66")
def u66(R, code):
    b = R.ev("U-66")
    if not b:
        return None
    lines = active(ev_lines(b))
    auth = [l for l in lines if re.search(r"auth(?:priv)?\.\S+\s+\S", l) and not re.search(r"authpriv\.none", l.split()[0] if l.split() else "")]
    auth = [l for l in auth if re.match(r"^[^\s]*auth(priv)?\.(\*|info|notice|debug|warn)", l) or re.match(r"^auth(priv)?\.", l)]
    if auth:
        return V(code, GOOD, f"syslog 인증 로그 설정: {auth[0]}")
    if any(re.search(r"IncludeConfig|^include\(", l, re.I) for l in lines):
        # Ubuntu는 인증 로그 규칙이 /etc/rsyslog.d/* 에 있을 수 있다
        return interview(code, "rsyslog.d 포함 설정(IncludeConfig)이 있으나 해당 파일 내용은 증거에 없음: 인증(auth/authpriv) 로그 설정 확인 필요")
    return V(code, BAD, "syslog에 auth/authpriv(su 로그) 기록 설정 없음")


# 아래 룰들은 R.ev(<KISA 코드>)로 증거를 받아 '텍스트에서 값을 찾는' 방식으로 판정한다. 증거가 없거나 모호하면 인터뷰로 남긴다.


@rule("U-01")
def u01(R, code):
    b = R.ev("U-01")
    if not b:
        return None
    lines = ev_lines(b)
    act = active(lines)
    text = "\n".join(lines)
    telnet_on = svc_state(b, r"telnetd?\b|in\.telnetd|telnet\.socket", (23,)) == "on"
    port22 = False
    u52 = R.ev("U-52")
    if u52 is not None:
        port22 = bool(re.search(r":22\s+\S+\s+LISTEN", text_of(u52)))
    val = None
    for l in act:
        m = re.match(r"PermitRootLogin\s+(\S+)", l, re.I)
        if m:
            val = m.group(1).lower()
    explicit = val is not None
    default = None
    if not explicit:
        for l in lines:
            m = re.match(r"#\s*PermitRootLogin\s+(\S+)\s*$", l.strip(), re.I)
            if m:
                default = m.group(1).lower()
                break
    cfg_seen = explicit or default is not None or any("PermitRootLogin" in l for l in lines)
    ssh_off = svc_state(b, r"sshd", (22,)) == "off" and not port22
    ssh_on = not ssh_off and (port22 or cfg_seen or bool(re.search(r"sshd\b.*(-D|/usr/sbin/sshd)", text)))
    probs, notes = [], []
    if telnet_on:
        pts = [l for l in act if "pts" in l and not NEG.search(l)]
        pam = [l for l in act if "pam_securetty.so" in l and not NEG.search(l)]
        if pts or not pam:
            probs.append("telnet 활성 상태에서 root 원격 접속 차단 설정(securetty/pam_securetty) 미흡")
        else:
            notes.append("telnet root 접속 차단(pam_securetty 적용)")
    if ssh_on:
        v = val if explicit else default
        src = "설정값" if explicit else "미설정, 배포 기본값"
        if v == "no":
            notes.append("SSH PermitRootLogin no")
        elif v in ("prohibit-password", "without-password", "forced-commands-only"):
            return interview(code, f"SSH PermitRootLogin {v}({src}): 비밀번호 접속은 차단되나 키 기반 root 접속 허용 여부 확인 필요"
                                   " (sshd_config.d 드롭인 설정은 수집되지 않았을 수 있음)", b.block_id)
        elif v is None:
            probs.append("SSH PermitRootLogin 미설정(기본값 yes로 간주)")
        else:
            probs.append(f"SSH PermitRootLogin {v}({src})")
    if probs:
        return V(code, BAD, "; ".join(probs), b.block_id)
    if not telnet_on and not ssh_on:
        return V(code, GOOD, "telnet/SSH 원격 접속 서비스 미사용", b.block_id)
    return V(code, GOOD, "; ".join(notes), b.block_id)


def _num(pat, text):
    vals = re.findall(pat, text, re.M | re.I)
    return int(vals[-1]) if vals else None


def u02_values(R):
    b = R.ev("U-02")
    if not b:
        return None
    lines = active(ev_lines(b))
    text = "\n".join(lines)
    full = text_of(b)
    mx = _num(r"^PASS_MAX_DAYS\s+(\d+)", text)
    mn = _num(r"^PASS_MIN_DAYS\s+(\d+)", text)
    ln = _num(r"^PASS_MIN_LEN\s+(\d+)", text)
    pq = _num(r"minlen\s*=\s*(\d+)", text)
    if pq is None and any("pam_pwquality.so" in l or "pam_cracklib.so" in l for l in lines):
        pq = _num(r"^#\s*minlen\s*=\s*(\d+)", full)      # 설정이 없으면 배포 기본값(주석으로 적힌 값)
    minlen = max([v for v in (ln, pq) if v is not None], default=None)
    # libpwquality: 음수 credit 만 '반드시 포함'을 뜻한다(양수는 길이 보너스일 뿐 요구 조건이 아님)
    credits = len(set(re.findall(r"\b([dulo]credit)\s*=\s*-\d+", text)))
    minclass = _num(r"minclass\s*=\s*(\d+)", text)
    cx = credits >= 3 or (minclass or 0) >= 3
    hist = None   # 증거에 비밀번호 이력 정보가 있을 때만 판정(증거에 없으면 판정에서 제외)
    if re.search(r"pwhistory|remember", full):
        rem = [int(x) for x in re.findall(r"remember\s*=\s*(\d+)", text)]
        hist = bool(rem) and max(rem) >= 4
    return mx, mn, minlen, cx, hist


@rule("U-02")
def u02(R, code):
    vals = u02_values(R)
    if vals is None:
        return None
    mx, mn, minlen, cx, hist = vals
    b = R.ev("U-02")
    probs = []
    if mx is None or mx > 90:
        probs.append(f"최대 사용기간 {mx if mx is not None else '미설정'}일(90일 이하 필요)")
    if mn is None or mn < 1:
        probs.append(f"최소 사용기간 {mn if mn is not None else '미설정'}일(1일 이상 필요)")
    if minlen is None or minlen < 8:
        probs.append(f"최소 길이 {str(minlen) + '자' if minlen is not None else '미설정'}(8자 이상 필요)")
    if not cx:
        probs.append("복잡도(영문 대소문자/숫자/특수문자 포함, credit 음수 설정) 미설정")
    if hist is False:
        probs.append("최근 비밀번호 기억(remember) 4회 미만 또는 미설정(4회 이상 필요)")
    if probs:
        return V(code, BAD, "; ".join(probs), b.block_id)
    extra = ", 기억 4회 이상" if hist else ""
    return V(code, GOOD, f"최대 {mx}일, 최소 {mn}일, 최소 길이 {minlen}자, 복잡도 설정{extra}", b.block_id)


def _u02_sub(aspect):
    def fn(R, code):
        vals = u02_values(R)
        if vals is None:
            return None
        mx, mn, minlen, cx, _h = vals
        sid = R.ev("U-02").block_id
        if aspect == "cx":
            return V(code, GOOD if cx else BAD, "복잡도(영문 대소문자/숫자/특수문자 포함) " + ("설정" if cx else "미설정"), sid)
        if aspect == "len":
            ok = minlen is not None and minlen >= 8
            return V(code, GOOD if ok else BAD, f"최소 길이 {str(minlen) + '자' if minlen is not None else '미설정'}" + ("" if ok else "(8자 이상 필요)"), sid)
        if aspect == "max":
            ok = mx is not None and mx <= 90
            return V(code, GOOD if ok else BAD, f"최대 사용기간 {mx if mx is not None else '미설정'}일" + ("" if ok else "(90일 이하 필요)"), sid)
        ok = mn is not None and mn >= 1
        return V(code, GOOD if ok else BAD, f"최소 사용기간 {mn if mn is not None else '미설정'}일" + ("" if ok else "(1일 이상 필요)"), sid)
    return fn


for _a in ("cx", "len", "max", "min"):
    RULES[f"U-02#{_a}"] = _u02_sub(_a)


@rule("U-04")
def u04(R, code):
    b = R.ev("U-04")
    if not b:
        return None
    t = text_of(b)
    if re.search(r"암호화\s*되어\s*있지\s*않|shadow.*(없|미사용)", t):
        return V(code, BAD, "shadow 패스워드를 사용하지 않음(패스워드가 암호화되어 저장되지 않음)", b.block_id)
    if re.search(r"암호화\s*되어\s*있", t) or re.search(r"shadow.*(사용|적용)", t):
        return V(code, GOOD, "shadow 패스워드 사용(/etc/passwd 패스워드 암호화)", b.block_id)
    return interview(code, "shadow 사용 여부를 판별하지 못함", b.block_id)


@rule("U-13")
def u13(R, code):
    b = R.ev("U-13")
    if not b:
        return None
    act = active(ev_lines(b))
    t = "\n".join(act)
    algo = None
    for pat in (r"^ENCRYPT_METHOD\s+(\S+)", r"암호화 방식은\s*([A-Za-z0-9_\-]+)",
                r"pam_unix\.so[^\n]*?\b(sha512|sha256|md5|bcrypt|yescrypt|blowfish)\b"):
        m = re.search(pat, t, re.M | re.I)
        if m:
            algo = m.group(1).upper()
            break
    if algo in ("SHA512", "SHA256", "SSHA512", "SSHA256", "YESCRYPT", "BCRYPT"):      # SSHA: AIX 솔트 SHA-2
        return V(code, GOOD, f"안전한 암호화 알고리즘({algo}) 사용", b.block_id)
    if algo:
        return V(code, BAD, f"취약한 암호화 알고리즘({algo}) 사용(SHA-2 이상 필요)", b.block_id)
    return interview(code, "암호화 알고리즘을 판별하지 못함", b.block_id)


def _dup_uid(R, code):
    b = R.ev(code)
    if not b:
        return None
    lines = ev_lines(b)
    if any(NEG.search(l) and "UID" in l for l in lines):
        return V(code, GOOD, "중복 UID 계정이 없음", b.block_id)
    ids = [l for l in lines if re.search(r"UID\s*=\s*\d+|^\s*\d+\s+\S+", l)]
    if not ids:
        return V(code, GOOD, "중복 UID 계정이 없음", b.block_id)
    return ids, b


@rule("U-05")
def u05(R, code):
    r = _dup_uid(R, code)
    if r is None or isinstance(r, Verdict):
        return r
    ids, b = r
    if any(re.search(r"UID\s*=\s*0\b", l) or re.match(r"^\s*0\s", l) for l in ids):
        return V(code, BAD, "root 이외의 계정에 UID 0이 부여됨", b.block_id)
    return V(code, GOOD, "root 이외 UID 0 계정 없음", b.block_id)


@rule("U-10")
def u10(R, code):
    r = _dup_uid(R, code)
    if r is None or isinstance(r, Verdict):
        return r
    ids, b = r
    return V(code, BAD, "동일한 UID를 사용하는 계정이 존재함: " + "; ".join(l.strip() for l in ids[:5]), b.block_id)


@rule("U-11")
def u11(R, code):
    b = R.ev("U-11")
    if not b:
        return None
    bad = []
    for l in ev_lines(b):
        if re.match(r"^o\s", l):
            break
        m = re.match(r"^([^:\s]+):[^:]*:(\d+):\d+:[^:]*:[^:]*:(\S+)$", l.strip())
        if m and m.group(1) != "root" and int(m.group(2)) < 1000 and _login_shell(m.group(3)):
            bad.append(f"{m.group(1)}({m.group(3)})")
    if bad:
        return V(code, BAD, "로그인 불필요 시스템 계정에 로그인 가능 쉘 부여: " + ", ".join(bad[:8]), b.block_id)
    return V(code, GOOD, "로그인 불필요 계정에 nologin/false 쉘 부여", b.block_id)


@rule("U-15")
def u15(R, code):
    b = R.ev("U-15")
    if not b:
        return None
    lines = ev_lines(b)
    # 제목 줄("소유자가 존재하지 않는 파일")이 아니라 '발견되지 않았습니다' 같은 결론 문구만 인정
    if any(re.search(r"발견되지\s*않|해당\s*(파일|항목)[이가]?\s*없", l) for l in lines) and not any(parse_ls(l) for l in lines):
        return V(code, GOOD, "소유자/그룹이 없는 파일·디렉터리 없음", b.block_id)
    orphan = [e for e in entries(b) if e["owner"].isdigit() or e["group"].isdigit()]
    arrow = [re.match(r"^(\S+)\s*=>\s*(\S+)", l.strip()) for l in lines]
    arrow = [(m.group(1), m.group(2)) for m in arrow if m]
    num = [(o, p) for o, p in arrow if o.isdigit()]
    named = [(o, p) for o, p in arrow if not o.isdigit()]
    if orphan or num:
        ex = [f"{e['owner']}:{e['group']} {e['path']}" for e in orphan[:3]] + [f"{o}=>{p}" for o, p in num[:3]]
        return V(code, BAD, "소유자 또는 그룹이 존재하지 않는 파일·디렉터리 존재: " + ", ".join(ex), b.block_id)
    if named:
        return interview(code, "소유자명이 표시된 항목만 탐지됨(" + ", ".join(sorted({o for o, _ in named})[:4])
                         + "): 실제 소유자 존재 여부 확인 필요(오탐 가능)", b.block_id)
    return V(code, GOOD, "소유자/그룹이 없는 파일·디렉터리 없음", b.block_id)


_FILES = {   # 코드: (경로 정규식, 허용 최대 권한, 허용 소유자)
    "U-16": (r"^/etc/passwd$", 0o644, {"root"}),
    "U-18": (r"^/etc/shadow$", 0o400, {"root"}),
    "U-19": (r"^/etc/hosts$", 0o644, {"root"}),
    "U-20": (r"^/etc/(xinetd\.conf|inetd\.conf)$|^/etc/xinetd\.d/", 0o600, {"root"}),
    "U-21": (r"^/etc/(r?syslog\.conf|syslog-ng\.conf)$", 0o640, {"root", "bin", "sys"}),
    "U-22": (r"^/etc/services$", 0o644, {"root", "bin", "sys"}),
    "U-29": (r"^/etc/hosts\.lpd$", 0o600, {"root"}),
}


def _file_rule(R, code):
    b = R.ev(code)
    if not b:
        return None
    pat, mx, owners = _FILES[code]
    found = [e for e in entries(b) if re.search(pat, e["path"]) and e["mode"][0] == "-"]
    if not found:
        return V(code, NA, "점검 대상 파일이 존재하지 않음", b.block_id)
    bad = [f"{e['path']}({oct(bits(e['mode']))[2:]}, {e['owner']})" for e in found
           if bits(e["mode"]) & ~mx or e["owner"] not in owners]
    lim = f"소유자 {'/'.join(sorted(owners))}, 권한 {oct(mx)[2:]} 이하"
    if bad:
        return V(code, BAD, f"{lim} 기준 미충족: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, f"{lim} 충족: " + ", ".join(f"{e['path']}({oct(bits(e['mode']))[2:]})" for e in found[:3]), b.block_id)


for _c in _FILES:
    RULES[_c] = _file_rule


@rule("U-12")
def u12(R, code):
    b = R.ev("U-12")
    if not b:
        return None
    text = "\n".join(active(ev_lines(b)))
    tm = [int(x) for x in re.findall(r"TMOUT\s*=\s*(\d+)", text)]
    al = [int(x) for x in re.findall(r"autologout\s*=\s*(\d+)", text)]
    if any(0 < t <= 600 for t in tm) or any(0 < a <= 10 for a in al):
        return V(code, GOOD, "세션 타임아웃 설정(" + ", ".join([f"TMOUT={t}" for t in tm[:1]] + [f"autologout={a}" for a in al[:1]]) + ")", b.block_id)
    cur = []
    if tm or al:
        cur = [f"TMOUT={t}" for t in tm[:1]] + [f"autologout={a}" for a in al[:1]]
    return V(code, BAD, "세션 종료 시간(TMOUT/autologout)이 600초(10분) 이하로 설정되지 않음" + (f" (현재 {', '.join(cur)})" if cur else ""), b.block_id)


@rule("U-06")
def u06(R, code):
    b = R.ev("U-06")
    if not b:
        return None
    lines = ev_lines(b)
    act = active(lines)
    if any(re.match(r"^auth\s+\S+\s+pam_wheel\.so", l) for l in act):     # 소제목/설명 줄이 아니라 실제 PAM 설정 줄만
        return V(code, GOOD, "pam_wheel 설정으로 su 사용 그룹 제한", b.block_id)
    su = [e for e in entries(b) if re.search(r"/su$", e["path"]) and "pam.d" not in e["path"] and e["mode"][0] == "-"]
    if su and all(e["mode"][9] == "-" for e in su):
        return V(code, GOOD, "su 명령 others 실행 권한 없음(그룹 제한)", b.block_id)
    return V(code, BAD, "pam_wheel 미설정(주석 처리 또는 없음) 및 su 명령 others 실행 가능", b.block_id)


@rule("U-23")
def u23(R, code):
    b = R.ev("U-23")
    if not b:
        return None
    sec_un = next((s for s in b.sections if re.search(r"불필요", s.title) and re.search(r"SUID|SGID", s.title, re.I)), None)
    if sec_un is not None:     # '불필요한 SUID/SGID 파일' 목록이 따로 있는 경우
        files = [l for l in sec_un.lines if l.strip() and not NEG.search(l)]
        if files:
            return V(code, BAD, "불필요한 SUID/SGID 설정 파일 존재: " + ", ".join(f.split()[-1] for f in files[:4]), b.block_id)
        return V(code, GOOD, "점검 대상 불필요 SUID/SGID 설정 파일 없음", b.block_id)
    n = b.flags if (b.flags or "").isdigit() else str(len([e for e in entries(b)]))
    return interview(code, f"SUID/SGID 파일 {n}개 탐지(증적은 상위 10개만 수록): 불필요 여부 확인 필요", b.block_id)


@rule("U-25")
def u25(R, code):
    b = R.ev("U-25")
    if not b:
        return None
    lines = ev_lines(b)
    if any(re.search(r"발견되지\s*않", l) for l in lines) and not any(re.match(r"^\s*[-dl][rwx-]{8}[rwxtT-]", l) for l in lines):
        return V(code, GOOD, "world writable 파일 없음", b.block_id)
    items = []
    for l in lines:
        m = re.match(r"^\s*([-dl][rwx-]{8}[rwxtT-])\.?\s*:\s*\S+\s*:\s*\S+\s*:\s*(\S+)", l)        # 'drwxrwxrwt : root : root : /tmp'
        if m:
            items.append((m.group(1), m.group(2)))
            continue
        e = parse_ls(l)
        if e and e["mode"][8] == "w":
            items.append((e["mode"], e["path"]))
    risky = [(m, p) for m, p in items if not (m[0] == "d" and m[9] in "tT")]    # sticky bit 디렉터리(/tmp 등)는 표준 설정
    if risky:
        return interview(code, "world writable 파일 존재(설정 사유 확인 필요): " + ", ".join(p for _, p in risky[:4]), b.block_id)
    if items:
        return V(code, GOOD, "world writable 항목은 sticky bit가 설정된 표준 디렉터리(" + ", ".join(p for _, p in items[:3]) + ")뿐", b.block_id)
    return interview(code, "world writable 점검 결과를 판별하지 못함", b.block_id)


@rule("U-26")
def u26(R, code):
    b = R.ev("U-26")
    if not b:
        return None
    lines = ev_lines(b)
    files = [e for e in entries(b) if e["mode"][0] == "-" and e["path"].startswith("/dev/")
             and not re.search(r"/dev/(mqueue|shm)(/|$)", e["path"])]
    if files:
        return V(code, BAD, "/dev에 존재하지 않는 device 파일(일반 파일) 방치: " + ", ".join(e["path"] for e in files[:4]), b.block_id)
    if any(re.search(r"발견되지\s*않", l) for l in lines):
        return V(code, GOOD, "/dev에 불필요한 일반 파일 없음", b.block_id)
    ent = entries(b)
    if ent and all(re.search(r"/dev/(mqueue|shm)(/|$)", e["path"]) for e in ent):     # 찾은 파일이 모두 기준상 예외 경로
        return V(code, GOOD, f"/dev 아래 일반 파일 {len(ent)}개는 모두 기준상 예외(/dev/shm, /dev/mqueue)", b.block_id)
    if any(re.search(r"\bfind\s+/dev\b", l) for l in lines) and not entries(b):      # find 를 실행했고 출력이 비어 있음
        return V(code, GOOD, "/dev에 불필요한 일반 파일 없음(find 결과 없음)", b.block_id)
    return interview(code, "/dev 점검 결과를 판별하지 못함", b.block_id)


def _input_restricts(lines):
    """iptables -L 출력에서 INPUT 체인이 접속을 제한하는지(기본 정책 DROP/REJECT, 또는 DROP/REJECT/특정 출발지 허용 규칙).
    FORWARD/OUTPUT 체인의 REJECT 는 접속 제한이 아니므로 보지 않는다."""
    chain = None
    for l in lines:
        m = re.match(r"^Chain\s+(\S+)\s+\(policy\s+(\w+)", l.strip())
        if m:
            chain = m.group(1)
            if chain == "INPUT" and m.group(2) in ("DROP", "REJECT"):
                return True
            continue
        if chain == "INPUT":
            m = re.match(r"^(\w+)\s+\S+\s+--\s+(\S+)\s+(\S+)", l.strip())
            if m and (m.group(1) in ("DROP", "REJECT") or (m.group(1) == "ACCEPT" and m.group(2) not in ("anywhere", "0.0.0.0/0"))):
                return True
    return False


@rule("U-28")
def u28(R, code):
    b = R.ev("U-28")
    if not b:
        return None
    lines = ev_lines(b)
    act = active(lines)
    deny_all = any(re.match(r"^ALL\s*:\s*ALL\b", l, re.I) for l in act)
    allow = [l for l in act if re.match(r"^[\w.\-*]+(\s*,\s*[\w.\-*]+)*\s*:\s*[\d./\w*-]+", l) and not re.match(r"^ALL\s*:\s*ALL\b", l, re.I)]
    if deny_all and allow:
        return V(code, GOOD, "TCP Wrapper: hosts.deny ALL:ALL 및 hosts.allow 허용 IP 설정", b.block_id)
    if _input_restricts(lines):
        return interview(code, "방화벽 INPUT 규칙 존재: 접근통제 적정성 확인 필요", b.block_id)
    return V(code, BAD, "TCP Wrapper 미설정(hosts.deny ALL:ALL 없음) 및 방화벽 제한 규칙 미확인", b.block_id)


@rule("U-30")
def u30(R, code):
    b = R.ev("U-30")
    if not b:
        return None
    lines = ev_lines(b)
    flat = " ".join(active(lines))
    std = re.compile(r"if \[ \$UID -gt 199 \].*?umask 002.*?else\s+umask 022\s+fi", re.S)   # RHEL 기본 패턴(일반 사용자 그룹 동일 시 002)
    has_std = bool(std.search(flat))
    rest = std.sub(" ", flat)
    vals = [int(v, 8) for v in re.findall(r"\bumask\s+(0?[0-7]{3})\b", rest)]
    weak = sorted({oct(v)[2:].zfill(3) for v in vals if (v & 0o022) != 0o022})
    if weak:
        return V(code, BAD, "022보다 느슨한 umask 설정 존재: " + ", ".join(weak), b.block_id)
    if has_std:
        return V(code, GOOD, "umask 022 적용(RHEL 기본: UID 200 초과·사용자 그룹 동일 시 002)", b.block_id)
    if vals:
        return V(code, GOOD, "umask 022 이상 설정", b.block_id)
    cur = next((int(l.strip(), 8) for l in lines if re.fullmatch(r"0?[0-7]{3,4}", l.strip())), None)
    if cur is not None:
        if (cur & 0o022) == 0o022:
            return V(code, GOOD, f"현재 로그인 계정 umask {cur:04o}(설정 파일 미지정, OS 기본값 적용)", b.block_id)
        return V(code, BAD, f"현재 로그인 계정 umask {cur:04o}(022보다 느슨함)", b.block_id)
    return interview(code, "umask 설정을 확인하지 못함", b.block_id)


def _homes(b):
    """(계정 -> 홈, 로그인 가능 여부) 목록. 두 가지 증거 형식을 모두 읽는다."""
    out = {}
    for l in ev_lines(b):
        m = re.match(r"^(\w[\w.-]*)\s+(/\S*)\s*$", l.strip())
        if m and not l.strip().startswith(("-", "total")):
            out[m.group(1)] = (m.group(2), True)       # 로그인 불가 계정을 뺀 목록
    return out


@rule("U-31")
def u31(R, code):
    b = R.ev("U-31")
    if not b:
        return None
    homes = {u: h for u, (h, login) in _homes(b).items() if login}
    by_path = {h: u for u, h in homes.items()}
    bad, seen = [], 0
    for e in entries(b):
        if e["mode"][0] == "d" and e["path"] in by_path:
            seen += 1
            u = by_path[e["path"]]
            if e["owner"] != u:
                bad.append(f"{u}({e['path']} 소유자 {e['owner']})")
            if e["mode"][8] == "w":
                bad.append(f"{u}({e['path']} others 쓰기)")
    if bad:
        return V(code, BAD, "홈 디렉터리 소유자 불일치 또는 others 쓰기 권한: " + ", ".join(bad[:6]), b.block_id)
    if not seen:
        return interview(code, "로그인 가능 계정의 홈 디렉터리 권한 정보를 확인하지 못함", b.block_id)
    return V(code, GOOD, f"홈 디렉터리 {seen}개 소유자 일치 및 others 쓰기 권한 없음", b.block_id)


@rule("U-32")
def u32(R, code):
    b = R.ev("U-32")
    if not b:
        return None
    lines = ev_lines(b)
    names = []
    for l in lines:
        m = re.match(r"^(\S+):[^:]*:\d+:\d+:[^:]*:(\S+):(\S*)$", l.strip())      # /etc/passwd 줄
        if m:
            names.append((m.group(1), m.group(2), m.group(3)))
    if not names:
        if any(re.search(r"발견되지\s*않", l) for l in lines):
            return V(code, GOOD, "홈 디렉터리가 없는 계정 없음", b.block_id)
        return interview(code, "홈 디렉터리 존재 여부를 판별하지 못함", b.block_id)
    # 정책(사용자 결정): 로그인 불가(nologin/false 등) 시스템 계정은 홈 디렉터리가 없어도 제외한다(가이드 원문보다 완화한 기준).
    # 쉘이 증거에 없는 형식은 U-31 증거의 '로그인 가능 계정' 목록으로 판별한다.
    login_set = None
    hb = R.ev("U-31")
    if hb is not None:
        login_set = {u for u, (_h, login) in _homes(hb).items() if login}

    def is_login(name, sh):
        if sh:
            return _login_shell(sh)
        return (name in login_set) if login_set is not None else None
    state = [(n, h, is_login(n, sh)) for n, h, sh in names]
    flagged = [(n, h) for n, h, st in state if st]
    unknown = [(n, h) for n, h, st in state if st is None]
    if flagged:
        return V(code, BAD, f"홈 디렉터리가 존재하지 않는 로그인 가능 계정 {len(flagged)}개: " + ", ".join(f"{n}({h})" for n, h in flagged[:5]), b.block_id)
    if unknown:
        return interview(code, "홈 디렉터리가 없는 계정의 로그인 가능 여부를 판별하지 못함: " + ", ".join(n for n, _ in unknown[:5]), b.block_id)
    return V(code, GOOD, f"홈 디렉터리가 없는 계정 {len(state)}개는 모두 로그인 불가 시스템 계정(제외 기준 적용)", b.block_id)


@rule("U-37")
def u37(R, code):
    b = R.ev("U-37")
    if not b:
        return None
    bad, n_cmd, n_file = [], 0, 0
    for e in entries(b):
        if e["mode"][0] != "-":
            continue
        base = e["path"].rsplit("/", 1)[-1]
        if e["path"].startswith("/usr/") or e["path"].startswith("/bin/") or e["path"].startswith("/sbin/"):
            if base in ("crontab", "at"):
                n_cmd += 1
                if e["mode"][9] in "xt":             # 일반 사용자(others) 실행 권한
                    bad.append(f"{e['path']} 일반 사용자 실행 가능({oct(bits(e['mode']))[2:]})")
            continue
        n_file += 1
        if e["owner"] != "root" or bits(e["mode"]) > 0o640:
            bad.append(f"{e['path']}({oct(bits(e['mode']))[2:]})")
    if bad:
        return V(code, BAD, "crontab/at 명령어는 일반 사용자 실행 권한 제거, 관련 파일은 소유자 root·권한 640 이하 필요: " + ", ".join(bad[:5]), b.block_id)
    return V(code, GOOD, f"crontab/at 명령어 {n_cmd}개와 관련 파일 {n_file}개 기준 충족", b.block_id)


@rule("U-65")
def u65(R, code):
    old = _u65_servers
    b = R.ev("U-65")
    if not b:
        return None
    text = text_of(b)
    if re.search(r"시각\s*동기화[가를]?\s*설정되어\s*있지\s*않", text):
        return V(code, BAD, "NTP/시각 동기화가 설정되어 있지 않음", b.block_id)
    return old(R, code)


@rule("U-67")
def u67(R, code):
    b = R.ev("U-67")
    if not b:
        return None
    bad, n = [], 0
    for e in entries(b):
        if e["mode"][0] != "-":
            continue
        n += 1
        if bits(e["mode"]) > 0o644 or e["owner"] != "root":
            bad.append(f"{e['path'].rsplit('/', 1)[-1]}({oct(bits(e['mode']))[2:]}, {e['owner']})")
    if bad:
        return V(code, BAD, "로그 파일 소유자 root·권한 644 이하 기준 미충족: " + ", ".join(bad[:5]), b.block_id)
    if n == 0:
        return interview(code, "로그 파일 목록을 확인하지 못함", b.block_id)
    return V(code, GOOD, f"로그 파일 {n}개 소유자 root, 권한 644 이하", b.block_id)


@rule("U-09")
def u09(R, code):
    b = R.ev("U-09")
    if not b:
        return None
    gids, lines = [], ev_lines(b)
    for l in lines:
        m = re.match(r"^(\S+)\s+(\d+)\s*$", l.strip()) or re.match(r"^([\w.-]+):[^:]*:(\d+):\s*$", l.strip())   # '이름 GID' 또는 /etc/group 형식
        if m:
            gids.append((m.group(1), int(m.group(2))))
    if not gids:     # 목록을 읽지 못했는데 '없음' 문구도 없으면 양호로 단정하지 않는다
        if any(re.search(r"발견되지\s*않|없음|없습니다", l) for l in lines):
            return V(code, GOOD, "구성원이 없는 그룹이 없음", b.block_id)
        return interview(code, "그룹별 구성원 목록만 있고 구성원이 없는 그룹(GID) 정보가 증거에 없음: 확인 필요", b.block_id)
    accounts = set()
    hb = R.ev("U-31")
    if hb is not None:
        accounts |= set(_homes(hb))
    primary = set()     # /etc/passwd 줄(이름:x:UID:GID:...)의 기본 GID: 계정이 쓰는 그룹이므로 구성원이 있는 그룹이다
    for l in lines:
        pm = re.match(r"^[\w.-]+:[^:]*:\d+:(\d+):", l.strip())
        if pm:
            primary.add(int(pm.group(1)))
        gm = re.match(r"^[\w.-]+:[^:]*:\d+:([\w.,-]+)\s*$", l.strip())    # /etc/group 의 구성원 목록에 나오는 이름은 실제 계정이다
        if gm:
            accounts |= {x for x in gm.group(1).split(",") if x}
    user_groups = list(dict.fromkeys(n for n, g in gids if 1000 <= g < 60000 and n not in accounts and g not in primary))
    if user_groups:
        return V(code, BAD, "구성원이 없는 일반 그룹 존재: " + ", ".join(user_groups[:8]), b.block_id)
    return V(code, GOOD, "구성원 없는 그룹은 시스템 기본 그룹/계정 개인 그룹뿐(일반 GID 없음)", b.block_id)


@rule("U-17")
def u17(R, code):
    b = R.ev("U-17")
    if not b:
        return None
    es = [e for e in entries(b) if e["mode"][0] != "l"]
    if not es:
        return interview(code, "시작 파일 권한 정보를 확인하지 못함", b.block_id)
    bad = [e["path"] for e in es if e["mode"][8] == "w" or e["owner"] != "root"]
    if bad:
        return V(code, BAD, "소유자 root가 아니거나 others 쓰기 권한이 있는 시작 파일: " + ", ".join(bad[:5]), b.block_id)
    return V(code, GOOD, f"시작 파일 {len(es)}개 소유자 root, others 쓰기 권한 없음", b.block_id)


@rule("U-40")
def u40(R, code):
    b = R.ev("U-40")
    if not b:
        return None
    text = text_of(b)
    if svc_state(b, r"nfsd|rpc\.mountd|nfs-server", (2049,)) == "off":
        return V(code, GOOD, "NFS 서비스 미사용", b.block_id)
    exports = [l.strip() for l in active(ev_lines(b)) if re.match(r"^/\S+\s+\S+", l.strip()) and parse_ls(l) is None]
    perm = [e for e in entries(b) if e["path"].endswith("/exports")]
    if any(re.search(r"(^|\s|\()\*(\s|\(|$)|everyone", l) for l in exports):
        return V(code, BAD, "/etc/exports에 전체 공유(*/everyone) 설정", b.block_id)
    if perm and bits(perm[0]["mode"]) > 0o644:
        return V(code, BAD, f"NFS 설정 파일 권한 {oct(bits(perm[0]['mode']))[2:]}(644 이하 필요)", b.block_id)
    if exports and perm:
        return V(code, GOOD, "NFS 공유 대상이 지정되어 있고 설정 파일 권한 644 이하", b.block_id)
    return interview(code, "NFS 활성: exports 접근통제 및 파일 권한 확인 필요", b.block_id)


def _smtp_on(R):
    b = R.ev("SMTP")
    if not b:
        return None
    for l in ev_lines(b):
        if OFF_RE.search(l):
            continue
        if re.search(r"(postfix|sendmail|exim)", l, re.I) and re.search(r"\d{1,2}:\d{2}|/usr/(lib|libexec|sbin)/|\bmaster\b", l):
            return True                       # 실행 중인 프로세스 줄
        if re.search(r":25\s+\S+\s+LISTEN", l):
            return True
    return False


@rule("U-62")
def u62(R, code):
    b = R.ev("U-62")
    if not b:
        return None

    def is_default(l):
        """OS 기본 issue 배너(\\S, Kernel \\r on \\m, OS 이름/버전만 있는 줄)는 경고 문구가 아니다."""
        rest = re.sub(r"\\[A-Za-z]", "", l)
        rest = re.sub(r"\b(Kernel|on|an|Linux|release|CentOS|Rocky|Red Hat|Enterprise|Ubuntu|Debian|LTS|GNU)\b|[\d.()]+", "", rest, flags=re.I)
        return not rest.strip()

    def real(lines):
        out = []
        for l in lines:
            s = l.strip()
            if not s or NEG.search(s) or "(취약)" in s or re.match(r"^[=\-#*]{5,}$", s) or is_default(s):
                continue
            if re.search(r"telnet|\d+/(tcp|udp)", s, re.I):
                continue
            out.append(s)
        return out
    found = []
    for s in b.sections:
        t = s.title
        if re.search(r"issue\.net|motd|/etc/issue", t):
            if real(s.lines):
                found.append(re.search(r"issue\.net|motd|issue", t).group(0))
    if any(re.match(r"^Banner\s+(?!none)\S+", l, re.I) for l in active(ev_lines(b))):
        found.append("sshd Banner")
    if found:
        return V(code, GOOD, f"로그온 경고 문구 설정({', '.join(dict.fromkeys(found))})", b.block_id)
    return V(code, BAD, "로그온 경고 문구 미설정(motd/issue/issue.net/sshd Banner)", b.block_id)


@rule("U-63")
def u63(R, code):
    b = R.ev("U-63")
    if not b:
        return None
    probs = []
    sudoers = [e for e in entries(b) if e["path"].endswith("/sudoers")]
    if sudoers:
        e = sudoers[0]
        if e["owner"] != "root" or bits(e["mode"]) > 0o640:
            probs.append(f"/etc/sudoers 소유자/권한 미흡({e['owner']}, {oct(bits(e['mode']))[2:]})")
    nop = [l.strip() for l in active(ev_lines(b)) if re.search(r"NOPASSWD\s*:", l)]      # sudoers 문법(소제목 글자는 제외)
    if nop:                                   # NOPASSWD 증거가 있을 때만 판정
        probs.append("NOPASSWD 설정 존재")
    if probs:
        return V(code, BAD, "; ".join(probs), b.block_id)
    if not sudoers:
        return interview(code, "/etc/sudoers 소유자/권한 정보를 확인하지 못함", b.block_id)
    has_nop = any("NOPASSWD" in l for l in ev_lines(b))
    return V(code, GOOD, "sudoers 소유자 root·권한 640 이하" + (", NOPASSWD 설정 없음" if has_nop else ""), b.block_id)


# ============================================================ 증거 기반 서비스 상태 판독 (활성 / 비활성 / 증거 없음)
_FTP_RE = r"vsftpd|proftpd|pure-ftpd|in\.ftpd|\bftpd\b"
OFF_RE = re.compile(r"disabled?\b|비실행|비활성|구동\s*중이지\s*않|동작하고\s*있지\s*않|실행\s*중이지\s*않|발견되지\s*않|찾을\s*수\s*없|"
                    r"설치되어\s*있지\s*않|존재하지\s*않|not\s+(found|running|installed)|inactive", re.I)
_PS_TIME = re.compile(r"\d{1,2}:\d{2}(:\d{2})?\s")


def _default_community(t):
    """SNMP community 가 기본값(public/private)인가. 'tT1234!public' 처럼 기본값을 일부로 포함한 복잡한 문자열은 해당하지 않는다."""
    toks = re.findall(r"(?:ro|rw)community6?\s+(\S+)", t) + re.findall(r"com2sec6?\s+\S+\s+\S+\s+(\S+)", t)
    if toks:
        return any(x.lower() in ("public", "private") for x in toks)
    return bool(re.search(r"(?<![\w!@#$%^&*-])(public|private)(?![\w!@#$%^&*-])", t, re.I))


def svc_state(b, name_re, ports=()):
    """증거 텍스트에서 서비스 상태를 읽는다. 'on': 실행 중이라는 증거, 'off': 실행되지 않는다는 증거, None: 증거 없음.
    grep 명령 자신의 프로세스 줄과 주석 줄은 증거로 쓰지 않는다."""
    nre = re.compile(name_re, re.I)
    lines = ev_lines(b)
    for l in lines:
        s = l.strip()
        if not s or s.startswith("#") or re.search(r"\b(e?grep)\b", s):
            continue
        running = bool(_PS_TIME.search(s)) or bool(re.search(r"PID\s*:?\s*\d+|\bLISTEN\b|active\s*\(running\)|\bloaded\s+active\s+running\b", s, re.I))
        if nre.search(s) and running and not OFF_RE.search(s):
            return "on"
        if nre.search(s) and re.search(r"\b(stream|dgram)\s+(tcp|udp)6?\s+(no)?wait\b", s):
            return "on"          # inetd.conf 의 활성(주석 아님) 서비스 줄
        for p in ports:
            if re.search(rf"LISTEN\s+\d+\s+\d+\s+\S*:{p}\s", s) and not re.search(rf"(127\.\d+\.\d+\.\d+|::1|\[::1\]):{p}\s", s):
                return "on"      # ss -ltn 형식
            # 루프백(127.x, ::1)에만 바인딩된 포트는 외부에 서비스하는 것이 아니다(예: Ubuntu systemd-resolved 스텁 127.0.0.53:53)
            if re.search(rf":{p}\s+\S+\s+LISTEN", s) and not re.search(rf"(127\.\d+\.\d+\.\d+|::1|\[::1\]):{p}\s", s):
                return "on"
        if re.search(r"\bEnabled?\b", s) and nre.search(s):
            return "on"
    errors = re.compile(r"command not found|No such file|명령.*찾을 수 없|not recognized|Permission denied|invalid", re.I)
    ok_lines = [l for l in lines if not l.strip().startswith("#") and not errors.search(l)]
    if any(OFF_RE.search(l) for l in ok_lines):
        return "off"
    # 프로세스/서비스 목록 명령(ps, chkconfig --list 등)을 실행했고 오류 없이 해당 서비스가 출력되지 않았다면 실행되지 않는 것이다
    list_cmd = re.compile(r"\b(ps\s+-ef|ps\s+aux|chkconfig\s+--list|systemctl\s+list|netstat|ss\s+-)")
    if any(list_cmd.search(l) for l in lines) and not any(errors.search(l) for l in lines):
        return "off"
    return None


def _decide(code, b, label, name_re, ports=(), on_result=None, on_msg=None):
    st = svc_state(b, name_re, ports)
    if st == "off":
        return V(code, GOOD, f"{label} 비활성", b.block_id)
    if st == "on":
        if on_result == BAD:
            return V(code, BAD, f"{label} 활성(실행 중인 프로세스/포트 증거)", b.block_id)
        return interview(code, on_msg or f"{label} 활성: 업무상 필요 여부와 설정 확인 필요", b.block_id)
    return interview(code, f"{label} 활성 여부를 판단할 증거가 증거 텍스트에 없음", b.block_id)


# ---- 서비스 비활성화 항목 (증거 판독)
for _c, _n, _re, _ports in (("U-34", "Finger 서비스", r"fingerd?\b", (79,)), ("U-36", "r 계열 서비스(rlogin/rsh/rexec)", r"rlogin|rshd?\b|rexec", (512, 513, 514)),
                            ("U-38", "DoS 취약 서비스(echo/discard/daytime/chargen)", r"echo|discard|daytime|chargen", (7, 9, 13, 19)),
                            ("U-43", "NIS/NIS+ 서비스", r"ypserv|ypbind|nis\b|rpc\.yp", ()), ("U-44", "tftp/talk 서비스", r"tftp|talk", (69,))):
    def _mk(code=_c, label=_n, nre=_re, ports=_ports):
        def fn(R, c):
            b = R.ev(c)
            return _decide(c, b, label, nre, ports, on_result=BAD) if b else None
        return fn
    RULES[_c] = _mk()


@rule("U-27")
def u27(R, code):
    b = R.ev("U-27")
    if not b:
        return None
    lines = ev_lines(b)
    on = [l for l in lines if re.search(r"\b(rlogin|rsh|rexec|rshell)\b", l) and re.search(r"\bon\b|enabled|LISTEN|\d{1,2}:\d{2}\s", l, re.I)
          and not re.search(r"\begrep\b|^\s*#", l)]
    if on:
        return interview(code, "r 계열 서비스 활성: hosts.equiv/.rhosts 설정 확인 필요", b.block_id)
    if any(re.search(r"비실행|비활성", l) for l in lines):
        return V(code, GOOD, "r 계열 서비스 미사용(.rhosts/hosts.equiv 영향 없음)", b.block_id)
    if any(re.search(r"chkconfig --list|systemctl", l) for l in lines):     # 점검 명령은 실행했고 해당 서비스가 출력되지 않음
        return V(code, GOOD, "r 계열 서비스(rlogin/rsh/rexec) 등록 없음(점검 명령 결과 비어 있음)", b.block_id)
    return interview(code, "r 계열 서비스 활성 여부를 판단할 증거가 없음", b.block_id)


@rule("U-35")
def u35(R, code):
    b = R.ev("U-35")
    return _decide(code, b, "FTP 서비스", r"vsftpd|proftpd|pure-ftpd|\bftpd\b", (21,),
                   on_msg="FTP 서비스 활성: 익명 접속 설정 확인 필요") if b else None


@rule("U-39")
def u39(R, code):
    b = R.ev("U-39")
    return _decide(code, b, "NFS 관련 데몬", r"nfsd|mountd|rpc\.nfs|statd|lockd|\bnfs\b") if b else None


@rule("U-41")
def u41(R, code):
    b = R.ev("U-41")
    return _decide(code, b, "automountd", r"automount") if b else None


@rule("U-40")
def u40(R, code):
    b = R.ev("U-40")
    if not b:
        return None
    if svc_state(b, r"nfsd|mountd|\bnfs\b") == "off":
        return V(code, GOOD, "NFS 서비스 미사용", b.block_id)
    exports = [l.strip() for l in active(ev_lines(b)) if re.match(r"^/\S+\s+\S+", l.strip()) and parse_ls(l) is None]
    perm = [e for e in entries(b) if e["path"].endswith("/exports")]
    if any(re.search(r"(^|\s|\()\*(\s|\(|$)|everyone", l) for l in exports):
        return V(code, BAD, "/etc/exports에 전체 공유(*/everyone) 설정", b.block_id)
    if perm and bits(perm[0]["mode"]) > 0o644:
        return V(code, BAD, f"NFS 설정 파일 권한 {oct(bits(perm[0]['mode']))[2:]}(644 이하 필요)", b.block_id)
    if perm and not exports:
        return V(code, GOOD, f"/etc/exports 공유 설정 없음, 파일 권한 {oct(bits(perm[0]['mode']))[2:]}(644 이하)", b.block_id)
    if exports and perm:
        return V(code, GOOD, "NFS 공유 대상이 지정되어 있고 설정 파일 권한 644 이하", b.block_id)
    return interview(code, "NFS 접근통제 및 설정 파일 권한을 판단할 증거가 부족함", b.block_id)


# ---- SMTP
def _smtp_on(R):
    b = R.ev("SMTP")
    if not b:
        return None
    st = svc_state(b, r"postfix|sendmail|exim|mail_version", (25,))
    return {"on": True, "off": False}.get(st)


K_smtp = _smtp_on


@rule("U-48")
def u48(R, code):
    on = _smtp_on(R)
    b = R.ev("U-48")
    if on is None or not b:
        return None
    text = text_of(b)
    if re.search(r"disable_vrfy_command\s*=\s*yes", text, re.I):
        return V(code, GOOD, "postfix disable_vrfy_command = yes", b.block_id)
    if re.search(r"disable_vrfy_command\s*=\s*no", text, re.I):
        return V(code, BAD, "SMTP VRFY/EXPN 제한 설정 미흡", b.block_id)
    if not on:
        return V(code, GOOD, "SMTP 서비스 미사용", b.block_id)
    return interview(code, "expn/vrfy 설정을 판별하지 못함", b.block_id)


# ---- DNS / FTP / SNMP / Telnet
@rule("U-49", "U-50", "U-51")
def u_dns(R, code):
    b = R.ev(code)
    if not b:
        return None
    st = svc_state(b, r"named|\bbind\b", (53,))
    if st == "off":
        return V(code, GOOD, "DNS 서비스 미사용", b.block_id)
    if st == "on":
        return interview(code, "DNS 서비스 사용 중: 설정(패치/Zone Transfer/동적 업데이트) 확인 필요", b.block_id)
    return interview(code, "DNS 서비스 사용 여부를 판단할 증거가 없음", b.block_id)


def _ftp_state(R):
    sts = [svc_state(R.ev(c), r"vsftpd|proftpd|pure-ftpd|\bftpd\b", (21,)) for c in ("U-35", "U-53", "U-54", "FTP-FILE", "U-57", "U-56")
           if R.ev(c) is not None]
    if "on" in sts:
        return "on"
    return "off" if "off" in sts else None


@rule("U-53", "U-54", "U-56", "U-57")
def u_ftp(R, code):
    b = R.ev(code)
    if not b:
        return None
    st = _ftp_state(R)
    if st == "off":
        weak = [l.strip() for l in ev_lines(b) if re.search(r"미흡|취약", l)]
        if weak and code in ("U-56", "U-57"):       # 서비스는 꺼져 있으나 증거가 설정 미흡을 언급하면 사람이 확인하도록 남긴다
            return interview(code, "FTP 서비스는 실행 중이지 않으나 설정 미흡이 언급됨: " + weak[0][:70], b.block_id)
        return V(code, GOOD, "FTP 서비스 미사용", b.block_id)
    if st == "on":
        if code == "U-54":
            return V(code, BAD, "암호화되지 않은 FTP 서비스 활성", b.block_id)
        return interview(code, "FTP 서비스 활성: 설정 확인 필요", b.block_id)
    return interview(code, "FTP 서비스 사용 여부를 판단할 증거가 없음", b.block_id)


@rule("U-58", "U-59", "U-60", "U-61")
def u_snmp(R, code):
    b = R.ev(code)
    if not b:
        return None
    st = svc_state(b, r"snmpd", (161,))
    if st == "off":
        return V(code, GOOD, "SNMP 서비스 미사용", b.block_id)
    if st == "on":
        if code == "U-60" and _default_community(text_of(b)):
            return V(code, BAD, "SNMP Community String이 기본값(public/private)", b.block_id)
        return interview(code, "SNMP 서비스 사용 중: 버전/Community/접근통제 설정 확인 필요", b.block_id)
    return interview(code, "SNMP 서비스 사용 여부를 판단할 증거가 없음", b.block_id)


@rule("U-52")
def u52(R, code):
    b = R.ev("U-52")
    if not b:
        return None
    st = svc_state(b, r"telnetd|in\.telnet|telnet\s+.*\bon\b", (23,))
    text = text_of(b)
    if st == "on":
        return V(code, BAD, "Telnet 서비스 활성", b.block_id)
    if st == "off":
        return V(code, GOOD, "Telnet 서비스 비활성(SSH 사용)", b.block_id)
    if re.search(r"sshd\b", text):
        return V(code, GOOD, "Telnet 프로세스 없음, SSH(sshd) 사용", b.block_id)
    return interview(code, "Telnet 사용 여부를 판단할 증거가 없음", b.block_id)


# ============================================================ 계정 정보를 여러 증거에서 모아 쓰는 도우미
def nologin_accounts(R):
    """증거 어디에든 /etc/passwd 형식 줄이 있으면 로그인 불가(nologin/false 등) 쉘 계정 이름을 모은다."""
    out = set()
    for b in R.blocks.values():
        for l in ev_lines(b):
            m = re.match(r"^([\w.-]+):[^:]*:(\d+):\d+:[^:]*:[^:]*:(\S+)$", l.strip())
            if m and not _login_shell(m.group(3)):
                out.add(m.group(1))
    return out


# ============================================================ U-05 root 이외 UID 0
@rule("U-05")
def u05(R, code):
    b = R.ev("U-05")
    if not b:
        return None
    lines = ev_lines(b)
    pairs = []
    for l in lines:
        m = re.match(r"^\s*(\S+)\s*->\s*UID\s*=\s*(\d+)", l) or None
        if m:
            pairs.append((m.group(1), int(m.group(2))))
            continue
        m = re.match(r"^\s*UID\s*=\s*(\d+)\s*->\s*(\S+)", l)
        if m:
            pairs.append((m.group(2), int(m.group(1))))
    if re.search(r"\$3\s*==\s*0", "\n".join(lines)):      # awk '($3 == 0) {print $1}' /etc/passwd 의 출력: UID 0 계정 이름만 나열
        names = [l.strip() for l in lines if re.match(r"^[A-Za-z_][\w.-]*$", l.strip())]
        pairs += [(n, 0) for n in names]
    bad = [n for n, u in pairs if u == 0 and n != "root"]
    if bad:
        return V(code, BAD, "root 이외의 계정에 UID 0이 부여됨: " + ", ".join(bad), b.block_id)
    if pairs or any(NEG.search(l) and "UID" in l for l in lines):
        return V(code, GOOD, "root 이외 UID 0 계정 없음", b.block_id)
    return interview(code, "UID 0 계정 목록을 확인하지 못함", b.block_id)


# ============================================================ U-02 비밀번호 관리정책 (복잡도 증거가 없으면 미설정으로 단정하지 않는다)
def u02_values(R):
    b = R.ev("U-02")
    if not b:
        return None
    lines = active(ev_lines(b))
    text = "\n".join(lines)
    full = text_of(b)
    mx = _num(r"^PASS_MAX_DAYS\s+(\d+)", text)
    mn = _num(r"^PASS_MIN_DAYS\s+(\d+)", text)
    ln = _num(r"^PASS_MIN_LEN\s+(\d+)", text)
    pq = _num(r"minlen\s*=\s*(\d+)", text)
    if pq is None and any("pam_pwquality.so" in l or "pam_cracklib.so" in l for l in lines):
        pq = _num(r"^#\s*minlen\s*=\s*(\d+)", full)
    minlen = max([v for v in (ln, pq) if v is not None], default=None)
    credits = len(set(re.findall(r"\b([dulo]credit)\s*=\s*-\d+", text)))
    minclass = _num(r"minclass\s*=\s*(\d+)", text)
    cx_known = bool(re.search(r"pwquality|cracklib|credit|minclass|복잡", full))      # 복잡도 관련 증거가 있을 때만 판정
    cx = (credits >= 3 or (minclass or 0) >= 3) if cx_known else None
    hist = None
    if re.search(r"pwhistory|remember", full):
        rem = [int(x) for x in re.findall(r"remember\s*=\s*(\d+)", text)]
        hist = bool(rem) and max(rem) >= 4
    return mx, mn, minlen, cx, hist


@rule("U-02")
def u02(R, code):
    vals = u02_values(R)
    if vals is None:
        return None
    mx, mn, minlen, cx, hist = vals
    b = R.ev("U-02")
    probs = []
    if mx is None or mx > 90:
        probs.append(f"최대 사용기간 {mx if mx is not None else '미설정'}일(90일 이하 필요)")
    if mn is None or mn < 1:
        probs.append(f"최소 사용기간 {mn if mn is not None else '미설정'}일(1일 이상 필요)")
    if minlen is None or minlen < 8:
        probs.append(f"최소 길이 {str(minlen) + '자' if minlen is not None else '미설정'}(8자 이상 필요)")
    if cx is False:
        probs.append("복잡도(영문 대소문자/숫자/특수문자 포함, credit 음수 설정) 미설정")
    if hist is False:
        probs.append("최근 비밀번호 기억(remember) 4회 미만 또는 미설정(4회 이상 필요)")
    if probs:
        return V(code, BAD, "; ".join(probs), b.block_id)
    if cx is None:
        return interview(code, f"최대 {mx}일, 최소 {mn}일, 최소 길이 {minlen}자는 충족하나 복잡도 설정 증거가 없어 판정 불가", b.block_id)
    extra = ", 기억 4회 이상" if hist else ""
    return V(code, GOOD, f"최대 {mx}일, 최소 {mn}일, 최소 길이 {minlen}자, 복잡도 설정{extra}", b.block_id)


def _u02_sub(aspect):
    def fn(R, code):
        vals = u02_values(R)
        if vals is None:
            return None
        mx, mn, minlen, cx, _h = vals
        sid = R.ev("U-02").block_id
        if aspect == "cx":
            if cx is None:
                return interview(code, "복잡도 설정 증거가 없어 판정 불가", sid)
            return V(code, GOOD if cx else BAD, "복잡도(영문 대소문자/숫자/특수문자 포함) " + ("설정" if cx else "미설정"), sid)
        if aspect == "len":
            ok = minlen is not None and minlen >= 8
            return V(code, GOOD if ok else BAD, f"최소 길이 {str(minlen) + '자' if minlen is not None else '미설정'}" + ("" if ok else "(8자 이상 필요)"), sid)
        if aspect == "max":
            ok = mx is not None and mx <= 90
            return V(code, GOOD if ok else BAD, f"최대 사용기간 {mx if mx is not None else '미설정'}일" + ("" if ok else "(90일 이하 필요)"), sid)
        ok = mn is not None and mn >= 1
        return V(code, GOOD if ok else BAD, f"최소 사용기간 {mn if mn is not None else '미설정'}일" + ("" if ok else "(1일 이상 필요)"), sid)
    return fn


for _a in ("cx", "len", "max", "min"):
    RULES[f"U-02#{_a}"] = _u02_sub(_a)


# ============================================================ U-04 / U-13 / U-15 보강
@rule("U-04")
def u04(R, code):
    b = R.ev("U-04")
    if not b:
        return None
    t = text_of(b)
    if re.search(r"암호화\s*되어\s*있지\s*않|shadow.*(없|미사용)", t):
        return V(code, BAD, "shadow 패스워드를 사용하지 않음(패스워드가 암호화되어 저장되지 않음)", b.block_id)
    if re.search(r"암호화\s*되어\s*있", t) or re.search(r"shadow.*(사용|적용)", t):
        return V(code, GOOD, "shadow 패스워드 사용(/etc/passwd 패스워드 암호화)", b.block_id)
    if any(e["path"] == "/etc/shadow" and e["mode"][0] == "-" for e in entries(b)):
        return V(code, GOOD, "shadow 파일(/etc/shadow) 사용", b.block_id)
    return interview(code, "shadow 사용 여부를 판별하지 못함", b.block_id)


@rule("U-13")
def u13(R, code):
    b = R.ev("U-13")
    if not b:
        return None
    act = active(ev_lines(b))
    t = "\n".join(act)
    algo = None
    for pat in (r"^ENCRYPT_METHOD\s+(\S+)", r"login\.defs[^\n]*?[:：]\s*([A-Za-z0-9]+)\s*$", r"암호화 방식은\s*([A-Za-z0-9_\-]+)",
                r"pam_unix\.so[^\n]*?\b(sha512|sha256|md5|bcrypt|yescrypt|blowfish)\b"):
        m = re.search(pat, t, re.M | re.I)
        if m:
            algo = m.group(1).upper()
            break
    if algo in ("SHA512", "SHA256", "SSHA512", "SSHA256", "YESCRYPT", "BCRYPT"):      # SSHA: AIX 솔트 SHA-2
        return V(code, GOOD, f"안전한 암호화 알고리즘({algo}) 사용", b.block_id)
    if algo:
        return V(code, BAD, f"취약한 암호화 알고리즘({algo}) 사용(SHA-2 이상 필요)", b.block_id)
    return interview(code, "암호화 알고리즘을 판별하지 못함", b.block_id)


_u15_prev = RULES["U-15"]


@rule("U-15")
def u15(R, code):
    b = R.ev("U-15")
    if not b:
        return None
    real = [l for l in ev_lines(b) if l.strip() and not l.strip().startswith("#") and not re.match(r"^\[[^\]]+\]\s*$", l.strip())]
    if not real:      # 증거가 비어 있으면소유자 없는 파일이 없다고 단정하지 않는다
        return interview(code, "소유자/그룹이 없는 파일 점검 증거가 비어 있음", b.block_id)
    return _u15_prev(R, code)


# ============================================================ U-20/U-29 (가이드: systemd 시스템은 /etc/systemd/system.conf, hosts.lpd 가 없으면 양호)
_FILES["U-20"] = (r"^/etc/(xinetd\.conf|inetd\.conf)$|^/etc/xinetd\.d/|^/etc/systemd/system\.conf$", 0o600, {"root"})


def _file_rule(R, code):
    b = R.ev(code)
    if not b:
        return None
    pat, mx, owners = _FILES[code]
    found = [e for e in entries(b) if re.search(pat, e["path"]) and e["mode"][0] == "-"]
    if not found:
        if code == "U-29":
            return V(code, GOOD, "/etc/hosts.lpd 파일이 존재하지 않음(가이드: 파일이 없으면 양호)", b.block_id)
        return V(code, NA, "점검 대상 파일이 존재하지 않음", b.block_id)
    bad = [f"{e['path']}({oct(bits(e['mode']))[2:]}, {e['owner']})" for e in found
           if bits(e["mode"]) & ~mx or e["owner"] not in owners]
    lim = f"소유자 {'/'.join(sorted(owners))}, 권한 {oct(mx)[2:]} 이하"
    if bad:
        return V(code, BAD, f"{lim} 기준 미충족: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, f"{lim} 충족: " + ", ".join(f"{e['path']}({oct(bits(e['mode']))[2:]})" for e in found[:3]), b.block_id)


for _c in _FILES:
    RULES[_c] = _file_rule


# ============================================================ U-28 접속 IP/포트 제한 (데몬별 hosts.allow/deny 제한 인정)
@rule("U-28")
def u28(R, code):
    b = R.ev("U-28")
    if not b:
        return None
    lines = ev_lines(b)
    act = active(lines)
    ia = next((i for i, l in enumerate(lines) if "hosts.allow" in l), None)
    id_ = next((i for i, l in enumerate(lines) if "hosts.deny" in l), None)
    deny_all = any(re.match(r"^ALL\s*:\s*ALL\b", l, re.I) for l in act)
    allow = [l for l in act if re.match(r"^[\w.\-*]+(\s*,\s*[\w.\-*]+)*\s*:\s*[\d./\w*-]+", l) and not re.match(r"^ALL\s*:\s*ALL\b", l, re.I)
             and not re.match(r"^\S+\s*:\s*ALL\b", l, re.I)]
    scoped = []
    if ia is not None and id_ is not None and ia < id_:      # 데몬 한정 규칙(예: hosts.deny 'sshd: ALL' + hosts.allow 'sshd: IP')
        deny_lines = [l for l in active(lines[id_ + 1:])]
        scoped = [re.match(r"^(\S+)\s*:\s*ALL\b", l, re.I).group(1) for l in deny_lines if re.match(r"^\S+\s*:\s*ALL\b", l, re.I)]
        allow = [l for l in active(lines[ia + 1:id_]) if re.match(r"^[\w.\-*]+\s*:\s*\S+", l)]
    if (deny_all or scoped) and allow:
        scope = "hosts.deny ALL:ALL" if deny_all else "hosts.deny '" + ", ".join(dict.fromkeys(scoped)) + ": ALL'(해당 서비스에 한정)"
        return V(code, GOOD, f"TCP Wrapper: {scope} 및 hosts.allow 허용 IP 설정", b.block_id)
    if _input_restricts(lines):
        return interview(code, "방화벽 INPUT 규칙 존재: 접근통제 적정성 확인 필요", b.block_id)
    return V(code, BAD, "TCP Wrapper 미설정(hosts.deny ALL:ALL 없음) 및 방화벽 제한 규칙 미확인", b.block_id)


# ============================================================ U-31 / U-32 (로그인 가능 계정만 대상)
_u31_prev = RULES["U-31"]


@rule("U-31")
def u31(R, code):
    b = R.ev("U-31")
    if not b:
        return None
    rows = [re.match(r"^(/\S*)\[(\S+)\]\s*:\s*(\S+)\s*:\s*(.*)$", l.strip()) for l in ev_lines(b)]
    rows = [m.groups() for m in rows if m]
    if not rows:
        return _u31_prev(R, code)
    nologin = nologin_accounts(R)
    bad, n = [], 0
    for home, acct, owner, perm in rows:
        if acct in nologin:
            continue
        n += 1
        if owner != acct:
            bad.append(f"{acct}({home} 소유자 {owner})")
        if perm.strip():
            bad.append(f"{acct}({home} 타 사용자 쓰기 권한)")
    if bad:
        return V(code, BAD, "홈 디렉터리 소유자 불일치 또는 others 쓰기 권한: " + ", ".join(bad[:6]), b.block_id)
    if not n:
        return interview(code, "로그인 가능 계정을 판별하지 못함", b.block_id)
    return V(code, GOOD, f"로그인 가능 계정 {n}개의 홈 디렉터리 소유자 일치 및 타 사용자 쓰기 권한 없음", b.block_id)


_u32_prev = RULES["U-32"]


@rule("U-32")
def u32(R, code):
    b = R.ev("U-32")
    if not b:
        return None
    lines = ev_lines(b)
    pairs = [l for l in lines if re.match(r"^\w[\w.-]*\s*->\s*\S+\s*$", l.strip())]
    explicit = any(re.search(r"계정명|발견되지\s*않|존재하지\s*않는", l) for l in lines)
    if pairs and not explicit:      # 계정->홈 목록만 있고 존재 여부 결과가 없는 형식
        return interview(code, "계정별 홈 디렉터리 지정만 있고 디렉터리 존재 여부 결과가 증거에 없음", b.block_id)
    return _u32_prev(R, code)


# ============================================================ U-65 / U-66 보강
_u65_prev = RULES["U-65"]


@rule("U-65")
def u65(R, code):
    b = R.ev("U-65")
    if not b:
        return None
    t = text_of(b)
    if re.search(r"(시간\s*서버|NTP|chrony)[^\n]*(등록|설정되어)", t) and re.search(r"(구동|동작|실행)\s*중", t):
        return V(code, GOOD, "시간 서버가 등록되어 있고 시각 동기화 서비스가 구동 중", b.block_id)
    # chronyc sources(^* ^+) / ntpq -p(* +) 출력: 동기화 대상 서버가 실제로 잡혀 있는 증거
    peers = [l.strip() for l in ev_lines(b) if re.match(r"^\s*(\^[*+\-?x~]|[*+o#x.-])\s*[\w.:-]+\s", l) and not l.strip().startswith("#")]
    synced = [l for l in peers if re.match(r"^\s*(\^[*+]|[*+o])", l)]
    if synced and re.search(r"(chrony|ntp)\S*\s.*(active\s+running|running)|(구동|동작|실행)\s*중", t, re.I):
        return V(code, GOOD, f"시각 동기화 서비스 동작 및 서버 동기화 확인: {synced[0][:60]}", b.block_id)
    return _u65_prev(R, code)


_u66_prev = RULES["U-66"]


@rule("U-66")
def u66(R, code):
    b = R.ev("U-66")
    if not b:
        return None
    v = _u66_prev(R, code)
    if v is not None and v.result == BAD and any("authpriv.none" in l for l in ev_lines(b)):
        # authpriv.none 은 다른 규칙이 인증 로그를 따로 기록한다는 뜻인데 그 규칙이 증거에 없다
        return interview(code, "인증(authpriv) 로그를 기록하는 별도 규칙이 증거 일부에 없음(messages에서 authpriv 제외): 설정 확인 필요", b.block_id)
    return v


# ============================================================ 증거 표현 보강
def _extend(code, pre):
    """pre(R, code) 가 판정을 내면 그것을, None 이면 기존 룰을 쓴다."""
    prev = RULES[code]

    @rule(code)
    def _r(R, c):
        v = pre(R, c)
        return v if v is not None else prev(R, c)
    return _r


def _pre_u04(R, code):
    b = R.ev(code)
    if not b:
        return None
    lines = [l.strip() for l in ev_lines(b)]
    hashed = [l for l in lines if re.match(r"^[\w.@-]+:\$[0-9a-z]+\$[^:]{6,}:", l)]
    plain = [l for l in lines if re.match(r"^[\w.@-]+:[^:*!$x]{1,}:\d*:", l) and not l.split(":")[1].startswith(("$", "*", "!"))]
    if hashed and not plain:
        return V(code, GOOD, "shadow 파일에 암호가 해시로 저장됨(패스워드 파일 보호)", b.block_id)
    return None


def _pre_u27(R, code):
    b = R.ev(code)
    if b and svc_state(b, r"rlogin|rshd?\b|rexec", (512, 513, 514)) == "off":
        return V(code, GOOD, "r 계열 서비스(rexec/rlogin/rsh) 비활성화", b.block_id)
    return None


def _pre_u41(R, code):
    b = R.ev(code)
    if b and re.search(r"automount\w*\s*데몬이\s*없", text_of(b), re.I):
        return V(code, GOOD, "automountd 데몬이 없음", b.block_id)
    return None


def _pre_u32(R, code):
    b = R.ev(code)
    if not b:
        return None
    miss = next((s for s in b.sections if re.search(r"홈\s*디렉터리가\s*존재하지\s*않는\s*계정", s.title)), None)
    root_sec = next((s for s in b.sections if re.search(r"'/'를\s*홈", s.title)), None)
    if miss is not None and not [l for l in miss.lines if l.strip()] and root_sec is not None and any(NEG.search(l) for l in root_sec.lines):
        return V(code, GOOD, "홈 디렉터리가 없는 계정과 '/'를 홈으로 쓰는 계정이 없음", b.block_id)
    return None


def _pre_u35(R, code):
    """FTP 프로세스가 sshd 의 sftp-server 뿐이면 FTP 서비스는 구동 중이 아니다."""
    b = R.ev(code)
    if not b:
        return None
    t = text_of(b)
    procs = [l for l in ev_lines(b) if re.search(r"\b(vsftpd|proftpd|pure-ftpd|in\.ftpd|ftpd)\b", l) and "sftp" not in l]
    sftp_only = bool(re.search(r"sftp-server", t)) and not procs
    if sftp_only and re.search(r"ftp\s*서비스\s*실행중|FTP\s*프로세스", t):
        return V(code, GOOD, "FTP 데몬(vsftpd/proftpd 등)이 없고 sshd 의 sftp-server 만 구동 중(Anonymous FTP 해당 없음)", b.block_id)
    return None


for _c, _f in (("U-04", _pre_u04), ("U-27", _pre_u27), ("U-41", _pre_u41), ("U-32", _pre_u32), ("U-35", _pre_u35)):
    _extend(_c, _f)


# ---- 증거 표현 보강 2: grep -n 줄 번호 접두('48:'), xinetd, vsftpd, postfix, timedatectl, SNMP 커뮤니티
_N = r"(?:\d+:)?\s*"


def _pre_u35b(R, code):
    b = R.ev(code)
    if not b:
        return None
    t = text_of(b)
    if re.search(rf"^{_N}anonymous_enable\s*=\s*YES", t, re.M | re.I):
        return V(code, BAD, "vsftpd 익명 접속 허용(anonymous_enable=YES)", b.block_id)
    if re.search(rf"^{_N}anonymous_enable\s*=\s*NO", t, re.M | re.I):
        return V(code, GOOD, "vsftpd 익명 접속 제한(anonymous_enable=NO)", b.block_id)
    return None


def _pre_u48(R, code):
    b = R.ev(code)
    if not b:
        return None
    t = text_of(b)
    m = re.search(rf"^{_N}disable_vrfy_command\s*=\s*(yes|no)\b", t, re.M | re.I)
    if m:
        if m.group(1).lower() == "yes":
            return V(code, GOOD, "Postfix VRFY 명령 제한(disable_vrfy_command=yes)", b.block_id)
        return V(code, BAD, "Postfix VRFY 명령 허용(disable_vrfy_command=no)", b.block_id)
    return None


def _community_complex(x):
    """KISA U-60: 영문자+숫자 10자 이상, 또는 영문자+숫자+특수문자 8자 이상."""
    alpha = bool(re.search(r"[A-Za-z]", x))
    digit = bool(re.search(r"\d", x))
    spec = bool(re.search(r"[^A-Za-z0-9]", x))
    return (alpha and digit and len(x) >= 10) or (alpha and digit and spec and len(x) >= 8)


def _pre_u60(R, code):
    b = R.ev(code)
    if not b:
        return None
    t = text_of(b)
    toks = re.findall(rf"^{_N}(?:ro|rw)community6?\s+(\S+)", t, re.M)
    if not toks:
        return None
    if any(x.lower() in ("public", "private") for x in toks):
        return V(code, BAD, f"SNMP Community String이 기본값(public/private): {', '.join(toks[:3])}", b.block_id)
    weak = [x for x in toks if not _community_complex(x)]
    if weak:
        return V(code, BAD, "SNMP Community String 복잡성 미충족(영문+숫자 10자 이상 또는 영문+숫자+특수문자 8자 이상 필요): " + ", ".join(weak[:3]), b.block_id)
    return V(code, GOOD, f"SNMP Community String이 기본값이 아니고 복잡성 충족({len(toks)}개)", b.block_id)


def _pre_u65(R, code):
    b = R.ev(code)
    if not b:
        return None
    t = text_of(b)
    if re.search(r"System clock synchronized:\s*yes", t, re.I) and re.search(r"NTP service:\s*active", t, re.I):
        return V(code, GOOD, "시스템 시계가 NTP 서비스와 동기화됨(System clock synchronized: yes)", b.block_id)
    if re.search(r"System clock synchronized:\s*no", t, re.I) and not re.search(r"NTP service:\s*active", t, re.I) \
            and not re.search(r"^\s*(NTP|Servers?|server|pool)\s*=?\s*\S+", t, re.M):
        return V(code, BAD, "시스템 시계가 동기화되지 않았고 NTP 서비스가 활성화되어 있지 않음", b.block_id)
    return None


for _c, _f in (("U-35", _pre_u35b), ("U-48", _pre_u48), ("U-60", _pre_u60), ("U-65", _pre_u65)):
    _extend(_c, _f)


def _xinetd_on(b, nre):
    """xinetd.d 파일에서 'service <이름>' 아래 'disable = no' 인 서비스가 있으면 그 이름"""
    cur = None
    for l in ev_lines(b):
        s = re.sub(r"^\d+:", "", l.strip()).strip()
        m = re.match(r"^service\s+(\S+)", s)
        if m:
            cur = m.group(1)
        elif re.match(r"^disable\s*=\s*no\b", s) and cur and re.search(nre, cur, re.I):
            return cur
    return None


def _wrap_xinetd(code, label, nre):
    prev = RULES[code]

    @rule(code)
    def _r(R, c):
        b = R.ev(c)
        if b is not None:
            on = _xinetd_on(b, nre)
            if on:
                return V(c, BAD, f"{label} 활성: xinetd 서비스 {on} 가 disable=no 로 설정됨", b.block_id)
        return prev(R, c)


for _c, _l, _re in (("U-34", "Finger 서비스", r"finger"), ("U-36", "r 계열 서비스", r"rlogin|rsh|rexec|shell|login|exec"),
                    ("U-38", "DoS 취약 서비스", r"echo|discard|daytime|chargen"), ("U-44", "tftp/talk 서비스", r"tftp|talk")):
    _wrap_xinetd(_c, _l, _re)


# ---- 증거 표현 보강: passwd 형식 줄, ls -ld 목록, r 계열 서비스 포트
def _passwd_rows(b):
    rows = []
    for l in ev_lines(b):
        m = re.match(r"^([\w.$-]+):[^:]*:\d+:\d+:[^:]*:([^:]*):(\S*)$", l.strip())
        if m:
            rows.append((m.group(1), m.group(2), m.group(3)))
    return rows


def _pre_u32_passwd(R, code):
    b = R.ev(code)
    rows = _passwd_rows(b) if b else []
    if not rows:
        return None
    login = [(n, h) for n, h, sh in rows if _login_shell(sh)]
    if login:
        return V(code, BAD, f"홈 디렉터리가 존재하지 않는 로그인 가능 계정 {len(login)}개: " + ", ".join(f"{n}({h})" for n, h in login[:5]), b.block_id)
    return V(code, GOOD, f"홈 디렉터리가 없는 계정 {len(rows)}개는 모두 로그인 불가 계정(nologin/false)", b.block_id)


def _pre_u31_home(R, code):
    """'ls -ld' 목록에서 /home/<계정>, /root 줄만 홈 디렉터리로 보고 소유자와 others 쓰기 권한을 본다."""
    b = R.ev(code)
    if not b:
        return None
    bad, seen = [], 0
    for e in entries(b):
        if e["mode"][0] != "d":
            continue
        m = re.fullmatch(r"/home/([^/]+)|/root", e["path"])
        if not m:
            continue
        acct = m.group(1) or "root"
        seen += 1
        if e["owner"] != acct:
            bad.append(f"{acct}({e['path']} 소유자 {e['owner']})")
        if e["mode"][8] == "w":
            bad.append(f"{acct}({e['path']} others 쓰기)")
    if bad:
        return V(code, BAD, "홈 디렉터리 소유자 불일치 또는 others 쓰기 권한: " + ", ".join(bad[:6]), b.block_id)
    if seen:
        return V(code, GOOD, f"홈 디렉터리 {seen}개 소유자 일치 및 others 쓰기 권한 없음", b.block_id)
    return None


def _pre_u27_ports(R, code):
    b = R.ev(code)
    if not b:
        return None
    ports = sorted({int(m.group(1)) for l in ev_lines(b) for m in [re.search(r":(51[234])\s.*LISTEN", l)] if m})
    if not ports:
        return None
    bad = []
    seen = 0
    for e in entries(b):
        if re.search(r"(^|/)(hosts\.equiv|\.rhosts)$", e["path"]):
            seen += 1
            if e["owner"] != "root" and not e["path"].startswith("/home/"):
                bad.append(f"{e['path']} 소유자 {e['owner']}")
            if bits(e["mode"]) > 0o600:
                bad.append(f"{e['path']} 권한 {oct(bits(e['mode']))[2:]}(600 이하 필요)")
    plus = [l.strip() for l in active(ev_lines(b)) if re.match(r"^\+(\s|$)", l.strip())]
    if plus:
        bad.append("'+' 설정 존재")
    if bad:
        return V(code, BAD, f"r 계열 서비스(포트 {', '.join(map(str, ports))}) 사용 중이며 hosts.equiv/.rhosts 기준 미충족: " + "; ".join(bad[:4]), b.block_id)
    return interview(code, f"r 계열 서비스 포트({', '.join(map(str, ports))}) LISTEN 중: hosts.equiv/.rhosts 소유자·권한·'+' 설정 확인 필요" + ("" if seen else "(관련 파일 증거 없음)"), b.block_id)


for _c, _f in (("U-32", _pre_u32_passwd), ("U-31", _pre_u31_home), ("U-27", _pre_u27_ports)):
    _extend(_c, _f)
