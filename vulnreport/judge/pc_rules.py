"""Windows PC(PC-01~PC-18) 판정 룰. 기준은 KISA 2026 가이드의 판단 기준이며, 증거가 없으면 양호/취약을 내지 않는다.

결과 파일이 여러 항목이 쓰는 출력(Winlogon 키, systeminfo 등)을 항목 블록 밖에 둘 때가 있어, 그런 항목은 파일 전체 텍스트(R.text)에서도 찾는다.
"""
import re
from datetime import date

from .base import BAD, GOOD, INTERVIEW, NA, RULES, V, interview, rule, text_of

_NUM = lambda s: int(s, 16) if str(s).lower().startswith("0x") else int(s)


def _t(R, code):
    b = R.ev(code)
    return (text_of(b) if b else ""), b


def _sid(b):
    return b.block_id if b else code_none()


def code_none():
    return ""


def _reg_dword(text, name):
    """'name  REG_DWORD  0x1' 또는 'name=4,1' 형식의 값 목록(정수)."""
    vals = [_NUM(x) for x in re.findall(rf"\b{name}\s+REG_(?:DWORD|SZ)\s+(0x[0-9a-fA-F]+|\d+)", text, re.I)]
    vals += [int(x) for x in re.findall(rf"\b{name}\s*=\s*\d+\s*,\s*(\d+)", text, re.I)]
    return vals


# ------------------------------------------------------------------ 1. 계정관리
@rule("PC-01")
def pc01(R, code):
    t, b = _t(R, code)
    m = re.search(r"(?:Maximum password age[^:\n]*|최대 암호 사용 기간[^:\n]*|MaximumPasswordAge)\s*[:=]\s*(\d+|Unlimited|무제한|제한 없음|-1)", t, re.I)
    if not m:
        return interview(code, "최대 암호 사용 기간을 증거에서 확인하지 못함", b.block_id)
    v = m.group(1)
    if v.lower() in ("unlimited", "무제한", "제한 없음", "-1", "0") or int(v) == 0:
        return V(code, BAD, "최대 암호 사용 기간이 제한 없음", b.block_id)
    n = int(v)
    if n > 90:
        return V(code, BAD, f"최대 암호 사용 기간 {n}일(90일 초과)", b.block_id)
    if re.search(r"(암호 만료 날짜|Password expires)[^\n]*?(기한 없음|Never)", t, re.I):
        return V(code, BAD, f"정책은 최대 암호 사용 기간 {n}일이나 점검 계정의 암호 만료가 '기한 없음'으로 설정됨", b.block_id)
    return V(code, GOOD, f"최대 암호 사용 기간 {n}일(90일 이하)", b.block_id)


@rule("PC-02")
def pc02(R, code):
    t, b = _t(R, code)
    cx = re.search(r"PasswordComplexity\s*=\s*(\d)", t)
    ln = re.search(r"(?:MinimumPasswordLength\s*=\s*|Minimum password length[^:\n]*:\s*|최소 암호 길이[^:\n]*:\s*)(\d+)", t, re.I)
    if not cx or not ln:
        return interview(code, "비밀번호 복잡성/최소 길이 정책값을 증거에서 확인하지 못함", b.block_id)
    probs = []
    if cx.group(1) != "1":
        probs.append("복잡성 미사용")
    if int(ln.group(1)) < 8:
        probs.append(f"최소 길이 {ln.group(1)}자(8자 이상 필요)")
    if re.search(r"Password required\s+No|암호 필요\s+아니요", t, re.I):
        probs.append("점검 계정이 비밀번호를 사용하지 않음")
    if probs:
        return V(code, BAD, "비밀번호 정책 미흡: " + ", ".join(probs), b.block_id)
    return V(code, GOOD, f"비밀번호 복잡성 사용, 최소 길이 {ln.group(1)}자", b.block_id)


@rule("PC-03")
def pc03(R, code):
    t, b = _t(R, code)
    vals = [int(x) for x in re.findall(r"securitylevel\s+REG_DWORD\s+(0x[0-9a-f]+)", t, re.I) for x in [str(int(x, 16))]]
    vals += [int(x) for x in re.findall(r"RecoveryConsole\\SecurityLevel\s*=\s*\d+\s*,\s*(\d+)", t, re.I)]
    if not vals:
        return interview(code, "복구 콘솔 자동 로그온(SecurityLevel) 설정값을 증거에서 확인하지 못함(복구 콘솔이 없는 Windows 10/11 이상일 수 있음)", b.block_id if b else "")
    if any(v == 1 for v in vals):
        return V(code, BAD, "복구 콘솔 자동 로그온 허용이 '사용'(SecurityLevel=1)", b.block_id)
    return V(code, GOOD, "복구 콘솔 자동 로그온 허용이 '사용 안 함'(SecurityLevel=0)", b.block_id)


# ------------------------------------------------------------------ 2. 서비스관리
@rule("PC-04")
def pc04(R, code):
    t, b = _t(R, code)
    if not t.strip():
        return None
    default = sorted({m.group(1) for m in re.finditer(r"^\s*([A-Z]\$|ADMIN\$)\s", t, re.M)})
    gen_none = bool(re.search(r"일반\s*공유\s*폴더가\s*존재하지\s*않음", t))
    gen = []
    in_gen = False
    for l in t.splitlines():
        if re.search(r"일반\s*공유\s*(점검_)?일반공유\s*현황|일반\s*공유폴더\s*확인|일반공유점검_일반공유 현황", l):
            in_gen = True
            continue
        if in_gen and re.search(r"권한|Everyone|기본공유|비활성화 설정", l):
            in_gen = False
        if in_gen:
            m = re.match(r"^\s*([^\s$][^\s]*)\s{2,}\S", l)
            if m and not re.match(r"^(Share name|-{3,}|The command|명령을)", m.group(1)):
                gen.append(m.group(1))
    reg = re.findall(r"AutoShareWks\s+REG_DWORD\s+(0x[0-9a-f]+|\d+)", t, re.I)
    reg_ok = bool(reg) and all(_NUM(x) == 0 for x in reg)
    if re.search(r"Everyone", t) and gen:
        return V(code, BAD, f"일반 공유 폴더({', '.join(gen[:4])})에 Everyone 권한이 있음", b.block_id)
    if default or (not reg_ok and not gen_none and not gen and False):
        why = f"기본 공유({', '.join(default[:4])}) 존재" + ("" if reg_ok else ", 기본 공유 비활성화 레지스트리(AutoShareWks=0) 미설정")
        return V(code, BAD, why, b.block_id)
    if gen:
        return interview(code, f"일반 공유 폴더 존재({', '.join(gen[:4])}): 불필요 여부/접근 권한 확인 필요", b.block_id)
    if not reg_ok:
        return V(code, BAD, "기본 공유 비활성화 레지스트리(AutoShareWks=0)가 설정되지 않음", b.block_id) if re.search(r"미설정|값 없을 경우", t) \
            else interview(code, "AutoShareWks 값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD, "기본 공유와 일반 공유 폴더가 없고 AutoShareWks=0", b.block_id)


@rule("PC-05")
def pc05(R, code):
    from .windows_rules import _UNNEEDED
    t, b = _t(R, code)
    lines = [l.strip() for l in t.splitlines() if l.strip()]
    running = []
    for i, l in enumerate(lines):
        if re.search(r"불필요한 서비스가 발견", l):
            for x in lines[i + 1:]:
                if re.match(r"^[☞■※]", x):
                    break
                running.append(x)
    running += [re.sub(r"\s*서비스\s*구동\s*(중)?\s*$", "", l) for l in lines if re.search(r"서비스\s*구동\s*(중)?\s*$", l) and "미구동" not in l]
    low = {n.lower(): n for n in _UNNEEDED}
    found = list(dict.fromkeys(low[x.lower()] for x in running if x.lower() in low))
    if found:
        return V(code, BAD, f"일반적으로 불필요한 서비스가 구동 중: {', '.join(found[:8])}" + (f" 외 {len(found) - 8}개" if len(found) > 8 else ""), b.block_id)
    if any("미구동" in l for l in lines):
        return V(code, GOOD, "일반적으로 불필요한 서비스가 모두 구동 중이지 않음", b.block_id)
    return interview(code, "불필요한 서비스 구동 여부를 증거에서 확인하지 못함", b.block_id)


_MESSENGER = re.compile(r"(카카오톡|KakaoTalk|네이트온|NateOn|텔레그램|Telegram|Skype|WeChat|WhatsApp|Discord|Slack|\bLINE\b)", re.I)


@rule("PC-06")
def pc06(R, code):
    t, b = _t(R, code)
    body = [l for l in t.splitlines() if not re.search(r"사용여부\s*확인\(|※", l)]      # 점검 대상 안내 문구는 증거가 아님
    hit = sorted({m.group(1) for l in body for m in [_MESSENGER.search(l)] if m})
    if hit:
        return V(code, BAD, f"상용 메신저가 설치됨: {', '.join(hit[:4])}", b.block_id if b else "")
    pr = _reg_dword(t, "PreventRun")
    if pr and pr[-1] == 1:
        return V(code, GOOD, "Windows Messenger 실행 금지 정책(PreventRun=1)이 설정되어 있고 상용 메신저가 확인되지 않음", b.block_id)
    return interview(code, "설치된 상용 메신저 목록과 Windows Messenger 금지 정책을 증거에서 확인하지 못함: 설치 프로그램 확인 필요", b.block_id if b else "")


@rule("PC-07")
def pc07(R, code):
    t, b = _t(R, code)
    fs = re.findall(r"^\s*Volume\s+\d+\s+([A-Z])\s+.*?\s(NTFS|FAT32|FAT|exFAT|ReFS|CDFS|UDF)\s+(Partition|Removable|DVD-ROM|CD-ROM)", t, re.M)
    fs += [(d, f, "Partition") for d, f in re.findall(r"^\s*-\s*([A-Z]):[^\n]*\n(?:[^\n]*\n){0,3}?\s*File System Name\s*:\s*(\w+)", t, re.M)]
    names = re.findall(r"File System Name\s*:\s*(\w+)", t, re.I)
    fixed = [f.upper() for _, f, kind in fs if kind == "Partition"] or [n.upper() for n in names]
    if not fixed and "(OI)(CI)" in t:
        # NTFS 면 C: 드라이브 계정별 권한(ACL)이 출력된다. 파일 시스템 이름 줄이 비어도 ACL 이 있으면 NTFS
        return V(code, GOOD, "시스템 드라이브에 NTFS 접근 권한(ACL)이 설정되어 있어 NTFS 파일 시스템을 사용함(볼륨 정보는 증거에 없음)", b.block_id)
    if not fixed:
        return interview(code, "디스크 볼륨의 파일 시스템 종류를 증거에서 확인하지 못함", b.block_id if b else "")
    bad = [f for f in fixed if f in ("FAT", "FAT32")]
    if bad:
        return V(code, BAD, f"NTFS가 아닌 파일 시스템 사용: {', '.join(sorted(set(bad)))}", b.block_id)
    return V(code, GOOD, f"고정 디스크 볼륨이 모두 {'/'.join(sorted(set(fixed)))} 파일 시스템", b.block_id)


@rule("PC-08")
def pc08(R, code):
    t, b = _t(R, code)
    loaders = re.findall(r"^\s*(Windows Boot Loader|Windows Legacy OS Loader|Real-mode Boot Sector)\s*$", t, re.M)
    if not loaders and not re.search(r"Windows Boot Manager", t):
        return interview(code, "부팅 항목(bcdedit) 정보를 증거에서 확인하지 못함", b.block_id if b else "")
    if len(loaders) >= 2:
        return V(code, BAD, f"부팅 가능한 OS 항목이 {len(loaders)}개(멀티 부팅)", b.block_id)
    return V(code, GOOD, "부팅 가능한 OS 항목이 1개", b.block_id)


@rule("PC-09")
def pc09(R, code):
    t, b = _t(R, code)
    vals = _reg_dword(t, "Persistent")
    if vals:
        return V(code, GOOD if vals[0] == 0 else BAD,
                 "브라우저를 닫을 때 임시 인터넷 파일 폴더 비우기 " + ("사용(Persistent=0)" if vals[0] == 0 else "미사용(Persistent=1)"), b.block_id)
    if re.search(r"구성되지 않음|없음", t) and t.strip():
        return V(code, BAD, "임시 인터넷 파일 폴더 비우기 설정값이 없음(미사용)", b.block_id)
    return interview(code, "임시 인터넷 파일 폴더 비우기 설정을 증거에서 확인하지 못함", b.block_id if b else "")


# ------------------------------------------------------------------ 3. 패치관리
@rule("PC-10")
def pc10(R, code):
    t, b = _t(R, code)
    full = getattr(R, "text", "") or t
    m = re.search(r"Hotfix\(s\):\s*(\d+)\s*Hotfix", full)
    kbs = set(re.findall(r"\bKB\d{6,7}\b", full))
    n = int(m.group(1)) if m else len(kbs)
    if n == 0:
        return V(code, BAD, "설치된 핫픽스가 없음", b.block_id if b else "")
    return interview(code, f"핫픽스 {n}건 설치: 자동 업데이트 설정과 패치 관리 절차 수립·이행 여부 확인 필요", b.block_id if b else "")


# Windows 버전별 지원 종료일(일반 지원 기준): (빌드 정규식, 이름, 종료일)
_EOL = [
    (r"\b5\.[012]\.", "Windows XP/2003", date(2015, 7, 14)),
    (r"\b6\.0\.", "Windows Vista/2008", date(2020, 1, 14)),
    (r"\b6\.1\.", "Windows 7/2008 R2", date(2020, 1, 14)),
    (r"\b6\.2\.", "Windows 8/2012", date(2023, 10, 10)),
    (r"\b6\.3\.", "Windows 8.1/2012 R2", date(2023, 10, 10)),
    (r"\b10\.0\.(10240|10586|14393|15063|16299|17134|17763|18362|18363|19041|19042|19043|19044|19045)\b", "Windows 10", date(2025, 10, 14)),
    (r"\b10\.0\.(22000|22621)\b", "Windows 11 21H2/22H2", date(2024, 10, 8)),
    (r"\b10\.0\.22631\b", "Windows 11 23H2", date(2025, 11, 11)),
]


@rule("PC-11")
def pc11(R, code):
    t, b = _t(R, code)
    full = getattr(R, "text", "") or t
    m = re.search(r"OS Version:\s*(\S+)[^\n]*?Build\s*(\d+)", full) or re.search(r"OS 버전:\s*(\S+)[^\n]*?빌드\s*(\d+)", full)
    nm = re.search(r"OS Name:\s*(.+)", full)
    if not m:
        return interview(code, "OS 버전/빌드를 증거에서 확인하지 못함", b.block_id if b else "")
    ver = f"{m.group(1)}"
    if ver.count(".") == 2 and ver.split(".")[-1] != m.group(2):
        ver = ver
    key = ver if ver.count(".") >= 2 else f"{ver}.{m.group(2)}"
    label = (nm.group(1).strip() if nm else "Windows") + f" (버전 {key})"
    for pat, name, eol in _EOL:
        if re.search(pat, key + ".") or re.search(pat, key):
            if eol <= date.today():
                return V(code, BAD, f"{label}: {name} 지원이 {eol.isoformat()}에 종료됨", b.block_id if b else "")
            return interview(code, f"{label}: 지원 기간 내(~{eol.isoformat()}). 최신 빌드 적용 및 관리 절차 확인 필요", b.block_id if b else "")
    return interview(code, f"{label}: 지원 종료 여부는 벤더 공지와 대조해 확인 필요(최신 빌드 적용·관리 절차 포함)", b.block_id if b else "")


# ------------------------------------------------------------------ 4. 보안관리
@rule("PC-12")
def pc12(R, code):
    t, b = _t(R, code)
    full = t + "\n" + (getattr(R, "text", "") or "")
    vals = [x for x in re.findall(r"AutoAdminLogon\s+REG_SZ\s+(\d)", full, re.I)]
    if vals:
        return V(code, BAD if vals[0] == "1" else GOOD, "Windows 자동 로그인(AutoAdminLogon=" + vals[0] + ")" + (" 활성화" if vals[0] == "1" else " 비활성화"), b.block_id if b else "")
    if re.search(r"Winlogon", full) and re.search(r"AutoLogonSID|Userinit|Shell\s+REG_SZ", full):
        return V(code, GOOD, "Winlogon 키에 AutoAdminLogon 값이 없음(자동 로그인 비활성화)", b.block_id if b else "")
    return interview(code, "AutoAdminLogon 설정을 증거에서 확인하지 못함", b.block_id if b else "")


_AV_NEG = re.compile(r"설치되어 있지 않|실행되어 있지 않|미설치|미구동|미사용|존재하지 않")


@rule("PC-13")
def pc13(R, code):
    t, b = _t(R, code)
    av = r"(V3|AhnLab|알약|ALYac|바이로봇|Defender|Security Essentials|Kaspersky|Norton|Symantec|ESET|Bitdefender|McAfee|Trend)"
    pos = [l.strip() for l in t.splitlines() if re.search(av, l, re.I) and re.search(r"설치되어 있습니다|실행되어 있습니다|\bRUNNING\b|구동 중|Installed", l, re.I)
           and not _AV_NEG.search(l)]
    ver = re.findall(r"(?:V3EngineDate|EngineVersion|엔진버전)[^\n]*?(\d{4}[-./]?\d{2}[-./]?\d{2})", t)
    if pos or ver:
        return interview(code, "백신 설치가 확인됨" + (f"(엔진 날짜 {ver[0]})" if ver else "") + ": 최신 업데이트 적용 여부와 업데이트 절차 확인 필요", b.block_id if b else "")
    return interview(code, "알려진 백신(V3/알약/Defender 등)의 설치·구동 증거가 없음: 다른 백신 설치 여부 확인 필요", b.block_id if b else "")


@rule("PC-14")
def pc14(R, code):
    t, b = _t(R, code)
    on = re.search(r"^\s*ALYac realtime service|sysmonuse\s+REG_DWORD\s+(0x1|1)\b|RealTimeProtection[^\n]*(enabled|True)", t, re.I | re.M)
    if on:
        return V(code, GOOD, "백신 실시간 감시 기능이 활성화되어 있음", b.block_id)
    return interview(code, "활성화된 백신의 실시간 감시 증거가 없음: 설치된 백신의 실시간 감시 설정 확인 필요", b.block_id if b else "")


@rule("PC-15")
def pc15(R, code):
    t, b = _t(R, code)
    vals = _reg_dword(t, "EnableFirewall")
    if not vals:
        return interview(code, "Windows 방화벽 사용(EnableFirewall) 값을 증거에서 확인하지 못함(값이 없으면 기본값은 사용)", b.block_id if b else "")
    if any(v == 0 for v in vals):
        return V(code, BAD, f"Windows 방화벽 '사용 안 함' 프로필이 있음(사용 {sum(v == 1 for v in vals)}/{len(vals)})", b.block_id)
    return V(code, GOOD, f"Windows 방화벽이 확인된 {len(vals)}개 프로필에서 모두 사용", b.block_id)


@rule("PC-16")
def pc16(R, code):
    t, b = _t(R, code)
    act = _reg_dword(t, "ScreenSaveActive")
    sec = _reg_dword(t, "ScreenSaverIsSecure")
    to = _reg_dword(t, "ScreenSaveTimeOut")
    if not (act or sec or to):
        return interview(code, "화면보호기 설정값을 증거에서 확인하지 못함", b.block_id if b else "")
    bad = []
    if not act or act[0] != 1:
        bad.append("화면보호기 미설정")
    if not sec or sec[0] != 1:
        bad.append("화면보호기 해제 암호 미사용")
    if not to:
        bad.append("대기 시간 미설정")
    elif to[0] > 600:
        bad.append(f"대기 시간 {to[0]}초(600초 이하 필요)")
    if bad:
        return V(code, BAD, "화면보호기 설정 미흡: " + ", ".join(bad), b.block_id)
    return V(code, GOOD, f"화면보호기 사용, 대기 {to[0]}초, 암호 보호", b.block_id)


@rule("PC-17")
def pc17(R, code):
    t, b = _t(R, code)
    vals = _reg_dword(t, "NoDriveTypeAutoRun")
    if not vals:
        if re.search(r"NoDriveTypeAutoRun", t) or not t.strip():
            return interview(code, "NoDriveTypeAutoRun 값을 증거에서 확인하지 못함", b.block_id if b else "")
        return interview(code, "이동식 미디어 자동실행 방지 설정을 증거에서 확인하지 못함", b.block_id if b else "")
    if vals[0] == 0xFF:
        return V(code, GOOD, "모든 드라이브 유형의 자동실행이 차단됨(NoDriveTypeAutoRun=0xFF): 이동식 미디어 관리 절차는 담당자 확인", b.block_id)
    return V(code, BAD, f"자동실행 방지가 불완전함(NoDriveTypeAutoRun=0x{vals[0]:X}, 0xFF 필요)", b.block_id)


@rule("PC-18")
def pc18(R, code):
    t, b = _t(R, code)
    full = t + "\n" + (getattr(R, "text", "") or "")
    vals = _reg_dword(full, "fAllowUnsolicited")
    if vals:
        return V(code, BAD if vals[0] == 1 else GOOD, "원격 지원 제공 구성(fAllowUnsolicited=" + str(vals[0]) + ")" + (" 사용" if vals[0] == 1 else " 사용 안 함"), b.block_id if b else "")
    if re.search(r"Terminal Services\\Client|fAllowUnsolicited", full) and re.search(r"HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services", full):
        return V(code, GOOD, "원격 지원 제공 구성 정책값이 없음(구성되지 않음 = 원격 지원 사용 안 함)", b.block_id if b else "")
    return interview(code, "원격 지원(fAllowUnsolicited) 정책값을 증거에서 확인하지 못함", b.block_id if b else "")
