"""가상화 장비(HV-xx) 판정 룰: VMware ESXi. 기준은 KISA 2026 가이드, 증거는 esxcli/vim-cmd 출력.

증거 끝에 덧붙은 결론 문장은 쓰지 않고 esxcli·vim-cmd 출력 원문(설정값, 서비스 상태, VM 설정 키, vSwitch 정책)으로 판단한다.
"""
import re

from .base import BAD, GOOD, V, interview

HV_RULES = {}       # (제품 또는 None, 코드) -> fn(R, code, block)


def hv_rule(product, *codes):
    def deco(fn):
        for c in codes:
            HV_RULES[(product, c)] = fn
        return fn
    return deco


def _lines(b):
    """블록 전체 증거 줄(결과 파일에 적힌 모양 그대로: 소제목 줄 원문 포함)."""
    return _text(b).split("\n")


def _text(b):
    return getattr(b, "original_text", None) or b.evidence_text


def _num(s):
    m = re.search(r"-?\d+", str(s))
    return int(m.group(0)) if m else None


# ------------------------------------------------------------------ ESXi
@hv_rule("esxi", "HV-01")
def es01(R, code, b):
    m = re.search(r"Session Timeout\s*설정\s*:\s*(\d+)", _text(b))
    if not m:
        return interview(code, "HostClientSessionTimeout 설정값을 증거에서 확인하지 못함", b.block_id)
    v = int(m.group(1))
    if 0 < v <= 600:
        return V(code, GOOD, f"웹 콘솔 세션 타임아웃 {v}초(600초 이하)", b.block_id)
    return V(code, BAD, f"웹 콘솔 세션 타임아웃 {v}초(600초 이하로 설정 필요)", b.block_id)


@hv_rule("esxi", "HV-02")
def es02(R, code, b):
    t = _text(b)
    sets = []
    for name in ("sshServer", "vSphereClient"):
        rows = re.findall(rf"^\s*{name}\s+(.+)$", t, re.M)
        if rows:
            sets.append((name, rows))
    if not sets:
        if re.search(r"IP 제한 설정이 되어 있지 않음", t):
            return V(code, BAD, "SSH/vSphere Client 에 허용 IP 제한이 설정되어 있지 않음", b.block_id)
        return interview(code, "방화벽 허용 IP(allowedip) 목록을 증거에서 확인하지 못함", b.block_id)
    openall = [n for n, rows in sets if any(re.search(r"0\.0\.0\.0/0|\bAll\b", r) for r in rows)]
    if openall:
        return V(code, BAD, f"{', '.join(openall)} 허용 IP 가 전체(All, 0.0.0.0/0)로 열려 있음", b.block_id)
    return V(code, GOOD, f"{', '.join(n for n, _ in sets)} 가 지정된 IP 에서만 접근 가능하도록 제한됨", b.block_id)


@hv_rule("esxi", "HV-03")
def es03(R, code, b):
    names = re.findall(r"^\s*(\S+)\s*:\s*roleId\s*=\s*-1", _text(b), re.M)
    if not names:
        return interview(code, "관리자(roleId=-1) 권한 계정 목록을 증거에서 확인하지 못함", b.block_id)
    others = [n for n in names if n not in ("root", "dcui", "vpxuser")]
    if others:
        return V(code, GOOD, f"root 외 별도의 관리자 계정({', '.join(sorted(set(others))[:4])})으로 관리됨", b.block_id)
    return V(code, BAD, "root 계정만 관리자 권한을 가짐(별도의 관리자 계정 없음)", b.block_id)


@hv_rule("esxi", "HV-04")
def es04(R, code, b):
    accts = re.findall(r"^\s*계정\s*:\s*(\S+)", _text(b), re.M)
    return interview(code, f"계정 {len(accts)}개({', '.join(accts[:5])})의 공용/퇴사자 계정 여부는 담당자 인터뷰로 확인 필요", b.block_id) if accts \
        else interview(code, "계정 목록을 증거에서 확인하지 못함", b.block_id)


@hv_rule("esxi", "HV-05")
def es05(R, code, b):
    return interview(code, "계정별 부여된 역할(roleId)의 업무상 필요 여부는 담당자 인터뷰로 확인 필요", b.block_id)


@hv_rule("esxi", "HV-06")
def es06(R, code, b):
    t = _text(b)
    m = re.search(r"min\s*=\s*([\w,]+)", t)
    if not m:
        return interview(code, "비밀번호 품질 정책(Security.PasswordQualityControl)을 증거에서 확인하지 못함", b.block_id)
    parts = m.group(1).split(",")
    n = [(_num(x) if _num(x) is not None and x.isdigit() else None) for x in parts]
    n3 = n[3] if len(n) > 3 else None
    n4 = n[4] if len(n) > 4 else None
    if n3 is None or n4 is None or n3 < 8 or n4 < 8:
        return V(code, BAD, f"비밀번호 최소 길이 정책 min={m.group(1)}: 3종류(N3)/4종류(N4) 조합 최소 길이가 8 미만", b.block_id)
    return V(code, GOOD, f"비밀번호 최소 길이 정책 min={m.group(1)}(N3, N4 모두 8 이상)", b.block_id)


@hv_rule("esxi", "HV-07")
def es07(R, code, b):
    t = _text(b)
    f = re.search(r"AccountLockFailures[^\n]*\n\s*(\d+)\s*회", t)
    u = re.search(r"AccountUnlockTime[^\n]*\n\s*(\d+)\s*초", t)
    if not f:
        return interview(code, "계정 잠금 임계값(Security.AccountLockFailures)을 증거에서 확인하지 못함", b.block_id)
    fv = int(f.group(1))
    if fv == 0 or fv > 5:
        return V(code, BAD, f"계정 잠금 임계값 {fv}회(0이거나 5회 초과)", b.block_id)
    if u and int(u.group(1)) < 600:
        return V(code, BAD, f"계정 잠금 임계값 {fv}회이나 잠금 해제 시간이 {u.group(1)}초(600초 미만)", b.block_id)
    return V(code, GOOD, f"계정 잠금 임계값 {fv}회" + (f", 잠금 해제 시간 {u.group(1)}초" if u else ""), b.block_id)


@hv_rule("esxi", "HV-08")
def es08(R, code, b):
    t = _text(b)
    wm = re.search(r"Annotations\.WelcomeMessage[^\n]*\n(?:.*\n)*?\s*value\s*=\s*\"([^\"]*)\"", t)
    msgs = []
    if wm and wm.group(1).strip():
        msgs.append(wm.group(1))
    motd = re.search(r"/etc/motd[^\n]*\n(.*?)(?=\n\s*2\))", t, re.S)
    if motd and motd.group(1).strip():
        msgs.append(motd.group(1).strip())
    banner = re.search(r"배너값 설정 경로\s*:\s*(\S*)\n(.*?)(?=\n\s*3\))", t, re.S)
    if banner and banner.group(2).strip():
        msgs.append(banner.group(2).strip())
    issue = re.search(r"/etc/issue[^\n]*\n(.*)", t, re.S)
    if issue and issue.group(1).strip() and "설정값 없음" not in issue.group(1):
        msgs.append(issue.group(1).strip())
    if not msgs:
        return V(code, BAD, "시스템 사용 주의사항(WelcomeMessage, motd, SSH 배너, issue)이 설정되어 있지 않음", b.block_id)
    if any(re.search(r"ESXi\s*\d|VMware|\bversion\b|\d+\.\d+\.\d+", m, re.I) for m in msgs):
        return V(code, BAD, "시스템 사용 주의사항 문구에 시스템 버전 정보가 노출됨", b.block_id)
    return V(code, GOOD, "시스템 사용 주의사항이 설정되어 있고 버전 정보가 노출되지 않음", b.block_id)


@hv_rule("esxi", "HV-09")
def es09(R, code, b):
    t = _text(b)
    en = re.search(r"Enabled\s*:\s*(true|false)", t, re.I)
    srv = re.search(r"Servers?[ 	]*:[ 	]*(.+)", t)
    s = srv.group(1).strip() if srv else ""
    if en and en.group(1).lower() == "true" and s and s not in ("[]", "''"):
        return V(code, GOOD, f"NTP 가 활성화되어 있고 서버({s[:40]})가 설정됨", b.block_id)
    if en or srv:
        return V(code, BAD, "NTP 서버와 시각 동기화가 설정되어 있지 않음(비활성 또는 서버 없음)", b.block_id)
    return interview(code, "NTP 설정을 증거에서 확인하지 못함", b.block_id)


@hv_rule("esxi", "HV-10")
def es10(R, code, b):
    t = _text(b)
    m = re.search(r"Communities[ 	]*:[ 	]*(.*)", t)
    if not m:
        return interview(code, "SNMP Community String 설정을 증거에서 확인하지 못함", b.block_id)
    comms = [c.strip() for c in re.split(r"[,\s]+", m.group(1)) if c.strip() and c.strip() not in ("''", "[]", "<none>")]
    en = re.search(r"Enable\s*:\s*(true|false)", t, re.I)
    if not comms:
        return V(code, GOOD, "SNMP Community String 이 설정되어 있지 않음(v1/v2c 미사용)" + (f", SNMP 사용 {en.group(1)}" if en else ""), b.block_id)
    weak = [c for c in comms if c.lower() in ("public", "private", "admin", "default") or len(c) < 10
            or not (re.search(r"[A-Za-z]", c) and re.search(r"\d", c) and re.search(r"[^A-Za-z0-9]", c))]
    if weak:
        return V(code, BAD, f"SNMP Community String 이 복잡도(10자 이상 영문+숫자+특수문자)를 만족하지 않음: {', '.join(weak[:3])}", b.block_id)
    return V(code, GOOD, f"SNMP Community String {len(comms)}개가 복잡도를 만족함", b.block_id)


@hv_rule("esxi", "HV-11")
def es11(R, code, b):
    t = _text(b)
    m = re.search(r"value\s*=\s*(true|false)", t, re.I)
    if not m:
        return interview(code, "MOB(enableMob) 설정값을 증거에서 확인하지 못함", b.block_id)
    return V(code, GOOD if m.group(1).lower() == "false" else BAD, "MOB(Managed Object Browser) " + ("비활성화(false)" if m.group(1).lower() == "false" else "활성화(true)"), b.block_id)


@hv_rule("esxi", "HV-12")
def es12(R, code, b):
    t = _text(b)
    if re.search(r"not running|is not running|stopped", t, re.I):
        return V(code, GOOD, "ESXi Shell 서비스가 실행 중이지 않음", b.block_id)
    if re.search(r"is running|running", t, re.I):
        return V(code, BAD, "ESXi Shell 서비스가 실행 중임", b.block_id)
    return interview(code, "ESXi Shell 상태를 증거에서 확인하지 못함", b.block_id)


@hv_rule("esxi", "HV-13")
def es13(R, code, b):
    m = re.search(r"value\s*=\s*(\d+)", _text(b))
    if not m:
        return interview(code, "ESXiShellInteractiveTimeOut 값을 증거에서 확인하지 못함", b.block_id)
    v = int(m.group(1))
    if 0 < v <= 600:
        return V(code, GOOD, f"ESXi Shell 세션 타임아웃 {v}초(600 이하)", b.block_id)
    return V(code, BAD, f"ESXi Shell 세션 타임아웃 {v}초(0이거나 600 초과)", b.block_id)


@hv_rule("esxi", "HV-14")
def es14(R, code, b):
    m = re.search(r"Remote Host[ 	]*:[ 	]*(.*)", _text(b))
    if not m:
        return interview(code, "원격 로그 서버(Remote Host) 설정을 증거에서 확인하지 못함", b.block_id)
    v = m.group(1).strip()
    if v and v not in ("<none>", "none", "''", "[]"):
        return V(code, GOOD, f"원격 로그 서버가 설정됨({v[:50]})", b.block_id)
    return V(code, BAD, "원격 로그 서버(Remote Host)가 설정되어 있지 않음", b.block_id)


@hv_rule("esxi", "HV-15")
def es15(R, code, b):
    m = re.search(r"value\s*=\s*\"?(\w+)\"?", _text(b))
    if not m:
        return interview(code, "로그 레벨(Config.HostAgent.log.level)을 증거에서 확인하지 못함", b.block_id)
    lv = m.group(1).lower()
    if lv in ("none", "quiet", "panic"):
        return V(code, BAD, f"로그 레벨 {lv}: 필요한 로그가 기록되지 않음", b.block_id)
    if lv in ("info", "verbose", "trivia", "warning", "error"):
        return V(code, GOOD if lv in ("info", "verbose", "trivia") else BAD, f"로그 레벨 {lv}" + ("" if lv in ("info", "verbose", "trivia") else "(정보 로그가 기록되지 않음)"), b.block_id)
    return interview(code, f"로그 레벨 {lv}: 내부 정책 부합 여부 확인 필요", b.block_id)


@hv_rule("esxi", "HV-16")
def es16(R, code, b):
    t = _text(b)
    pers = re.search(r"Local Log Output Is Persistent\s*:\s*(true|false)", t, re.I)
    path = re.search(r"Local Log Output\s*:\s*(\S+)", t)
    if not path and not pers:
        return interview(code, "로그 파일 저장 경로를 증거에서 확인하지 못함", b.block_id)
    p = path.group(1) if path else ""
    volatile = bool(re.match(r"^/(scratch|tmp|var/tmp|run|dev/shm|dev/pts)\b", p)) and "/vmfs/volumes" not in p
    if pers and pers.group(1).lower() == "true" and not volatile:
        return V(code, GOOD, f"로그가 비휘발성 경로({p})에 저장됨", b.block_id)
    if (pers and pers.group(1).lower() == "false") or volatile:
        return V(code, BAD, f"로그가 휘발성 경로({p})에 저장됨", b.block_id)
    return interview(code, f"로그 경로 {p}: 비휘발성 여부 확인 필요", b.block_id)


@hv_rule("esxi", "HV-17")
def es17(R, code, b):
    t = _text(b)
    net = re.search(r"Enabled\s*:\s*(true|false)", t, re.I)
    part = re.search(r"Active\s*:\s*(\S+)", t)
    if (net and net.group(1).lower() == "true") or (part and part.group(1) not in ("", "n/a", "N/A")):
        return V(code, GOOD, "코어 덤프(네트워크 또는 로컬 파티션) 수집이 활성화됨", b.block_id)
    if net or part is not None or re.search(r"Configured\s*:", t):
        return V(code, BAD, "코어 덤프 수집이 비활성화되어 있음", b.block_id)
    return interview(code, "코어 덤프 설정을 증거에서 확인하지 못함", b.block_id)


def _per_vm(b):
    """'VM ID : n / VM Name : x' 구분으로 나눈 VM 별 텍스트 목록 -> [(이름, 텍스트)]"""
    t = _text(b)
    parts = re.split(r"^\s*VM ID\s*:\s*\d+\s*$", t, flags=re.M)
    out = []
    for p in parts[1:]:
        m = re.search(r"VM Name\s*:\s*(.+)", p)
        out.append(((m.group(1).strip() if m else "?"), p))
    return out


def _vm_key(text, key):
    """'key = "isolation..."' 다음 줄의 value. 없으면 None."""
    m = re.search(rf'key\s*=\s*"{re.escape(key)}"[^\n]*\n\s*value\s*=\s*"?(\w+)"?', text)
    return m.group(1).lower() if m else None


@hv_rule("esxi", "HV-18")
def es18(R, code, b):
    vms = _per_vm(b)
    if not vms:
        return interview(code, "가상 머신 목록/설정을 증거에서 확인하지 못함(가상 머신이 없을 수 있음)", b.block_id)
    bad = [n for n, t in vms if _vm_key(t, "isolation.device.edit.disable") != "true"]
    if bad:
        return V(code, BAD, f"장치 변경 방지(isolation.device.edit.disable=true)가 설정되지 않은 가상 머신 {len(bad)}대: {', '.join(bad[:3])}", b.block_id)
    return V(code, GOOD, f"가상 머신 {len(vms)}대 모두 장치 변경 방지(isolation.device.edit.disable=true)가 설정됨", b.block_id)


@hv_rule("esxi", "HV-19")
def es19(R, code, b):
    vms = _per_vm(b)
    if not vms:
        return interview(code, "가상 머신 장치 목록을 증거에서 확인하지 못함(가상 머신이 없을 수 있음)", b.block_id)
    found = []
    for n, t in vms:
        for dev in ("VirtualFloppy", "VirtualCdrom", "VirtualParallelPort", "VirtualSerialPort", "VirtualUSBController"):
            # 장치 머리 줄은 '[VirtualCdrom]' 또는 대괄호 없이 'VirtualCdrom' 한 줄(소제목으로 읽힌 경우)
            m = re.search(rf"(?:\[{dev}\]|^[ \t]*{dev}[ \t]*$)(?!\s*장치 없음)(.*?)(?=\n\s*\[?Virtual\w*\]?[ \t]*(?:$|장치)|\Z)", t, re.S | re.M)
            if m and not re.search(r"장치 없음", m.group(0)[:40]):
                conn = re.findall(r"(?:startConnected|connected)\s*=\s*(true|false)", m.group(1))
                if any(c == "true" for c in conn) or not conn:
                    found.append(f"{n}:{dev.replace('Virtual', '')}")
    if found:
        return V(code, BAD, f"불필요한 장치가 가상 머신에 연결됨: {', '.join(found[:4])}", b.block_id)
    return V(code, GOOD, f"가상 머신 {len(vms)}대에 연결된 불필요한 장치(플로피, CD-ROM, 병렬/직렬 포트, USB)가 없음", b.block_id)


def _vm_keys_rule(keys, label):
    def fn(R, code, b):
        vms = _per_vm(b)
        if not vms:
            return interview(code, "가상 머신 설정을 증거에서 확인하지 못함(가상 머신이 없을 수 있음)", b.block_id)
        bad = []
        for n, t in vms:
            for k, want in keys:
                if _vm_key(t, k) != want:
                    bad.append(f"{n}")
                    break
        if bad:
            return V(code, BAD, f"{label}이 비활성화되지 않은 가상 머신 {len(bad)}대: {', '.join(bad[:3])}", b.block_id)
        return V(code, GOOD, f"가상 머신 {len(vms)}대 모두 {label}이 비활성화됨", b.block_id)
    return fn


HV_RULES[("esxi", "HV-20")] = _vm_keys_rule([("isolation.tools.copy.disable", "true"), ("isolation.tools.paste.disable", "true")], "콘솔 복사/붙여넣기")
HV_RULES[("esxi", "HV-21")] = _vm_keys_rule([("isolation.tools.dnd.disable", "true")], "콘솔 드래그 앤 드롭")


def _vswitch_rule(label_re, label):
    def fn(R, code, b):
        t = _text(b)
        blocks = re.split(r"^\s*vSwitch Name\s*:\s*", t, flags=re.M)[1:]
        if not blocks:
            return interview(code, "가상 스위치 보안 정책을 증거에서 확인하지 못함", b.block_id)
        bad, ok = [], 0
        for blk in blocks:
            name = blk.split("\n", 1)[0].strip()
            m = re.search(label_re + r"\s*:\s*(true|false)", blk, re.I)
            if not m:
                continue
            if m.group(1).lower() == "true":
                bad.append(name)
            else:
                ok += 1
        if bad:
            return V(code, BAD, f"{label} 정책이 허용(true)으로 설정된 가상 스위치: {', '.join(bad)}", b.block_id)
        if ok:
            return V(code, GOOD, f"가상 스위치 {ok}개 모두 {label} 정책이 거부(false)로 설정됨", b.block_id)
        return interview(code, "가상 스위치 보안 정책 값을 증거에서 확인하지 못함", b.block_id)
    return fn


HV_RULES[("esxi", "HV-22")] = _vswitch_rule(r"Allow MAC Address Change", "MAC 주소 변경")
HV_RULES[("esxi", "HV-23")] = _vswitch_rule(r"Allow Promiscuous", "무차별(Promiscuous) 모드")
HV_RULES[("esxi", "HV-24")] = _vswitch_rule(r"Allow Forged Transmits", "위조 전송(Forged Transmits)")


@hv_rule(None, "HV-25")
def hv25(R, code, b):
    t = _text(b)
    m = re.search(r"(?:ESXi|vCenter|XenServer|Xen|libvirt|QEMU|qemu-kvm|Version|버전)[^\n]*\d+\.\d+[^\n]*", t, re.I) or re.search(r"[^\n]*\d+\.\d+\.\d+[^\n]*", t)
    ver = m.group(0).strip()[:80] if m else ""
    return interview(code, (f"버전 {ver}: " if ver else "") + "최신 보안 패치 적용 여부와 패치 관리 절차는 벤더 공지와 대조·인터뷰로 확인 필요", b.block_id)
