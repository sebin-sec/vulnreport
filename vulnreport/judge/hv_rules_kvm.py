"""KVM / XenServer(둘 다 Linux 기반) 판정 룰. 점검 기준 값(TMOUT 600초, PASS_MAX_DAYS 90, faillock deny 5회·unlock 120초 등)을
따르고, 결과 파일의 설정 원문과 관찰 문구('설정됨/없음')로 판단한다. 양호/취약 결론 문장은 쓰지 않는다."""
import re

from .base import BAD, GOOD, V, interview
from .hv_rules import HV_RULES, _text, hv_rule


def _both(*codes):
    """KVM 과 XenServer 에 같은 룰을 등록한다."""
    def deco(fn):
        for c in codes:
            HV_RULES[("kvm", c)] = fn
            HV_RULES[("xenserver", c)] = fn
        return fn
    return deco


@_both("HV-01")
def lx01(R, code, b):
    t = _text(b)
    vals = [int(x) for x in re.findall(r"TMOUT\s*(?:값)?\s*[:=]\s*(\d+)", t)] + [int(x) for x in re.findall(r"TMOUT=(\d+)\s*초", t)]
    if not vals:
        if re.search(r"TMOUT[^\n]*(미설정|존재하지 않음)", t):
            return V(code, BAD, "TMOUT(세션 타임아웃)이 설정되어 있지 않음", b.block_id)
        return interview(code, "TMOUT 설정을 증거에서 확인하지 못함", b.block_id)
    v = vals[-1]
    if 0 < v <= 600:
        return V(code, GOOD, f"TMOUT {v}초(600초 이하)", b.block_id)
    return V(code, BAD, f"TMOUT {v}초(0이거나 600초 초과)", b.block_id)


@_both("HV-02")
def lx02(R, code, b):
    t = _text(b)
    restricted = re.search(r"(Source IP|Rich Rule|특정 IP 기반 SSH)[^\n]*(확인됨|있음)|hosts\.allow 내 sshd 제한 설정 존재|sshd_config 접근 제한 설정 확인됨|AllowUsers|AllowGroups", t)
    if restricted and not re.search(r"제한 설정이 없어 전체 IP 허용", t):
        return V(code, GOOD, "SSH 접근이 방화벽 규칙/TCP Wrapper/sshd_config 로 특정 IP 또는 사용자에 제한됨", b.block_id)
    if re.search(r"Any Open|전체 IP 허용|제한 설정 없음|미사용", t):
        return V(code, BAD, "SSH 접근을 허용된 IP 로 제한하는 설정이 없음(전체 허용)", b.block_id)
    return interview(code, "SSH 접근 제한 설정을 증거에서 확인하지 못함", b.block_id)


@_both("HV-04")
def lx04(R, code, b):
    sus = re.search(r"의심 계정 발견\s*:\s*(.+)", _text(b))
    if sus:
        return V(code, BAD, f"공용/테스트로 의심되는 계정이 존재함: {sus.group(1).strip()[:60]}", b.block_id)
    return interview(code, "로그인 가능 계정과 퇴사자·공용 계정 여부는 담당자 인터뷰로 확인 필요", b.block_id)


@_both("HV-05")
def lx05(R, code, b):
    t = _text(b)
    users = re.findall(r"계정 '(\S+)' (?:가 관리자 그룹|는 sudo)|root 외 sudo 권한 보유 계정 존재|\*\s+(\w+)\s*$", t, re.M)
    if re.search(r"관리자 권한이 부여된 일반 계정이 존재함|root 외 sudo 권한 보유 계정 존재|\[주의\] 계정", t):
        return V(code, BAD, "root 외 일반 계정에 관리자 그룹/sudo 권한이 부여되어 있음", b.block_id)
    if re.search(r"불필요한 관리자 권한이 부여되지 않음|불필요한 sudo 권한 계정 없음", t):
        return V(code, GOOD, "root 외 일반 계정에 불필요한 관리자 권한이 없음", b.block_id)
    return interview(code, "계정별 권한의 업무상 필요 여부는 담당자 인터뷰로 확인 필요", b.block_id)


@_both("HV-06")
def lx06(R, code, b):
    t = _text(b)
    mx = re.search(r"PASS_MAX_DAYS\s*:\s*(\d+)", t)
    mn = re.search(r"PASS_MIN_DAYS\s*:\s*(\d+)", t)
    ml = re.search(r"minlen\s*=\s*(\d+)", t)
    if not (mx or mn or ml):
        return interview(code, "비밀번호 정책(login.defs, pwquality)을 증거에서 확인하지 못함", b.block_id)
    probs = []
    if not mx or int(mx.group(1)) > 90 or int(mx.group(1)) == 0:
        probs.append(f"최대 사용 기간 {mx.group(1) if mx else '미설정'}일(90일 이하 필요)")
    if not mn or int(mn.group(1)) < 1:
        probs.append(f"최소 사용 기간 {mn.group(1) if mn else '미설정'}일(1일 이상 필요)")
    if not ml or int(ml.group(1)) < 8:
        probs.append(f"최소 길이 {ml.group(1) if ml else '미설정'}(8자 이상 필요)")
    if probs:
        return V(code, BAD, "비밀번호 관리 정책 미흡: " + "; ".join(probs), b.block_id)
    return V(code, GOOD, f"비밀번호 정책 적용(최대 {mx.group(1)}일, 최소 {mn.group(1)}일, 최소 길이 {ml.group(1)})", b.block_id)


@_both("HV-07")
def lx07(R, code, b):
    t = _text(b)
    if re.search(r"잠금 모듈\(faillock/tally\)이 발견되지 않음", t):
        return V(code, BAD, "PAM 에 계정 잠금 모듈(faillock/tally)이 적용되어 있지 않음", b.block_id)
    d = re.search(r"\bdeny\s*=\s*(\d+)", t)
    u = re.search(r"unlock_time\s*=\s*(\d+)", t)
    if not d:
        if re.search(r"주석 처리됨|파일 없음|미존재", t):
            return V(code, BAD, "계정 잠금 임계값(deny)이 설정되어 있지 않음(기본값 사용)", b.block_id)
        return interview(code, "계정 잠금 임계값(deny)을 증거에서 확인하지 못함", b.block_id)
    dv = int(d.group(1))
    if dv == 0 or dv > 5:
        return V(code, BAD, f"계정 잠금 임계값 {dv}회(0이거나 5회 초과)", b.block_id)
    if not u or int(u.group(1)) < 120:
        return V(code, BAD, f"계정 잠금 임계값 {dv}회이나 잠금 해제 시간(unlock_time)이 {u.group(1) + '초' if u else '미설정'}(120초 이상 필요)", b.block_id)
    return V(code, GOOD, f"계정 잠금 임계값 {dv}회, 잠금 해제 시간 {u.group(1)}초", b.block_id)


@_both("HV-08")
def lx08(R, code, b):
    t = _text(b)
    contents = []
    for sec in re.split(r"^\s*\[\d\]", t, flags=re.M)[1:]:
        if re.search(r"미설정|파일 없음|내용 없음|존재하지 않음", sec.split("\n", 1)[0] + (sec.split("\n")[1] if len(sec.split("\n")) > 1 else "")) and "파일 내용" not in sec:
            continue
        body = sec.split("파일 내용:", 1)[-1] if "파일 내용" in sec else ""
        body = "\n".join(l for l in body.split("\n") if l.strip() and not re.match(r"^\s*(※|-|\d\.)", l))
        if body.strip():
            contents.append(body)
    if not contents:
        return V(code, BAD, "로그인 경고 메시지(SSH 배너, issue, issue.net, motd)가 설정되어 있지 않음", b.block_id)
    if any(re.search(r"\\[SrmvnsO]|\bCentOS\b|\bRed Hat\b|\bUbuntu\b|\bXenServer\b|\d+\.\d+\.\d+", c) for c in contents):
        return V(code, BAD, "경고 메시지에 OS/버전 정보가 노출됨", b.block_id)
    return V(code, GOOD, "로그인 경고 메시지가 설정되어 있고 버전 정보가 노출되지 않음", b.block_id)


@_both("HV-09")
def lx09(R, code, b):
    t = _text(b)
    if re.search(r"(chronyd|ntpd) 실행 중|NTP 서버 설정 존재", t) and not re.search(r"동기화 비정상", t):
        return V(code, GOOD, "NTP 서비스가 실행 중이고 시각 동기화 서버가 설정됨", b.block_id)
    if re.search(r"실행 중인 NTP 서비스\(chronyd/ntpd\)가 없음|NTP 서버 설정이 존재하지 않음|동기화 비정상|실행 중인 동기화 도구 없음", t):
        return V(code, BAD, "NTP 서버와의 시각 동기화가 설정되어 있지 않음", b.block_id)
    return interview(code, "NTP 동기화 상태를 증거에서 확인하지 못함", b.block_id)


@_both("HV-10")
def lx10(R, code, b):
    t = _text(b)
    if re.search(r"SNMP 서비스가 비활성화", t):
        return V(code, GOOD, "SNMP 서비스를 사용하지 않음", b.block_id)
    comms = re.findall(r"비밀번호\s*:\s*(\S+)\s*\(Community String\)", t) + re.findall(r"(?:rocommunity|rwcommunity)\s+(\S+)", t)
    if comms:
        weak = [c for c in comms if c.lower() in ("public", "private", "admin") or len(c) < 10
                or not (re.search(r"[A-Za-z]", c) and re.search(r"\d", c) and re.search(r"[^A-Za-z0-9]", c))]
        if weak:
            return V(code, BAD, f"SNMP Community String 이 복잡도를 만족하지 않음: {', '.join(weak[:3])}", b.block_id)
        return V(code, GOOD, f"SNMP Community String {len(comms)}개가 복잡도를 만족함", b.block_id)
    if re.search(r"SNMP v3 사용중", t) and not re.search(r"v1/v2c? 설정", t):
        return V(code, GOOD, "SNMP v3 만 사용함(Community String 미사용)", b.block_id)
    return interview(code, "SNMP Community String 설정을 증거에서 확인하지 못함", b.block_id)


@hv_rule("kvm", "HV-14")
def kvm14(R, code, b):
    t = _text(b)
    if re.search(r"설정 탐지\s*:", t):
        return V(code, GOOD, "rsyslog 에 원격 로그 서버 전송 설정이 있음", b.block_id)
    if re.search(r"원격 전송 설정\(syslog server 주소\)이 발견되지 않음", t):
        return V(code, BAD, "원격 로그 서버 전송 설정이 없음", b.block_id)
    return interview(code, "원격 로그 서버 설정을 증거에서 확인하지 못함", b.block_id)


@hv_rule("kvm", "HV-15")
def kvm15(R, code, b):
    t = _text(b)
    st = re.search(r"libvirtd 서비스 상태\s*:\s*(\w+)", t)
    lv = re.search(r"설정된 로그 레벨\s*:\s*(\d)", t)
    if st and st.group(1) != "active":
        return V(code, BAD, f"libvirtd 서비스가 {st.group(1)} 상태라 로그가 기록되지 않음", b.block_id)
    if re.search(r"로그 파일\([^)]*\)이 존재하지 않음", t):
        return V(code, BAD, "libvirt 로그 파일이 존재하지 않음", b.block_id)
    level = int(lv.group(1)) if lv else (3 if re.search(r"log_level 설정 없음", t) else None)
    if level is None:
        return interview(code, "libvirt 로그 레벨을 증거에서 확인하지 못함", b.block_id)
    if level <= 3:
        return V(code, GOOD, f"libvirt 로그 레벨 {level}(WARNING 이상 기록)" + ("(기본값)" if not lv else ""), b.block_id)
    return V(code, BAD, f"libvirt 로그 레벨 {level}: 경고 이상의 로그가 기록되지 않음", b.block_id)
