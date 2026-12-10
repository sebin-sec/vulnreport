"""AIX / HP-UX / Solaris 판정 룰 5: 메일 서비스(U-45~U-48)."""
import re

from .base import BAD, GOOD, perm_octal, V, interview
from .rules_legacy_unix import _ls, _t, lrule

_LATEST = {"sendmail": (8, 18, 2), "postfix": (3, 10, 7), "exim": (4, 99, 1)}


def _ver(s):
    return tuple(int(x) for x in re.findall(r"\d+", s)[:3])


def _off(t):
    send = re.search(r"Sendmail 서비스가 중지|Sendmail Service Disable", t)
    post = re.search(r"Postfix 서비스가 구동 중이지 않습니다|Postfix Service Disable", t)
    exim = re.search(r"Exim 서비스가 구동 중이지 않습니다|Exim Service Disable", t)
    return bool(send), bool(post), bool(exim)


@lrule("U-45")
def u45(R, code, b, os):
    t = _t(b)
    if all(_off(t)):
        return V(code, GOOD, "메일 서비스(sendmail/postfix/exim)를 사용하지 않음", b.block_id)
    found = {}
    m = re.search(r"Version\s+(\d+\.\d+(?:\.\d+)?)", t)
    if m and not _off(t)[0]:
        found["sendmail"] = _ver(m.group(1))
    m = re.search(r"mail_version\s*=\s*(\d+\.\d+(?:\.\d+)?)", t)
    if m:
        found["postfix"] = _ver(m.group(1))
    m = re.search(r"Exim version\s+(\d+\.\d+(?:\.\d+)?)", t)
    if m:
        found["exim"] = _ver(m.group(1))
    if not found:
        return interview(code, "메일 서비스가 동작하나 버전 정보를 증거에서 확인하지 못함", b.block_id)
    old = [f"{k} {'.'.join(map(str, v))}(최신 {'.'.join(map(str, _LATEST[k]))})" for k, v in found.items() if v < _LATEST[k]]
    if old:
        return V(code, BAD, f"메일 서비스가 최신 버전이 아님: {', '.join(old)}", b.block_id)
    return V(code, GOOD, "메일 서비스가 최신 버전임: " + ", ".join(f"{k} {'.'.join(map(str, v))}" for k, v in found.items()), b.block_id)


@lrule("U-46")
def u46(R, code, b, os):
    t = _t(b)
    s_off, p_off, e_off = _off(t)
    if s_off and p_off and e_off:
        return V(code, GOOD, "메일 서비스를 사용하지 않음", b.block_id)
    probs, ok = [], []
    if not s_off:
        po = re.search(r"PrivacyOptions\S*\s*=\s*(.+)", t)
        if po and "restrictqrun" in po.group(1):
            ok.append("sendmail restrictqrun 설정")
        elif po or re.search(r"sendmail\.cf", t):
            probs.append("sendmail PrivacyOptions 에 restrictqrun 이 없음")
    for name, path in (("postfix", "/usr/sbin/postsuper"), ("exim", "/usr/sbin/exiqgrep")):
        if (name == "postfix" and p_off) or (name == "exim" and e_off):
            continue
        got = _ls(t, path)
        if got:
            if got[0][9] == "x" or got[0][9] == "t":
                probs.append(f"{path} 에 일반 사용자 실행 권한이 있음({got[0]})")
            else:
                ok.append(f"{path} 일반 사용자 실행 권한 없음")
    if probs:
        return V(code, BAD, "; ".join(probs), b.block_id)
    if ok:
        return V(code, GOOD, "; ".join(ok), b.block_id)
    return interview(code, "일반 사용자 메일 서비스 실행 제한 설정을 증거에서 확인하지 못함", b.block_id)


@lrule("U-47")
def u47(R, code, b, os):
    t = _t(b)
    if all(_off(t)) or re.search(r"Mail Service Port \(\d+\) Disable", t) and not re.search(r"^\s*tcp\S*\s", t, re.M):
        return V(code, GOOD, "SMTP 서비스를 사용하지 않음", b.block_id)
    return interview(code, "SMTP 가 동작: 릴레이 제한 설정(sendmail/postfix/exim)의 적정성 확인 필요", b.block_id)


@lrule("U-48")
def u48(R, code, b, os):
    t = _t(b)
    if re.search(r"Mail Service Disable", t):
        return V(code, GOOD, "SMTP 서비스를 사용하지 않음", b.block_id)
    po = re.search(r"PrivacyOptions\S*\s*=\s*(.+)", t)
    if po:
        o = po.group(1)
        if ("noexpn" in o and "novrfy" in o) or "goaway" in o:
            return V(code, GOOD, "sendmail PrivacyOptions 에 noexpn, novrfy 가 설정됨", b.block_id)
        return V(code, BAD, "sendmail PrivacyOptions 에 noexpn/novrfy 가 모두 설정되어 있지 않음", b.block_id)
    if re.search(r"disable_vrfy_command\s*=\s*yes", t, re.I):
        return V(code, GOOD, "postfix disable_vrfy_command=yes 설정됨", b.block_id)
    return interview(code, "SMTP expn/vrfy 제한 설정을 증거에서 확인하지 못함", b.block_id)
