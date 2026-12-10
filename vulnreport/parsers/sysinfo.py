"""결과 파일에서 자산 정보(호스트명/IP/OS, DBMS·웹·가상화 제품, 네트워크 장비 제조사·모델)를 뽑는다.
자산목록 없이 보고서를 만들 때 자산 시트를 채우는 데 쓴다.

머리글(Hostname:/IP:/OS:)을 우선 쓰고, 없으면 본문의 일반 명령 출력(uname, ifconfig/ip, os-release, ipconfig, systeminfo)에서,
그래도 없으면 파일명('호스트_IP_날짜', '호스트-mysql-...', '호스트_날짜_시각_제품')에서 찾는다. 찾지 못한 값은 None 이다(추측해서 채우지 않는다).
"""
import os
import re

from .detect import _load
from .generic import DBMS_LABELS

_NET_VENDOR = {"cisco": "Cisco", "juniper": "Juniper", "alteon": "Radware", "piolink": "Piolink", "passport": "Nortel(Passport)"}
_PRODUCT_WORDS = r"oracle|mysql|pgsql|postgresql|mssql|mongo\w*|cubrid|altibase|tibero|apache|httpd|tomcat|nginx|iis|jeus|webtob|esxi|vcenter|xenserver|kvm"


def _from_filename(path: str):
    base = os.path.basename(path)
    host = ip = None
    m = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", base)
    if m:
        ip = m.group(1)
    m = re.match(r"^(?:\d+[._-])?([A-Za-z][\w.-]*?)[-_](?:\d{1,3}(?:\.\d{1,3}){3}|(?:20\d{6}[-_.]?(?:\d{4,6}[-_.])?)?(?:" + _PRODUCT_WORDS + r"))(?![A-Za-z])", base, re.I)
    if m:
        host = re.sub(r"(?:[_.-]20\d{6}(?:[_.-]\d{4,6})?)+$", "", m.group(1)) or m.group(1)   # 호스트_날짜_시각_제품
    return host, ip


def _net_model(r):
    """설정 파일에 함께 담긴 장비 모델명(show version / show inventory 출력, Alteon 덤프 머리글). 없으면 None."""
    m = getattr(getattr(r, "cfg", None), "model", None)
    if m:
        return m
    text = getattr(getattr(r, "cfg", None), "raw", "") or ""
    for pat in (r"^\s*Model [Nn]umber\s*:\s*(\S+)", r"^[Cc]isco (\S+) \(.*\) processor", r"^Model:\s*(\S+)", r'PID:\s*([\w-]+)\s*,'):
        mm = re.search(pat, text, re.M)
        if mm:
            return mm.group(1)
    return None


def sysinfo(path: str) -> dict:
    r, _err = _load(path)
    host = ip_list = os_ver = None
    out = {"hostname": None, "ips": [], "os": None}
    if r is not None:
        host, os_ver = r.hostname, r.os_version
        ip_list = list(getattr(r, "ips", None) or ([r.ip] if getattr(r, "ip", None) else []))
        pf = getattr(r, "platform", None)
        if pf == "db":
            label = DBMS_LABELS.get(getattr(r, "dbms", None))
            ver = getattr(r, "db_version", None)
            if label and ver:
                ver = re.sub(r"^" + re.escape(label) + r"\s*", "", ver, flags=re.I).strip() or ver
            # DBMS 결과에서 '버전' 칸은 DBMS 버전을 뜻한다(OS 가 아니라)
            os_ver = ver or os_ver
            out["dbms"] = getattr(r, "dbms", None)
            out["dbms_label"] = label
        elif pf in ("web", "hv", "net"):
            from ..data import kisa_hv, kisa_net, kisa_web
            labels = {"web": kisa_web.PRODUCT_LABEL, "hv": kisa_hv.PRODUCT_LABEL, "net": kisa_net.PRODUCT_LABEL}[pf]
            out["dbms_label"] = labels.get(getattr(r, "product", None))      # 자산 시트의 Platform 칸(제품 이름)
            if pf == "net":
                out["vendor"] = _NET_VENDOR.get(getattr(r, "product", None))
                out["model"] = _net_model(r)
    fh, fip = _from_filename(path)
    out["hostname"] = host or fh
    out["ips"] = ip_list or ([fip] if fip else [])
    out["os"] = os_ver
    return out
