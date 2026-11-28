"""결과 파일에서 자산 정보(호스트명/IP/OS, DBMS 이름·버전)를 뽑는다. 자산목록 없이 보고서를 만들 때 자산 시트를 채우는 데 쓴다.

머리글(Hostname:/IP:/OS:)을 우선 쓰고, 없으면 본문의 일반 명령 출력(uname, ifconfig/ip, os-release, ipconfig, systeminfo)에서,
그래도 없으면 파일명('호스트_IP_날짜', '호스트-mysql-...')에서 찾는다. 찾지 못한 값은 None 이다(추측해서 채우지 않는다).
"""
import os
import re

from .detect import _load
from .generic import DBMS_LABELS


def _from_filename(path: str):
    base = os.path.basename(path)
    host = ip = None
    m = re.search(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", base)
    if m:
        ip = m.group(1)
    m = re.match(r"^(?:\d+[._-])?([A-Za-z][\w.]*?)[-_](?:\d{1,3}(?:\.\d{1,3}){3}|oracle|mysql|pgsql|postgresql|mssql|mongo\w*|cubrid)(?![A-Za-z])", base, re.I)
    if m:
        host = m.group(1)
    return host, ip


def sysinfo(path: str) -> dict:
    r, _err = _load(path)
    host = ip_list = os_ver = None
    out = {"hostname": None, "ips": [], "os": None}
    if r is not None:
        host, ip_list, os_ver = r.hostname, list(getattr(r, "ips", []) or []), r.os_version
        if r.platform == "db":
            label = DBMS_LABELS.get(getattr(r, "dbms", None))
            ver = getattr(r, "db_version", None)
            if label and ver:
                ver = re.sub(r"^" + re.escape(label) + r"\s*", "", ver, flags=re.I).strip() or ver
            # DBMS 결과에서 '버전' 칸은 DBMS 버전을 뜻한다(OS 가 아니라)
            os_ver = ver or os_ver
            out["dbms"] = getattr(r, "dbms", None)
            out["dbms_label"] = label
    fh, fip = _from_filename(path)
    out["hostname"] = host or fh
    out["ips"] = ip_list or ([fip] if fip else [])
    out["os"] = os_ver
    return out
