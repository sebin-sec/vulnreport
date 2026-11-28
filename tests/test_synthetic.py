"""합성 데이터만으로 결과 파일 읽기 -> 판정 -> 엑셀 입력(서식 보존 XML 패치) -> 웹 UI 폴더 처리를 검증하는 테스트.

실행: python tests/test_synthetic.py        (외부 파일/양식 불필요, 임시 폴더만 사용)

결과 파일은 형식을 맞춰 고쳐 쓰지 않아도 읽혀야 한다: 항목 코드(U-01, W-02, D-03 …)나 KISA 항목 이름만 있으면 된다.
아래 샘플은 서로 다른 모양(대괄호 머리, 코드만 있는 구분선 머리, 이름만 있는 머리, 태그 묶음, DBMS 질의 출력)으로 일부러 흩어 놓았다.
"""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import openpyxl  # noqa: E402

from vulnreport import web  # noqa: E402
from vulnreport.data.kisa_db import ITEMS as DB_ITEMS  # noqa: E402
from vulnreport.data.kisa_unix import NAMES_2026  # noqa: E402
from vulnreport.data.kisa_windows import ITEMS as WIN_ITEMS  # noqa: E402
from vulnreport.judge.db_kisa import judge as judge_db  # noqa: E402
from vulnreport.judge.linux_kisa import judge as judge_linux  # noqa: E402
from vulnreport.judge.windows_kisa import judge as judge_win  # noqa: E402
from vulnreport.parsers.detect import detect_platform, parse_any  # noqa: E402
from vulnreport.parsers.sysinfo import sysinfo  # noqa: E402
from vulnreport.report_fill import build_report  # noqa: E402

FAILS = []


def check(ok, msg):
    print(("  OK   " if ok else "  FAIL ") + msg)
    if not ok:
        FAILS.append(msg)


tmp = tempfile.mkdtemp()

# ---------------------------------------------------------------- 합성 결과 파일(서로 다른 모양)
# 1) 대괄호 머리 + 머리글
LINUX_BRACKET = """Hostname: demo-linux
IP: 192.0.2.10
OS: Ubuntu 22.04.5 LTS

[U-65] NTP 및 시각 동기화 설정
# cat /etc/chrony.conf
server 192.0.2.10 iburst

[U-52] Telnet 서비스 비활성화
# ps -ef | grep telnet
# ss -ltn
LISTEN 0 128 0.0.0.0:22 0.0.0.0:*

[U-34] Finger 서비스 비활성화
# ss -ltn
LISTEN 0 128 0.0.0.0:79 0.0.0.0:*
"""

# 2) 코드만 있는 머리 줄(구분선으로 장식) + 판정 문구가 섞인 결과
LINUX_CODE_LINES = """========================================
U_18  /etc/shadow 파일 소유자 및 권한 설정
========================================
기준: 소유자 root, 권한 400 이하이면 양호
현황
-rw-r--r--. 1 root root 1307 Jan  1 00:00 /etc/shadow
결론: 취약함

========================================
U_16  /etc/passwd 파일 소유자 및 권한 설정
========================================
-rw-r--r--. 1 root root 2600 Jan  1 00:00 /etc/passwd

========================================
U_19  /etc/hosts 파일 소유자 및 권한 설정
========================================
-rw-r--r--. 1 root root 158 Jan  1 00:00 /etc/hosts
"""

# 3) 코드 없이 항목 이름만 있는 머리(구판 이름 포함)
LINUX_TITLES = """######################################################################
패스워드 파일 보호
######################################################################
root:$6$abcdefgh$0123456789abcdefghijklmnop:19000:0:99999:7:::
user1:$6$qwertyui$0123456789abcdefghijklmnop:19000:0:99999:7:::

######################################################################
root 이외의 UID가 '0' 금지
######################################################################
# awk -F: '$3==0 {print $1}' /etc/passwd
root
toor

######################################################################
동일한 UID 금지
######################################################################
root:x:0:0:root:/root:/bin/bash
user1:x:1000:1000::/home/user1:/bin/bash
"""

# 4) 태그로 묶인 결과(Windows)
WIN_TAGGED = """<?xml version="1.0" encoding="UTF-8"?>
<Report>
<Item>
<Code>W-02</Code>
<Title>Guest 계정 비활성화</Title>
<Result>양호</Result>
<Evidence><![CDATA[
Guest 계정이 활성화되어 있지 않으므로 양호함
Account active               No
]]></Evidence>
</Item>
<Item>
<Code>W-05</Code>
<Title>해독 가능한 암호화를 사용하여 암호 저장 해제</Title>
<Result>취약</Result>
<Evidence><![CDATA[
ClearTextPassword = 1
]]></Evidence>
</Item>
<Item>
<Code>W-07</Code>
<Title>Everyone 사용 권한을 익명 사용자에게 적용</Title>
<Evidence><![CDATA[
MACHINE\\System\\CurrentControlSet\\Control\\Lsa\\EveryoneIncludesAnonymous=4,0
]]></Evidence>
</Item>
<SystemInfo><![CDATA[
   Host Name . . . . . . . . . . . . : DEMOWIN
   IPv4 Address. . . . . . . . . . . : 192.0.2.30(Preferred)
]]></SystemInfo>
</Report>
"""

# 5) Windows 텍스트(코드 + 이름 혼합)
WIN_TEXT = """Host Name . . . . . . . . . . . . : demo-win2
IPv4 Address. . . . . . . . . . . : 192.0.2.20

W-02. Guest 계정 비활성화
Account active               No

W-04. 계정 잠금 임계값 설정
Lockout threshold:                                    Never

W-09. 비밀번호 관리정책 설정
Minimum password length:                              0
"""

# 6) DBMS: 코드 머리 + 질의 결과 표
DB_MYSQL = """MySQL 점검 결과 (version 8.0)
Linux dbhost1 5.14.0 #1 SMP x86_64 GNU/Linux

D-01
##### 기본 계정의 비밀번호, 정책 등을 변경하여 사용
기준: 기본 계정의 초기 비밀번호를 변경한 경우 양호
현황:
+-----------+------+-----------------------+
| host      | user | authentication_string |
+-----------+------+-----------------------+
| localhost | root |                       |
+-----------+------+-----------------------+

D-02
##### 데이터베이스의 불필요 계정을 제거하거나, 잠금설정 후 사용
현황:
+-----------+--------+
| host      | user   |
+-----------+--------+
| localhost | root   |
| localhost |        |
+-----------+--------+

D-08
##### 안전한 암호화 알고리즘 사용
현황:
+-----------+------+-----------------------+
| host      | user | plugin                |
+-----------+------+-----------------------+
| localhost | app  | mysql_native_password |
+-----------+------+-----------------------+

D-12
##### 안전한 리스너 비밀번호 설정 및 사용
현황:
해당 없음 (N/A)

D-25
##### 주기적 보안 패치 및 벤더 권고 사항 적용
현황:
+-----------+
| version() |
+-----------+
| 5.7.30    |
+-----------+
"""

# 7) DBMS: 이름만 있는 머리 + 계정/권한 질의(Oracle 형식의 출력)
DB_ORACLE = """Oracle Database sqlplus 출력 모음
########################################
기본 계정의 패스워드, 정책 등을 변경하여 사용
########################################
no rows selected

########################################
패스워드 재사용에 대한 제약
########################################
PROFILE : RESOURCE_NAME : LIMIT
DEFAULT : PASSWORD_REUSE_TIME : UNLIMITED
DEFAULT : PASSWORD_REUSE_MAX : UNLIMITED

########################################
OS_ROLES, REMOTE_OS_AUTHENTICATION, REMOTE_OS_ROLES를 FALSE로 설정
########################################
os_roles                             boolean                FALSE
remote_os_roles                      boolean                FALSE
remote_os_authent                    boolean                FALSE

########################################
데이터베이스의 자원 제한 기능을 TRUE로 설정
########################################
resource_limit                       boolean                TRUE
"""

FILES = {"linux_bracket.txt": LINUX_BRACKET, "linux_codelines.txt": LINUX_CODE_LINES, "linux_titles.txt": LINUX_TITLES,
         "win_tagged.xml": WIN_TAGGED, "win_text.log": WIN_TEXT, "mysql_dbhost1.txt": DB_MYSQL, "oracle_db2.txt": DB_ORACLE}
for name, text in FILES.items():
    open(os.path.join(tmp, name), "w", encoding="utf-8").write(text)
P = {n: os.path.join(tmp, n) for n in FILES}

# ---------------------------------------------------------------- 파싱/판정
print("[결과 파일 읽기]")
check([detect_platform(P[n]) for n in ("linux_bracket.txt", "linux_codelines.txt", "linux_titles.txt")] == ["linux"] * 3
      and [detect_platform(P[n]) for n in ("win_tagged.xml", "win_text.log")] == ["windows"] * 2
      and [detect_platform(P[n]) for n in ("mysql_dbhost1.txt", "oracle_db2.txt")] == ["db"] * 2,
      "모양이 다른 결과 파일 7개의 유형(Linux/Windows/DBMS)을 파일 내용만으로 판별")

_, R = parse_any(P["linux_bracket.txt"])
j = judge_linux(R)
check(j["U-65"].result == "양호" and j["U-52"].result == "양호" and j["U-34"].result == "취약", "대괄호 머리: 증거 기반 판정(NTP 설정/Telnet 미사용/Finger 포트 열림)")
check(j["U-01"].result == "인터뷰", "증거가 없는 항목은 양호/취약을 내지 않고 인터뷰")

_, R = parse_any(P["linux_codelines.txt"])
check(sorted(R.by_code) == ["U-16", "U-18", "U-19"], "코드만 있는 머리 줄(U_18 …)에서 구역을 찾음")
jl = judge_linux(R)
check(jl["U-18"].result == "취약" and jl["U-16"].result == "양호", "권한 증거(ls 출력)로 판정하고 '결론: 취약함' 같은 문장은 증거로 쓰지 않음")

_, R = parse_any(P["linux_titles.txt"])
check(sorted(R.by_code) == ["U-04", "U-05", "U-10"], "코드가 없어도 항목 이름(구판 표기 포함)으로 U-04/U-05/U-10 에 대응")
jt = judge_linux(R)
check(jt["U-05"].result == "취약" and jt["U-10"].result == "양호", "UID 0 계정 중복은 취약, 중복 UID 없음은 양호")

_, W = parse_any(P["win_tagged.xml"])
jw = judge_win(W)
check(jw["W-02"].result == "양호" and jw["W-05"].result == "취약" and jw["W-07"].result == "양호", "태그로 묶인 결과도 코드 단위로 읽고 정책 값으로 판정")
check(W.hostname == "DEMOWIN" and sysinfo(P["win_tagged.xml"])["ips"] == ["192.0.2.30"], "태그 결과에서 호스트명/IP 추출")
_, W2 = parse_any(P["win_text.log"])
jw2 = judge_win(W2)
check(jw2["W-02"].result == "양호" and jw2["W-04"].result == "취약", "Windows 텍스트: 계정 상태/잠금 임계값 판정")

_W42 = """W-02. Guest 계정 비활성화
Account active               No

W-04. 계정 잠금 임계값 설정
Lockout threshold:                                    5

W-42. 이벤트 로그 관리 설정
[Application log Size]
    MaxSize    REG_DWORD    0x1400000
[Application log Retention]
    Retention    REG_DWORD    {ret}
"""
for _ret, _exp in (("0x0", "취약"), ("0x76a700", "양호"), ("0x1e0", "취약")):      # 0=필요 시 덮어쓰기, 0x76a700=7,776,000초(90일), 0x1e0=480초
    _fp = os.path.join(tmp, f"win_log_{_ret}.log")
    open(_fp, "w", encoding="utf-8").write(_W42.format(ret=_ret))
    _got = judge_win(parse_any(_fp)[1])["W-42"].result
    check(_got == _exp, f"W-42: 로그 크기 20480KB, Retention {_ret} -> {_exp} (실제 {_got})")

_, D = parse_any(P["mysql_dbhost1.txt"])
jd = judge_db(D)
check(D.dbms == "mysql" and D.hostname == "dbhost1", "MySQL 결과: DBMS 종류와 호스트명")
check(jd["D-01"].result == "취약" and jd["D-02"].result == "취약" and jd["D-08"].result == "취약" and jd["D-25"].result == "취약",
      "MySQL: 빈 root 비밀번호/익명 계정/SHA-1 인증/지원 종료 버전(5.7) 취약")
check(jd["D-12"].result == "N/A", "가이드의 점검 대상이 아닌 항목(D-12)은 N/A")
_, D2 = parse_any(P["oracle_db2.txt"])
jo = judge_db(D2)
check(D2.dbms == "oracle" and jo["D-01"].result == "양호" and jo["D-05"].result == "취약" and jo["D-19"].result == "양호" and jo["D-22"].result == "양호",
      "Oracle(이름만 있는 머리): 기본 계정/비밀번호 재사용/OS_ROLES/RESOURCE_LIMIT 판정")

# ---------------------------------------------------------------- 엑셀 입력(합성 양식)


def make_template(path, items, with_assets=True):
    wb = openpyxl.Workbook()
    wb.active.title = "표지"
    a = wb.create_sheet("자산")
    a.append(["연번", "호스트명", "IP주소", "Platform", "버전", "담당자"])
    a.append([None] * 6)
    d = wb.create_sheet("상세")
    d.append(["서버", "항목코드", "점검항목", "점검결과", "점검내용", "비고"])
    for _ in range(2):
        for c, n in items:
            d.append([None, c, n, None, None, None])
    wb.save(path)


tpl_dir = os.path.join(tmp, "templates")
os.makedirs(tpl_dir)
unix_items = [(k, NAMES_2026[k]) for k in sorted(NAMES_2026)]
win_items = [(k, WIN_ITEMS[k][0]) for k in sorted(WIN_ITEMS)]
db_items = [(k, DB_ITEMS[k][0]) for k in sorted(DB_ITEMS)]
make_template(os.path.join(tpl_dir, "tpl_unix.xlsx"), unix_items)
make_template(os.path.join(tpl_dir, "tpl_windows.xlsx"), win_items)
make_template(os.path.join(tpl_dir, "tpl_dbms.xlsx"), db_items)

print("[엑셀 입력]")
r = build_report(os.path.join(tpl_dir, "tpl_unix.xlsx"), None,
                 [P["linux_bracket.txt"], P["linux_codelines.txt"]], os.path.join(tmp, "out_unix.xlsx"))
fa = r["results"]["filled_assets"]
check(len(fa) == 2 and all(a["items"] == 67 for a in fa), f"Linux 양식: 결과 파일 2개를 자산으로 만들어 67개 항목씩 입력 {[a['hostname'] for a in fa]}")
ws = openpyxl.load_workbook(os.path.join(tmp, "out_unix.xlsx"))["상세"]
cells = [str(ws.cell(row, 5).value) for row in range(2, 140) if ws.cell(row, 4).value == "양호"]
check(any(c.split("\n")[1].startswith("[현황] ") and "192.0.2.10" in c for c in cells if "\n" in c), "현황 칸 = 코멘트 + [현황] 결과 파일 원문")

r = build_report(os.path.join(tpl_dir, "tpl_windows.xlsx"), None,
                 [P["win_tagged.xml"], P["win_text.log"], P["linux_bracket.txt"]], os.path.join(tmp, "out_win.xlsx"))
check(len(r["results"]["filled_assets"]) == 2 and r["wrong_platform_files"] == ["linux_bracket.txt"], "Windows 양식: Windows 결과 2건 입력, 유형이 다른 Linux 결과는 건너뛰고 알림")

dbs = [P["mysql_dbhost1.txt"], P["oracle_db2.txt"]]
r = build_report(os.path.join(tpl_dir, "tpl_dbms.xlsx"), None, dbs, os.path.join(tmp, "out_db.xlsx"))
check(len(r["results"]["filled_assets"]) == 2 and all(a["items"] == 26 for a in r["results"]["filled_assets"]), "DBMS 양식: 결과 2건을 26개 항목씩 입력")
wsd = openpyxl.load_workbook(os.path.join(tmp, "out_db.xlsx"))["자산"]
check([(wsd.cell(rr, 2).value, wsd.cell(rr, 4).value, wsd.cell(rr, 5).value) for rr in (2, 3)] == [("dbhost1", "MySQL", "5.7.30"), ("oracle_db2", "Oracle", None)],
      "자산 칸: 호스트명, Platform(DBMS 이름), 버전(DBMS 버전)이 결과 파일에서 채워짐")

# ---------------------------------------------------------------- 웹 UI: 폴더 경로만 주면 자동 분류 후 일괄 생성
print("[웹 UI 폴더 처리]")
mix = os.path.join(tmp, "mix")
os.makedirs(os.path.join(mix, "서버"))
os.makedirs(os.path.join(mix, "db", "하위"))
import shutil  # noqa: E402

for n, sub in (("linux_bracket.txt", "서버"), ("win_tagged.xml", "서버"), ("win_text.log", "서버"), ("mysql_dbhost1.txt", "db"), ("oracle_db2.txt", "db/하위")):
    shutil.copy(P[n], os.path.join(mix, sub))
open(os.path.join(mix, "memo.txt"), "w", encoding="utf-8").write("점검 결과가 아닌 메모입니다.")
groups, excluded, total = web.scan_results(mix)
check(sorted(groups) == ["db", "unix_server", "windows_server"] and total == 6 and len(excluded) == 1 and excluded[0]["file"] == "memo.txt",
      "폴더 스캔: 하위 폴더까지 읽어 유형별로 나누고, 점검 결과가 아닌 파일은 사유와 함께 제외")
templates, skipped = web.scan_templates(tpl_dir)
check(sorted(templates) == ["db", "unix_server", "windows_server"] and not skipped, "양식 폴더 스캔: 양식 유형(Unix/Windows/DBMS) 자동 판별")
out_dir = os.path.join(tmp, "webout")
res = web.generate_folder([("results_dir", None, mix.encode("utf-8")), ("template_dir", None, tpl_dir.encode("utf-8")),
                           ("assets_path", None, b""), ("out_dir", None, out_dir.encode("utf-8"))])
check(res["ok"] and len(res["reports"]) == 3 and not any(x["error"] for x in res["reports"]) and len(os.listdir(out_dir)) == 3,
      "폴더 모드: 결과 유형마다 같은 유형의 양식으로 보고서를 만들고 저장")

print("\n결과:", "모두 통과" if not FAILS else f"{len(FAILS)}건 실패")
sys.exit(1 if FAILS else 0)
