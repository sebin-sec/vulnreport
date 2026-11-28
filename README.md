# 취약점 진단 결과보고서 자동화 플랫폼

점검 결과 파일(Linux/Windows/DBMS 텍스트·XML)과 자산목록을 이용해 임의의 엑셀 결과보고서 양식을 서식 변경 없이 자동으로 채운다.
결과 파일을 특정 형식으로 고쳐 쓸 필요가 없다. 항목 코드(U-01, W-02, D-03 …)나 KISA 항목 이름만 파일에 있으면 알아서 구역을 찾는다.
로컬(개인 PC, 오프라인) 실행을 전제로 한다.

## 설치
Python 3.10 이상이 필요하다. 아래 방법 중 하나를 고른다.

```
# 권장: pipx — 이 도구만의 독립된 환경에 설치되고 vulnreport 명령이 PATH 에 등록된다
python -m pip install --user pipx
pipx install git+https://github.com/sebin-sec/vulnreport.git

# 또는 pip
python -m pip install git+https://github.com/sebin-sec/vulnreport.git

# 특정 버전만 설치
pipx install git+https://github.com/sebin-sec/vulnreport.git@v0.1.0

vulnreport --version
vulnreport ui              # 로컬 웹 UI
```
- **Python 이 없는 PC**: 저장소의 Releases 에서 `vulnreport.exe`(Windows)를 받아 그대로 실행한다(`vulnreport.exe ui`).
- **업데이트**: `pipx upgrade vulnreport` (pip 는 `python -m pip install -U git+https://github.com/sebin-sec/vulnreport.git`). 새 버전은 Releases 와 `CHANGELOG.md` 에서 확인한다.
- **삭제**: `pipx uninstall vulnreport` (pip 는 `python -m pip uninstall vulnreport`).
- **소스에서 개발**: `git clone` 후 `python -m pip install -e .`
- 사용자 정의 자산 유형은 `~/.vulnreport/asset_types.json` (또는 환경변수 `VULNREPORT_CONFIG` 폴더)에 둔다. 설치 폴더 밖이라 업데이트해도 유지된다.

## 사용
```
# 자산목록 + 진단 결과 -> 판정(양호/취약/N/A/인터뷰)과 현황까지 채운 보고서
vulnreport report <보고서양식.xlsx> <자산목록.xlsx|csv> <출력.xlsx> 결과1.txt 서버2=결과2.txt ... [--type 유형] [--sheets 시트명...]

# 자산목록 없이: 두 번째 인자에 - 를 주면 결과 파일에서 호스트명/IP/OS(DBMS 는 이름·버전)를 뽑아 자산 시트를 채움
vulnreport report <보고서양식.xlsx> - <출력.xlsx> 결과1.txt 결과2.txt ...

# 자산목록만 자산 시트에 입력
vulnreport assets <보고서양식.xlsx> <자산목록.xlsx|csv> <출력.xlsx>
```
- 결과 파일 안의 호스트명(없으면 본문의 uname/ipconfig 출력, 그래도 없으면 파일명)으로 자산과 자동 매칭된다. 아니면 `호스트명=경로`로 지정.
- **같은 호스트명의 자산이 여럿**이면 결과 파일 안의 IP 와 자산 IP 로 구분한다. 수동 지정은 `호스트명@IP=경로` 또는 `IP=경로`. IP로도 구분되지 않으면 추측해서 넣지 않고 '모호'로 보고한다. 호스트명은 같은데 IP가 다르면 경고한다.
  같은 서버에 DBMS 가 여럿이면(예: PostgreSQL 과 MSSQL) 결과의 DBMS 종류와 자산의 Platform 칸으로 구분하고, 결과에서 자산을 만들 때는 DBMS 가 다르면 별개 자산으로 본다.
- **이어쓰기**(`--append`): 이전에 만든 보고서를 양식 자리에 주고 새 결과를 추가하면, 이미 입력된 자산·판정은 건드리지 않고 새 자산과 새 결과만 뒤에 붙인다. 이미 판정이 있는 서버의 결과가 다시 오면 건너뛰며, 다시 쓰려면 `--overwrite 호스트명`. 자산목록은 갱신본을 그대로 주면 된다(기존 순서 유지, 새 자산은 뒤에 추가).
```
vulnreport report 이전보고서.xlsx 자산목록.xlsx 새보고서.xlsx 추가결과.txt web1@10.0.0.1=web1.txt --append
```
- 서버 수가 양식에 미리 만들어 둔 수(예: 10대)보다 많으면 상세 행과 요약 시트의 서버 열을 자동으로 늘린다. 항목명과 서버 정보를 수식으로 만드는 양식(상세가 한 블록뿐인 양식)도 서버 수만큼 블록을 늘려 쓴다.

## 입력 형식 (결과 파일을 고쳐 쓸 필요 없음)
파일에서 **항목 구역**을 스스로 찾는다. 구역의 머리는 다음 중 하나면 된다.

| 머리 줄 | 예 |
|---|---|
| 항목 코드 | `[U-01] root 계정 원격 접속 제한`, `U_18  /etc/shadow …`, `W-02. Guest 계정 비활성화` |
| 항목 이름만 | 구분선 사이에 있는 `패스워드 파일 보호`, `Guest 계정 비활성화` (KISA 2026판 이름과 구판 이름 모두) |
| 짧은 줄 끝의 코드 | `계정 관리 D-01` |
| 태그로 묶인 결과 | `<Item><Code>W-02</Code><Title>…</Title><Evidence>…</Evidence></Item>` (태그를 풀어 같은 방식으로 읽음) |

- 코드와 제목이 서로 다른 항목을 가리키면(구판 번호를 쓰는 파일) 제목을 따른다.
- 한 구역은 다음 머리 줄 전까지이며, 증거가 아닌 줄(구분선, 기준 문구, 시작/끝 표식, `양호/취약` 결론 문장, `※` 안내)은 뺀다. 판정은 항상 증거(명령 출력)에서 직접 한다.
- 구역 안의 소제목(`# 명령`, `[이름]`, `■ 이름`, `① 이름`, 아랫줄이 구분선인 줄)은 증거를 나누는 데 쓴다.
- 유형(Linux/Windows/DBMS)은 찾은 머리의 코드 글자(U/W/D)와 항목 이름이 어느 표에 맞는지로 정한다. 구역을 3개 이상 찾지 못하면 읽을 수 없는 파일로 알리고 제외한다.
- 호스트명/IP/OS 는 `Hostname:`, `IP:`, `OS:` 머리글, 없으면 uname·ifconfig·ipconfig·os-release·systeminfo 출력, 그래도 없으면 파일명에서 찾는다. 인코딩은 UTF-8/CP949 혼합도 읽는다.

```
Hostname: demo-host              (머리글은 모두 선택)
IP: 192.0.2.10

[U-01] root 계정 원격 접속 제한
# cat /etc/ssh/sshd_config
PermitRootLogin no

[W-02] Guest 계정 비활성화
Account active               No
```

## 웹 UI (로컬)
```
vulnreport ui            # 브라우저가 열림 (http://127.0.0.1:8765, 이 PC에서만 접속 가능)
```
- **폴더로 한 번에 만들기**: 결과 폴더 경로와 양식 폴더 경로만 적으면 된다. 결과 폴더는 하위 폴더까지 읽어 파일마다 Linux/Windows/DBMS 를 자동으로 구분하고(읽을 수 없는 파일은 사유와 함께 제외), 양식 폴더의 `.xlsx` 는 유형별로 자동 판별해 결과가 있는 유형의 양식마다 보고서를 하나씩 만든다. 자산목록 경로와 저장 폴더는 선택이다. 결과는 저장 폴더(기본 `output/웹결과_날짜시간`)에 저장되고 zip 으로도 받을 수 있다.
- **파일 올리기**: 양식·자산목록·결과 파일을 직접 올려 보고서 하나를 만든다. 자동 매칭이 안 되는 결과 파일은 파일별 호스트명 칸에 직접 입력한다. 업로드/생성 파일은 임시 폴더에만 저장되고 종료 시 삭제된다.

## 현황 칸 형식
판정 옆 '점검내용/현황' 칸에는 첫 줄에 판단 이유(코멘트), 둘째 줄부터 `[현황] ` 뒤에 결과 파일에 실제로 적혀 있던 해당 항목의 현황 원문이 그대로 들어간다.

## 지원 유형
- **Unix/Linux 서버**(KISA U-01~U-67), **Windows 서버**(W-01~W-64), **DBMS**(D-01~D-26)의 판정을 입력한다. 결과 파일 내용으로 유형을 자동 판별하고, 양식 유형과 다른 결과 파일은 건너뛰고 알려 준다.
- Windows 증거는 영어/한글 OS 출력, 구형/신형 reg 출력, secedit 정책 출력, icacls/cacls 출력을 읽는다.
- DBMS 는 MySQL/MariaDB, PostgreSQL, Oracle, MSSQL, MongoDB, Cubrid 의 질의 출력을 읽는다. 가이드의 점검 대상이 아닌 항목은 N/A, 질의 결과 표 없이 문구뿐인 증거나 오류로 실패한 조회는 인터뷰로 남긴다. 버전 항목(D-25)은 벤더 지원 종료 여부만 판정하고 최신 패치 여부는 인터뷰로 둔다.
- 네트워크/보안장비 등 다른 유형의 양식은 자산목록 입력만 가능하다(판정 엔진 없음).

## 자산 유형
- 기본 유형 정의: `vulnreport/asset_types.json` (DB, 네트워크, 보안장비, 서버(Unix/Linux) 등). 배열 순서가 분류 우선순위.
- 새 유형 추가/수정: `~/.vulnreport/asset_types.json`에 같은 형식으로 작성(같은 key면 덮어쓰고, 새 key면 앞에 추가).
- 어떤 정의에도 맞지 않는 자산은 원본의 구분/분류 값 이름으로 새 유형이 자동 생성된다(하나의 '기타'로 뭉개지 않음).
- `--type`에는 유형 key, 유형명, 또는 자유 키워드(예: `UPS`)를 줄 수 있다. 생략하면 보고서 양식에서 자동 판별.

## 저장소에 포함하지 않는 자료
이 저장소에는 소스 코드만 있습니다. 점검 결과 파일, 보고서 양식·자산목록, 가이드 문서(PDF) 등 입력 자료는 포함하지 않습니다.
이 도구는 사용자가 가진 결과 파일과 양식을 로컬에서 처리할 뿐이며, 입력 파일을 외부로 전송하지 않습니다.

## 테스트
```
python tests/test_synthetic.py     # 외부 파일 없이 합성 데이터만으로 읽기 -> 판정 -> 엑셀 입력 -> 웹 폴더 처리 검증
python tools/validate_xlsx.py <결과.xlsx>   # 생성된 xlsx 의 패키지 구조 검사
```
`tools/excel_check.ps1` 은 Windows + Excel 환경에서 생성 파일을 실제로 열어 재계산 오류를 확인한다.

## 구조
- `vulnreport/parsers/generic.py` 결과 파일에서 항목 구역을 찾아 KISA 항목별 증거(`R.ev("U-01")`)로 만든다. `detect.py` 유형 판별, `sysinfo.py` 자산 정보 추출
- `vulnreport/judge/` 판정 룰(`rules.py`, `windows_rules.py`, `db_rules*.py`)과 공통 기반(`base.py`). 증거가 없으면 양호/취약을 내지 않고 인터뷰로 남긴다
- `vulnreport/data/` KISA 항목 이름·점검 대상 표(`kisa_unix.py`, `kisa_windows.py`, `kisa_db.py`)
- `vulnreport/report_fill.py` 판정/현황을 양식에 입력, `vulnreport/xlsx_*.py` 서식을 보존하는 xlsx XML 패처(openpyxl 저장 사용 안 함)
- `vulnreport/web.py` 로컬 웹 UI

## 새 버전 내는 방법 (개발자)
1. 코드를 고치고 `python tests/test_synthetic.py` 로 확인한다.
2. `vulnreport/__init__.py` 의 `__version__` 을 올리고 `CHANGELOG.md` 에 변경 내용을 적는다.
3. 커밋 후 태그를 만들어 올린다: `git tag v0.2.0 && git push origin main v0.2.0`
4. GitHub Actions(`release.yml`)가 테스트 후 휠·소스 배포본과 `vulnreport.exe` 를 만들어 Releases 에 붙인다. 사용자는 위 '업데이트' 명령으로 받는다.
- `main` 에 push 하거나 PR 을 올리면 `ci.yml` 이 Windows/Linux, Python 3.10~3.13 에서 테스트를 돌린다.

## 출처와 면책
- 점검 항목 번호·이름·판단 기준은 한국인터넷진흥원(KISA)의 「주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드」를 참고해 구현했습니다.
- 자동 판정은 입력된 결과 파일의 증거에만 근거하며, 증거가 부족한 항목은 '인터뷰'로 남깁니다. 최종 판단과 책임은 점검 수행자에게 있습니다.
- 이 소프트웨어는 어떠한 보증도 없이 "있는 그대로" 제공됩니다(LICENSE 참조).
