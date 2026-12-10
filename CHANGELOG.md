# 변경 이력

버전 번호는 `MAJOR.MINOR.PATCH` 를 따른다. 새 버전은 `vulnreport/__init__.py` 의 `__version__` 을 올리고 `v<버전>` 태그를 만들어 배포한다.

## 0.2.0
- 판정 유형 추가: 웹 서비스(WEB-01~26: Apache/Nginx/Tomcat/IIS/JEUS/WebtoB), PC(PC-01~18), 가상화 장비(HV-01~25: ESXi/vCenter/XenServer/KVM), 네트워크 장비 설정 파일(N-01~38: Cisco/Junos/Alteon/Piolink/Passport), Altibase
- AIX/HP-UX/Solaris 전용 판정 룰, Unix 공통 출력 항목은 전용 룰이 판단하지 못할 때 공통 룰로 보완
- 결과 파일 읽기: 결과 안의 설정 파일 태그(<Directory> 등)와 표 구분선을 증거로 유지, 들여쓴 '■ 현황' 처리, 현행/구판 번호 파일 구분, 소제목 원문 보관
- 판정 수정: U-09(계정 개인 그룹), U-13(AIX SSHA), U-26(/dev/shm·/dev/mqueue 예외), PostgreSQL D-04 구판 이름, Apache 헤더 정보(WEB-16)
- 엑셀: 서버별 시트 양식의 통합표 채우기, 요약/통계 시트 서버 수 맞춤, 행 복제 시 수식 범위 보정, 자산 시트 조회 범위 확장
- 같은 서버의 결과가 여러 개면 최신 하나만 넣고 알림, 웹은 제품별 자산
- 문서보안(DRM) 엑셀: Windows 에서 숨김 Excel 로 열고 결과를 Excel 로 다시 저장(xlwings)
- 웹 UI 폴더 모드: .cfg/.conf 결과 포함, Excel 이 파일을 열지 못할 때 안내 문구
- Python 3.10/3.11 에서 불러오지 못하던 문법 오류 수정, Windows 콘솔에서 시험 출력 인코딩 수정

## 0.1.0
- 최초 공개 버전: Linux(U-01~U-67), Windows(W-01~W-64), DBMS(D-01~D-26) 결과 파일을 항목 코드/항목 이름으로 자동 인식해 판정하고, 엑셀 양식에 서식을 보존하며 입력
- 폴더 경로만 주면 유형별로 구분해 보고서를 일괄 생성하는 로컬 웹 UI, 이어쓰기, 자산목록 선택 입력
