import argparse
import json
import sys

from . import __version__

from .asset_fill import fill_assets
from .report_fill import build_report

def main(argv=None):
    ap = argparse.ArgumentParser(prog="vulnreport", description="취약점 진단 결과보고서 자동 작성")
    ap.add_argument("--version", action="version", version=f"vulnreport {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("assets", help="자산목록 -> 보고서 양식의 자산 시트 입력")
    a.add_argument("template")
    a.add_argument("assets")
    a.add_argument("out")
    a.add_argument("--type", help="보고서 대상 자산 유형(유형 key/유형명/자유 키워드). 미지정 시 양식에서 자동 판별")
    a.add_argument("--sheets", nargs="+", help="사용할 자산목록 시트명(부분일치). 미지정 시 전체")

    r = sub.add_parser("report", help="자산목록 + 진단 결과 txt -> 판정/현황까지 채운 보고서")
    r.add_argument("template")
    r.add_argument("assets", help="자산목록 파일. 없으면 - 를 주면 결과 파일에서 호스트명/IP/OS를 추출해 채움")
    r.add_argument("out")
    r.add_argument("results", nargs="+", help="결과 txt 경로. 호스트를 직접 지정하려면 '호스트명=경로', 같은 호스트명 자산을 IP로 구분하려면 '호스트명@IP=경로' 또는 'IP=경로'")
    r.add_argument("--type")
    r.add_argument("--sheets", nargs="+")
    r.add_argument("--append", action="store_true", help="양식 자리에 이전에 만든 보고서를 주면, 이미 입력된 자산/판정은 건드리지 않고 새 자산·결과만 이어서 추가")
    r.add_argument("--overwrite", nargs="+", default=[], metavar="호스트명", help="--append 시 이미 입력된 서버 중 다시 쓸 호스트명")

    u = sub.add_parser("ui", help="로컬 웹 UI 실행(브라우저)")
    u.add_argument("--port", type=int, default=8765)
    u.add_argument("--no-browser", action="store_true")

    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if args.cmd == "ui":
        from .web import serve
        serve(args.port, not args.no_browser)
        return 0
    if args.cmd == "assets":
        out = fill_assets(args.template, args.assets, args.out, args.type, args.sheets)
    else:
        out = build_report(args.template, None if args.assets in ("-", "") else args.assets, args.results, args.out, args.type, args.sheets, args.append, args.overwrite)
    print(json.dumps(out, ensure_ascii=False, indent=2, default=str))


if __name__ == "__main__":
    main()
