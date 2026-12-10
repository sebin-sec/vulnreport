"""회사 DRM(Fasoo, MarkAny, SoftCamp 등)이 걸린 엑셀 파일 입출력.

DRM 파일은 디스크에 암호화된 채로 있어 openpyxl/zip 으로는 열리지 않고, DRM 에이전트가 붙은 Excel 에서만 풀린다.
그래서 입력이 일반 xlsx(zip)가 아니면 숨김 Excel(xlwings)로 열어 임시 일반 사본을 만들고, 채우기는 기존 엔진이 그대로 한다.
결과는 Excel 로 다시 저장해 DRM 정책(자동 암호화 등)이 적용되게 한다. 임시 사본은 작업이 끝나면 지운다.
같은 방법으로 구형 .xls 양식도 읽힌다.
"""
import contextlib
import os
import shutil
import tempfile
import zipfile


class ExcelIOError(RuntimeError):
    pass


def is_plain_xlsx(path: str) -> bool:
    """openpyxl/zip 으로 바로 열 수 있는 xlsx 인가(DRM 암호화 파일, .xls 는 아님)."""
    try:
        with zipfile.ZipFile(path) as z:
            return "[Content_Types].xml" in z.namelist()
    except (zipfile.BadZipFile, OSError):
        return False


def needs_excel(path) -> bool:
    return bool(path) and os.path.isfile(path) and not path.lower().endswith(".csv") and not is_plain_xlsx(path)


@contextlib.contextmanager
def _excel():
    try:
        import xlwings as xw
    except ImportError:
        raise ExcelIOError("DRM(문서보안)이 걸린 엑셀 파일은 Excel 을 거쳐야 열 수 있습니다. "
                           "'pip install xlwings' 로 xlwings 를 설치하고 Excel 이 있는 PC 에서 실행해 주세요.") from None
    try:
        app = xw.App(visible=False, add_book=False)     # 사용자가 쓰는 Excel 창과 분리된 새 Excel
    except Exception as e:
        raise ExcelIOError(f"Excel 을 실행하지 못했습니다: {e}") from None
    try:
        app.display_alerts = False
        app.screen_updating = False
        yield app
    finally:
        try:
            app.quit()
        except Exception:
            app.kill()


def _com_msg(e) -> str:
    """COM 오류(pywintypes.com_error)에서 Excel 이 준 설명만 꺼낸다. 없으면 원문."""
    try:
        info = e.args[2]
        if info and info[2]:
            return " ".join(str(info[2]).split())
    except (IndexError, TypeError):
        pass
    return str(e)


def _open(app, path: str, **kw):
    try:
        return app.books.open(os.path.abspath(path), update_links=False, **kw)
    except Exception as e:
        raise ExcelIOError(f"Excel 이 '{os.path.basename(path)}' 을(를) 열지 못했습니다. 엑셀 파일이 아니거나 손상되었거나, "
                           f"DRM 열람 권한이 없는 파일일 수 있습니다. (Excel: {_com_msg(e)})") from None


def to_plain(path: str, workdir: str) -> str:
    """Excel 로 열어 일반 xlsx 사본으로 저장한 경로를 돌려준다."""
    base = os.path.splitext(os.path.basename(path))[0]
    sub = os.path.join(workdir, str(len(os.listdir(workdir))))    # 파일 이름은 원본과 같게(양식 유형 판별이 파일 이름도 본다)
    os.makedirs(sub)
    dst = os.path.join(sub, base + ".xlsx")
    with _excel() as app:
        wb = _open(app, path, read_only=True)
        try:
            wb.api.SaveAs(os.path.abspath(dst), 51)       # 51 = xlOpenXMLWorkbook(.xlsx)
        except Exception as e:
            raise ExcelIOError(f"'{os.path.basename(path)}' 을(를) Excel 에서 다른 이름으로 저장하지 못했습니다"
                               f"(DRM 정책이 막았을 수 있습니다). (Excel: {_com_msg(e)})") from None
        finally:
            wb.close()
    if not is_plain_xlsx(dst):
        raise ExcelIOError(f"'{os.path.basename(path)}' 을(를) Excel 로 저장한 사본도 암호화되어 있습니다. "
                           "DRM 정책이 Excel 에서 저장하는 파일을 자동 암호화하는 것으로 보여, 이 방식으로는 읽을 수 없습니다.")
    return dst


def resave(path: str):
    """결과 파일을 Excel 로 열어 다시 저장한다(DRM 정책 적용, Excel 이 계산한 값 저장)."""
    with _excel() as app:
        wb = _open(app, path)
        try:
            wb.save()
        finally:
            wb.close()


@contextlib.contextmanager
def plain_inputs(*paths):
    """DRM/구형 파일이면 일반 xlsx 임시 사본 경로로 바꿔 준다. -> (경로 목록, Excel 을 거쳤는지)
    임시 사본(복호화된 내용)은 블록을 나갈 때 지운다."""
    todo = [p for p in paths if needs_excel(p)]
    if not todo:
        yield list(paths), False
        return
    work = tempfile.mkdtemp(prefix="vulnreport_xl_")
    try:
        conv = {p: to_plain(p, work) for p in dict.fromkeys(todo)}
        yield [conv.get(p, p) for p in paths], True
    finally:
        shutil.rmtree(work, ignore_errors=True)
