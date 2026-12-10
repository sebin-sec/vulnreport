"""로컬 웹 UI (표준 라이브러리만 사용, 127.0.0.1 전용).

    python -m vulnreport ui [--port 8765]

두 가지 방식: (1) 폴더 경로만 적으면 결과 파일을 폴더째 읽어 유형(서버/DBMS/웹 서비스/PC/가상화/네트워크)별로 자동 분류하고, 양식 폴더에서 같은 유형의 양식을 찾아
보고서를 한꺼번에 만든다. (2) 양식/자산목록/결과 파일을 하나씩 올려 보고서 하나를 만든다. 업로드·생성 파일은 임시 폴더에 두고 서버 종료 시 정리한다.
"""
import html
import json
import os
import re
import shutil
import tempfile
import threading
import traceback
import uuid
import zipfile
import webbrowser
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse

from .classify import infer_template_type, label_of, load_types
from .parsers.linux_kisa import UnsupportedFormat
from .report_fill import build_report
from .excel_io import ExcelIOError

MAX_BODY = 512 * 1024 * 1024
_WORK = tempfile.mkdtemp(prefix="vulnreport_")
_JOBS: dict = {}      # job id -> (출력 파일 경로, 다운로드 이름)
_LOCK = threading.Lock()

PAGE = """<!doctype html><html lang="ko"><head><meta charset="utf-8"><title>취약점 진단 결과보고서 자동화</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#1c2430;--mut:#667085;--line:#e1e5ea;--acc:#1f5fbf;--ok:#177245;--bad:#b42318;--warn:#a15c07}
@media(prefers-color-scheme:dark){:root{--bg:#14181f;--card:#1c222c;--ink:#e6eaf0;--mut:#98a2b3;--line:#2c3441;--acc:#6ea8ff;--ok:#4cc38a;--bad:#ff7b72;--warn:#e3b341}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 "Malgun Gothic",system-ui,sans-serif}
main{max-width:880px;margin:0 auto;padding:28px 18px 60px}h1{font-size:20px;margin:0 0 4px}.sub{color:var(--mut);margin:0 0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 18px;margin-bottom:14px}
.card h2{font-size:14px;margin:0 0 10px}label.f{display:block;margin:8px 0 3px;font-weight:600}
input[type=file],select{width:100%;padding:8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink)}
input[type=text]{padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--bg);color:var(--ink);width:200px}
.hint{color:var(--mut);font-size:12.5px;margin-top:3px}table{border-collapse:collapse;width:100%;margin-top:8px}
td,th{padding:5px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}th{color:var(--mut);font-weight:600;font-size:12.5px}
button{background:var(--acc);color:#fff;border:0;border-radius:7px;padding:10px 22px;font-size:14px;font-weight:600;cursor:pointer}
button:disabled{opacity:.5;cursor:wait}.msg{padding:10px 12px;border-radius:8px;margin-top:10px;border:1px solid var(--line)}
.err{color:var(--bad);border-color:var(--bad)}.okc{color:var(--ok)}.warn{color:var(--warn)}
a.dl{display:inline-block;background:var(--ok);color:#fff;border-radius:7px;padding:9px 18px;text-decoration:none;font-weight:600;margin-top:6px}
.kv{display:grid;grid-template-columns:150px 1fr;gap:3px 12px}.kv div:nth-child(odd){color:var(--mut)}
.pill{display:inline-block;padding:1px 9px;border-radius:99px;border:1px solid var(--line);margin:2px 3px 2px 0;font-size:12.5px}
</style></head><body><main>
<h1>취약점 진단 결과보고서 자동화</h1>
<p class="sub">진단 결과 파일(서버, DBMS, 웹 서비스, PC, 가상화, 네트워크 장비 설정)을 올리거나 폴더 경로를 적으면 판정(양호/취약/N·A/인터뷰)과 현황을 양식 서식 그대로 채워 줍니다. 모든 처리는 이 PC 안에서만 이루어집니다.</p>
<form id="ff">
<div class="card"><h2>폴더로 한 번에 만들기</h2>
<label class="f">진단 결과 폴더 경로</label><input type="text" name="results_dir" placeholder="예: C:/진단결과/2026" style="width:100%" required>
<div class="hint">하위 폴더까지 모두 읽습니다. 파일마다 Linux/Unix·Windows·DBMS·웹 서비스·PC·가상화·네트워크 장비를 자동으로 구분하고, 읽을 수 없는 파일(명령 덤프, 인벤토리 등)은 사유와 함께 제외합니다. 호스트명·IP 는 파일 안에서 찾습니다.</div>
<label class="f">보고서 양식 폴더(또는 양식 파일) 경로</label><input type="text" name="template_dir" placeholder="예: C:/platform/report" style="width:100%" required>
<div class="hint">폴더 안의 .xlsx 양식을 유형(서버 Unix/Windows, DBMS, 웹 서비스, PC, 가상화, 네트워크 등)별로 자동 판별해, 결과가 있는 유형의 양식마다 보고서를 하나씩 만듭니다. 같은 유형 양식이 여러 개(통합시트/장비별시트)면 모두 만듭니다.</div>
<label class="f">자산목록 파일 경로 <span class="hint">— 선택</span></label><input type="text" name="assets_path" placeholder="예: C:/자산/자산목록.xlsx (비우면 결과 파일에서 추출)" style="width:100%">
<label class="f">저장 폴더 <span class="hint">— 선택</span></label><input type="text" name="out_dir" placeholder="비우면 이 프로그램 폴더의 output/웹결과_날짜시간 에 저장" style="width:100%">
<div style="margin-top:12px"><button id="gof" type="submit">폴더로 보고서 생성</button></div></div>
</form>
<div id="outf"></div>
<h2 style="font-size:15px;margin:26px 0 10px">또는 파일을 직접 올려서 하나만 만들기</h2>
<form id="f">
<div class="card"><h2>1. 보고서 양식 (.xlsx)</h2><input type="file" name="template" accept=".xlsx" required>
<label style="display:block;margin-top:10px"><input type="checkbox" id="ap" name="append" value="1"> <b>이어쓰기</b> — 위 파일은 이전에 이 도구로 만든 보고서입니다</label>
<div class="hint">이미 입력된 자산과 판정은 건드리지 않고, 새 자산과 새 결과 파일만 뒤에 추가합니다. 같은 서버의 결과가 또 오면 기존 입력을 유지합니다.</div>
<div id="owbox" hidden><label class="f">다시 써야 할 서버(선택, 호스트명을 쉼표로 구분)</label><input type="text" name="overwrite" placeholder="예: web1, was2" style="width:100%"><div class="hint">이미 판정이 적힌 서버를 새 결과로 바꾸고 싶을 때만 적습니다.</div></div></div>
<div class="card"><h2>2. 자산목록 (.xlsx / .csv) <span class="hint">— 선택</span></h2><input type="file" name="assets" accept=".xlsx,.csv">
<div class="hint">자산목록이 없으면 결과 파일에서 뽑을 수 있는 만큼(호스트명, IP, OS)만 자산 시트에 채웁니다. 담당자·부서 같은 정보는 자산목록이 있어야 채워집니다.</div>
<label class="f">자산 유형</label><select name="type"><option value="">자동 판별(양식 기준)</option>%%TYPES%%</select>
<div class="hint">보고서 양식에 맞는 유형의 자산만 가져옵니다. 보통은 자동 판별을 그대로 두면 됩니다.</div></div>
<div class="card"><h2>3. 진단 결과 파일 (.txt / .log / .xml, 여러 개 선택 가능)</h2><input type="file" id="res" name="results" accept=".txt,.log,.xml" multiple required>
<div class="hint">파일 머리글의 Hostname/IP(또는 본문의 호스트명/IP)로 자산과 자동 매칭됩니다. 같은 호스트명의 자산이 여러 개면 파일 안의 IP 로 구분합니다. 자동 매칭이 안 되는 파일만 아래에 직접 입력하세요: <code>호스트명</code>, <code>호스트명@IP</code>, <code>IP</code></div>
<table id="rt" hidden><thead><tr><th>파일</th><th>호스트명 / 호스트명@IP (선택)</th></tr></thead><tbody></tbody></table></div>
<button id="go" type="submit">보고서 생성</button>
</form>
<div id="out"></div>
<script>
const res=document.getElementById('res'),rt=document.getElementById('rt');
res.onchange=()=>{const tb=rt.querySelector('tbody');tb.innerHTML='';[...res.files].forEach((f,i)=>{const tr=document.createElement('tr');
 tr.innerHTML='<td></td><td><input type="text" name="host_'+i+'" placeholder="자동"></td>';tr.firstChild.textContent=f.name;tb.appendChild(tr)});rt.hidden=!res.files.length};
document.getElementById('ap').onchange=e=>{document.getElementById('owbox').hidden=!e.target.checked};
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
document.getElementById('ff').onsubmit=async e=>{e.preventDefault();const b=document.getElementById('gof'),o=document.getElementById('outf');
 b.disabled=true;b.textContent='생성 중... (파일이 많으면 시간이 걸립니다)';o.innerHTML='';
 try{const r=await fetch('/generate_folder',{method:'POST',body:new FormData(e.target)});const j=await r.json();
  if(!j.ok){o.innerHTML='<div class="card msg err">'+esc(j.error)+'</div>';return}
  let h='<div class="card"><h2>생성 완료 — 보고서 '+j.reports.length+'개</h2><a class="dl" href="/download/'+j.job+'">'+esc(j.filename)+' 다운로드</a>';
  h+='<div class="hint" style="margin-top:8px">저장 위치: '+esc(j.saved_to)+'</div>';
  h+='<div class="kv" style="margin-top:10px"><div>읽은 결과 파일</div><div>'+j.counts.total+'개 — '+Object.entries(j.counts.by_type).map(([k,v])=>'<span class="pill">'+esc(k)+' '+v+'</span>').join('')+(j.counts.excluded?'<span class="pill warn">제외 '+j.counts.excluded+'</span>':'')+'</div></div>';
  j.reports.forEach(rp=>{h+='<div class="card" style="margin:12px 0 0"><h2>'+esc(rp.name)+' <span class="hint">('+esc(rp.type_label)+', 결과 '+rp.matched.length+'건)</span></h2>';
   if(rp.error){h+='<div class="msg err">'+esc(rp.error)+'</div>'}
   else{if(rp.matched.length){h+='<table><thead><tr><th>호스트</th><th>양호</th><th>취약</th><th>인터뷰</th><th>N/A</th></tr></thead><tbody>';
    rp.matched.forEach(m=>{h+='<tr><td>'+esc(m.host)+(m.ip?' <span class="hint">('+esc(m.ip)+')</span>':'')+(m.platform?' <span class="pill">'+esc(m.platform)+'</span>':'')+'</td><td>'+m.c['양호']+'</td><td>'+m.c['취약']+'</td><td>'+m.c['인터뷰']+'</td><td>'+m.c['N/A']+'</td></tr>'});h+='</tbody></table>'}
    rp.warnings.forEach(w=>{h+='<div class="msg warn">'+esc(w)+'</div>'})}
   h+='</div>'});
  if(j.no_template.length)h+='<div class="msg warn">결과는 있으나 같은 유형의 양식이 없어 보고서를 만들지 못한 유형: '+j.no_template.map(esc).join(', ')+'</div>';
  if(j.excluded.length)h+='<div class="msg warn">제외한 파일:<br>'+j.excluded.map(x=>esc(x.file+' — '+x.reason)).join('<br>')+'</div>';
  if(j.templates_skipped.length)h+='<div class="msg warn">유형을 판별하지 못한 양식 파일: '+j.templates_skipped.map(esc).join(', ')+'</div>';
  o.innerHTML=h+'</div>'}catch(x){o.innerHTML='<div class="card msg err">'+esc(x)+'</div>'}finally{b.disabled=false;b.textContent='폴더로 보고서 생성'}};
document.getElementById('f').onsubmit=async e=>{e.preventDefault();const b=document.getElementById('go'),o=document.getElementById('out');
 b.disabled=true;b.textContent='생성 중...';o.innerHTML='';
 try{const r=await fetch('/generate',{method:'POST',body:new FormData(e.target)});const j=await r.json();
  if(!j.ok){o.innerHTML='<div class="card msg err">'+esc(j.error)+'</div>';return}
  let h='<div class="card"><h2>생성 완료</h2><a class="dl" href="/download/'+j.job+'">'+esc(j.filename)+' 다운로드</a>';
  h+='<div class="kv" style="margin-top:12px"><div>보고서 유형</div><div>'+esc(j.type_label)+(j.auto?' (자동 판별)':'')+'</div>';
  h+='<div>자산 입력</div><div>'+j.assets_filled+'건'+(j.append?' (기존 '+j.existing+'건은 그대로)':'')+'</div><div>진단 결과 입력</div><div>'+j.matched.length+'대</div></div>';
  if(j.matched.length){h+='<table><thead><tr><th>호스트</th><th>양호</th><th>취약</th><th>인터뷰</th><th>N/A</th></tr></thead><tbody>';
   j.matched.forEach(m=>{h+='<tr><td>'+esc(m.host)+(m.ip?' <span class="hint">('+esc(m.ip)+')</span>':'')+'</td><td>'+m.c['양호']+'</td><td>'+m.c['취약']+'</td><td>'+m.c['인터뷰']+'</td><td>'+m.c['N/A']+'</td></tr>'});h+='</tbody></table>'}
  if(j.skipped.length)h+='<div class="msg">이미 판정이 입력되어 있어 건드리지 않은 서버: '+j.skipped.map(x=>esc(x.host+(x.ip?' ('+x.ip+')':'')+' ← '+x.file)).join(', ')+'</div>';
  if(j.ambiguous.length)h+='<div class="msg err">같은 호스트명 자산이 여러 개라 IP로도 구분하지 못해 입력하지 않은 결과 파일:<br>'+j.ambiguous.map(x=>esc(x.file)+' → 후보 '+x.candidates.map(c=>esc(c.hostname+' ('+(c.ip||'IP 없음')+')')).join(', ')).join('<br>')+'<br>해당 파일 옆 칸에 <code>호스트명@IP</code> 를 입력해 다시 생성하세요.</div>';
  if(j.ip_mismatch.length)h+='<div class="msg warn">호스트명은 같지만 IP가 다른 결과: '+j.ip_mismatch.map(x=>esc(x.file+' (결과 '+x.result_ip.join(',')+' / 자산 '+x.asset_ip.join(',')+')')).join(', ')+' — 올바른 자산에 들어갔는지 확인하세요.</div>';
  if(j.unmatched.length)h+='<div class="msg warn">자산과 매칭되지 않은 결과 파일: '+j.unmatched.map(esc).join(', ')+' — 호스트명을 직접 입력해 다시 생성하세요.</div>';
  if(j.warnings.length)h+='<div class="msg warn">'+j.warnings.map(esc).join('<br>')+'</div>';
  if(j.errors.length)h+='<div class="msg err">'+j.errors.map(esc).join('<br>')+'</div>';
  if(j.no_result_count)h+='<div class="hint" style="margin-top:8px">결과 파일이 없는 자산 '+j.no_result_count+'건은 판정 칸이 비어 있습니다.</div>';
  o.innerHTML=h+'</div>'}catch(x){o.innerHTML='<div class="card msg err">'+esc(x)+'</div>'}finally{b.disabled=false;b.textContent='보고서 생성'}};
</script></main></body></html>"""


def _types_options() -> str:
    return "".join(f'<option value="{html.escape(t.key)}">{html.escape(t.label)}</option>' for t in load_types())


def _parse_multipart(headers, body: bytes):
    """multipart/form-data -> ([(name, filename|None, bytes)])"""
    msg = BytesParser(policy=HTTP).parsebytes(b"Content-Type: " + headers["Content-Type"].encode() + b"\r\n\r\n" + body)
    out = []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition")
        out.append((name, part.get_filename(), part.get_payload(decode=True) or b""))
    return out


def _safe(name: str) -> str:
    return re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", os.path.basename(name or "file")) or "file"


def generate(parts) -> dict:
    job = uuid.uuid4().hex[:12]
    d = os.path.join(_WORK, job)
    os.makedirs(d)
    tpl = ast = None
    asset_type = None
    append, overwrite = False, []
    results, hosts = [], {}
    for name, fn, data in parts:
        if name == "template" and fn:
            tpl = os.path.join(d, "tpl_" + _safe(fn))
            open(tpl, "wb").write(data)
            tpl_name = _safe(fn)
        elif name == "assets" and fn:
            ast = os.path.join(d, "assets_" + _safe(fn))
            open(ast, "wb").write(data)
        elif name == "type":
            asset_type = data.decode("utf-8").strip() or None
        elif name == "append":
            append = data.decode("utf-8").strip() == "1"
        elif name == "overwrite":
            overwrite = [x.strip() for x in re.split(r"[,\s]+", data.decode("utf-8")) if x.strip()]
        elif name == "results" and fn:
            results.append((_safe(fn), data))
        elif name and name.startswith("host_"):
            hosts[int(name[5:])] = data.decode("utf-8").strip()
    if not tpl or not results:
        return {"ok": False, "error": "보고서 양식과 결과 파일을 선택해 주세요(자산목록은 선택 사항입니다)."}
    paths = []
    for i, (fn, data) in enumerate(results):
        sub = os.path.join(d, f"r{i}")
        os.makedirs(sub)
        p = os.path.join(sub, fn)
        open(p, "wb").write(data)
        paths.append(f"{hosts[i]}={p}" if hosts.get(i) else p)
    out_name = re.sub(r"\.xlsx$", "", tpl_name, flags=re.I) + "_결과입력.xlsx"
    out = os.path.join(d, "out.xlsx")
    r = build_report(tpl, ast, paths, out, asset_type, None, append, overwrite)
    res = r["results"]
    matched = _summarize(res)
    errors = [f"{e['file']}: {e['error']}" if isinstance(e, dict) else str(e) for e in (res.get("errors") or [])]
    warnings = [str(w) for w in (res.get("warnings") or [])]
    for u in r.get("unsupported_files") or []:
        warnings.insert(0, f"읽을 수 없어 제외한 결과 파일 {u['file']}: {u['reason']}")
    if r.get("wrong_platform_files"):
        warnings.insert(0, "양식 유형과 다른 결과 파일은 건너뛰었습니다: " + ", ".join(r["wrong_platform_files"]))
    if r.get("assets_from_results"):
        warnings.insert(0, "자산목록 없이 결과 파일에서 자산 정보(호스트명/IP/OS)를 추출해 채웠습니다. 찾지 못한 항목(IP, OS 등)은 비어 있습니다.")
    if r.get("matched_by_order"):
        warnings.insert(0, "이전 보고서에서 IP를 알 수 없어, 같은 호스트명(" + ", ".join(r["matched_by_order"]) +
                        ")은 자산목록의 순서대로 기존 서버와 짝지었습니다. 자산목록의 순서가 바뀌었다면 확인하세요.")
    with _LOCK:
        _JOBS[job] = (out, out_name)
    return {"ok": True, "job": job, "filename": out_name, "type_label": r["assets"]["report_type_label"],
            "auto": bool(r["assets"].get("auto_detected")), "assets_filled": r["assets"]["filled"],
            "matched": matched, "warnings": warnings, "unmatched": r["unmatched_result_files"], "errors": errors,
            "no_result_count": len(r["assets_without_result"]), "append": append, "existing": r["existing_assets"],
            "skipped": [{"host": x["hostname"], "ip": x.get("ip"), "file": x["result_file"]} for x in r["skipped_existing"]],
            "ambiguous": r["ambiguous"], "ip_mismatch": r["ip_mismatch"]}


_TYPE_OF_PLATFORM = {"linux": "unix_server", "windows": "windows_server", "db": "db", "pc": "pc", "web": "web_was", "hv": "virtualization", "net": "network"}
_RESULT_EXT = (".txt", ".log", ".xml", ".cfg", ".conf")     # 네트워크 장비 설정은 .cfg/.conf 로 받기도 한다


def scan_results(root: str):
    """폴더(또는 파일 하나)의 결과 파일을 읽어 유형별로 나눈다. -> ({보고서 유형: [경로]}, [제외한 파일 {file, reason}], 읽은 파일 수)"""
    from .parsers.detect import detect_platform, parse_any
    files = []
    if os.path.isfile(root):
        files = [root]
    else:
        for dp, _dn, fns in os.walk(root):
            files += [os.path.join(dp, f) for f in sorted(fns) if f.lower().endswith(_RESULT_EXT) and not f.startswith("~$")]
    groups, excluded = {}, []
    for f in sorted(files):
        rel = os.path.relpath(f, root) if os.path.isdir(root) else os.path.basename(f)
        pf = detect_platform(f)
        if pf is None:
            try:
                parse_any(f)
                reason = "알 수 없는 결과 파일 형식"
            except UnsupportedFormat as e:
                reason = str(e)
            except Exception as e:
                reason = f"{type(e).__name__}: {e}"
            excluded.append({"file": rel, "reason": reason})
            continue
        groups.setdefault(_TYPE_OF_PLATFORM[pf], []).append(f)
    return groups, excluded, len(files)


def scan_templates(root: str):
    """양식 폴더(또는 파일)의 .xlsx 를 보고서 유형별로 나눈다. -> ({유형: [경로]}, [유형을 판별하지 못한 파일명])"""
    from .asset_fill import find_asset_sheet
    from .excel_io import plain_inputs
    files = []
    if os.path.isfile(root):
        files = [root]
    else:
        for dp, _dn, fns in os.walk(root):
            files += [os.path.join(dp, f) for f in sorted(fns) if f.lower().endswith(".xlsx") and not f.startswith("~$")]
    by, skipped = {}, []
    for f in files:
        try:
            with plain_inputs(f) as ((pf,), _x):         # DRM 파일은 Excel 로 연 사본으로 판별
                info = find_asset_sheet(pf)
            t = infer_template_type(os.path.basename(f), info["all_sheets"], info["prefilled"])
        except Exception:
            t = None
        if t is None:
            skipped.append(os.path.basename(f))
        else:
            by.setdefault(t, []).append(f)
    return by, skipped


def generate_folder(parts) -> dict:
    import datetime as _dt
    form = {name: data.decode("utf-8").strip() for name, fn, data in parts if name and not fn}
    rdir, tdir = form.get("results_dir", "").strip('"'), form.get("template_dir", "").strip('"')
    apath, odir = form.get("assets_path", "").strip('"'), form.get("out_dir", "").strip('"')
    if not os.path.exists(rdir):
        return {"ok": False, "error": f"결과 폴더를 찾을 수 없습니다: {rdir}"}
    if not os.path.exists(tdir):
        return {"ok": False, "error": f"양식 폴더(파일)를 찾을 수 없습니다: {tdir}"}
    if apath and not os.path.isfile(apath):
        return {"ok": False, "error": f"자산목록 파일을 찾을 수 없습니다: {apath}"}
    groups, excluded, total = scan_results(rdir)
    if not groups:
        why = f" (제외 {len(excluded)}개: {excluded[0]['file']} — {excluded[0]['reason']})" if excluded else ""
        return {"ok": False, "error": "읽을 수 있는 진단 결과 파일이 없습니다." + why}
    templates, tskipped = scan_templates(tdir)
    stamp = _dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_root = odir or os.path.join(os.getcwd(), "output", "웹결과_" + stamp)
    os.makedirs(out_root, exist_ok=True)
    reports, no_template, made = [], [], []
    for t, paths in groups.items():
        tpls = templates.get(t) or []
        if not tpls:
            no_template.append(f"{label_of(t)}({len(paths)}개 파일)")
            continue
        for tpl in tpls:
            name = re.sub(r"\.xlsx$", "", os.path.basename(tpl), flags=re.I) + "_결과입력.xlsx"
            out = os.path.join(out_root, name)
            rp = {"name": name, "type_label": label_of(t), "matched": [], "warnings": [], "error": None}
            try:
                r = build_report(tpl, apath or None, list(paths), out, None, None, False, [])
                rp["matched"] = _summarize(r["results"])
                rp["warnings"] = _report_warnings(r)
                made.append(out)
            except (UnsupportedFormat, ValueError, ExcelIOError) as e:
                rp["error"] = str(e)
            except Exception as e:
                traceback.print_exc()
                rp["error"] = f"생성 중 오류({type(e).__name__}): {e}"
            reports.append(rp)
    if not made:
        msgs = [x["error"] for x in reports if x["error"]][:2] + no_template[:2]
        return {"ok": False, "error": "만들어진 보고서가 없습니다. " + ("; ".join(msgs) if msgs else "양식 유형과 결과 유형이 맞는지 확인해 주세요.")}
    zpath = os.path.join(_WORK, "result_" + uuid.uuid4().hex[:8] + ".zip")
    with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
        for f in made:
            z.write(f, os.path.basename(f))
    job = uuid.uuid4().hex[:12]
    zname = f"결과보고서_{stamp}.zip"
    with _LOCK:
        _JOBS[job] = (zpath, zname)
    by_type = {label_of(t): len(p) for t, p in groups.items()}
    return {"ok": True, "job": job, "filename": zname, "saved_to": out_root, "reports": reports, "no_template": no_template,
            "excluded": excluded, "templates_skipped": tskipped,
            "counts": {"total": total, "by_type": by_type, "excluded": len(excluded)}}


def _report_warnings(r: dict):
    w = [str(x) for x in (r["results"].get("warnings") or [])]
    for u in r.get("unsupported_files") or []:
        w.insert(0, f"읽을 수 없어 제외한 결과 파일 {u['file']}: {u['reason']}")
    if r.get("ambiguous"):
        w.append("같은 호스트명 자산이 여러 개라 구분하지 못한 결과 파일: " + ", ".join(x["file"] for x in r["ambiguous"]))
    if r.get("unmatched_result_files"):
        w.append("자산과 매칭되지 않은 결과 파일: " + ", ".join(r["unmatched_result_files"]))
    if r.get("assets_from_results"):
        w.append("자산목록 없이 결과 파일에서 자산 정보(호스트명/IP/OS)를 추출해 채웠습니다.")
    return w


def _summarize(res: dict):
    """보고서 입력에 쓰인 서버별 판정 집계(fill_results 의 filled_assets)."""
    matched = []
    for a in res.get("filled_assets") or []:
        if isinstance(a, dict):
            c = a.get("counts") or {}
            matched.append({"host": a.get("hostname") or "?", "ip": a.get("ip"),
                            "c": {k: c.get(k, 0) for k in ("양호", "취약", "인터뷰", "N/A")}})
        else:
            matched.append({"host": str(a), "c": {"양호": "-", "취약": "-", "인터뷰": "-", "N/A": "-"}})
    return matched


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body: bytes, ctype="text/html; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            self._send(200, PAGE.replace("%%TYPES%%", _types_options()).encode("utf-8"))
        elif p.startswith("/download/"):
            job = unquote(p[len("/download/"):])
            with _LOCK:
                item = _JOBS.get(job)
            if not item or not os.path.exists(item[0]):
                return self._send(404, "만료되었거나 없는 파일입니다.".encode("utf-8"), "text/plain; charset=utf-8")
            data = open(item[0], "rb").read()
            self._send(200, data, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                       {"Content-Disposition": "attachment; filename*=UTF-8''" + quote(item[1])})
        else:
            self._send(404, b"not found", "text/plain")

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/generate", "/generate_folder"):
            return self._send(404, b"not found", "text/plain")
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0 or n > MAX_BODY:
            return self._json({"ok": False, "error": "업로드 크기가 올바르지 않습니다."})
        body = self.rfile.read(n)
        try:
            parts = _parse_multipart(self.headers, body)
            self._json(generate_folder(parts) if path == "/generate_folder" else generate(parts))
        except (UnsupportedFormat, ValueError, ExcelIOError) as e:
            self._json({"ok": False, "error": str(e)})
        except zipfile.BadZipFile:
            self._json({"ok": False, "error": "엑셀(.xlsx) 파일이 아니거나 손상된 파일입니다. 양식과 자산목록 파일을 확인해 주세요."})
        except Exception as e:
            traceback.print_exc()
            self._json({"ok": False, "error": f"생성 중 오류({type(e).__name__}): {e}"})

    def _json(self, obj):
        self._send(200, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")


def serve(port: int = 8765, open_browser: bool = True):
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"UI 실행 중: {url}  (종료: Ctrl+C)")
    if open_browser:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        shutil.rmtree(_WORK, ignore_errors=True)
