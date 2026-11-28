# 엑셀 COM으로 파일을 실제로 열어 정상 로드/재계산 여부와 지정 셀 값을 JSON으로 출력한다.
# 사용: powershell -File excel_check.ps1 -Path <xlsx> -Cells "시트!A1","시트!B2"
param(
  [Parameter(Mandatory=$true)][string]$Path,
  [string[]]$Cells = @(),
  [string]$Out = ''
)
$ErrorActionPreference = 'Stop'
$Cells = @($Cells | ForEach-Object { $_ -split ',' } | Where-Object { $_ })   # -File 사용 시 쉼표 목록이 한 문자열로 전달됨
$result = [ordered]@{ path = $Path; opened = $false; error = $null; sheets = @(); cells = [ordered]@{}; errors = @() }
$xl = $null
$wb = $null
# 직전 엑셀 인스턴스가 종료되는 중이면 COM 호출이 일시적으로 실패할 수 있어 새 인스턴스로 재시도한다
for ($attempt = 1; $attempt -le 4 -and -not $wb; $attempt++) {
  try {
    $xl = New-Object -ComObject Excel.Application
    $xl.Visible = $false
    $xl.DisplayAlerts = $false
    $xl.AskToUpdateLinks = $false
    $wb = $xl.Workbooks.Open((Resolve-Path $Path).Path, 0, $true)  # 읽기전용
  } catch {
    $result.error = "open attempt ${attempt}: " + $_.Exception.Message
    try { if ($xl) { $xl.Quit(); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($xl) } } catch {}
    $xl = $null; $wb = $null
    Start-Sleep -Seconds 3
  }
}
try {
  if (-not $wb) { throw $result.error }
  $result.error = $null
  $result.opened = $true
  Start-Sleep -Milliseconds 1500   # 로드/재계산 대기 (fullCalcOnLoad)
  $n = 0
  for ($i=1; $i -le 300; $i++) { try { $nm = [string]$wb.Worksheets.Item($i).Name; $result.sheets += $nm; $n = $i } catch { break } }
  foreach ($c in $Cells) {
    $sn, $addr = $c.Split('!', 2)
    $result.cells[$c] = [string]$wb.Worksheets.Item($sn).Range($addr).Text
  }
  # 수식 오류(#REF!, #NAME? 등) 개수 집계
  for ($i=1; $i -le $n; $i++) {
    $ws = $wb.Worksheets.Item($i)
    try {
      $err = $ws.UsedRange.SpecialCells(-4123, 16)   # xlCellTypeFormulas, xlErrors
      $result.errors += ([string]$ws.Name + ': ' + $err.Count)
    } catch {}
  }
  $wb.Close($false)
} catch {
  $result.error = $_.Exception.Message + ' @ ' + $_.InvocationInfo.ScriptLineNumber
} finally {
  try { if ($xl) { $xl.Quit(); [void][Runtime.InteropServices.Marshal]::ReleaseComObject($xl) } } catch {}
}
$json = $result | ConvertTo-Json -Depth 5
if ($Out) { [IO.File]::WriteAllText($Out, $json, (New-Object Text.UTF8Encoding($false))) } else { $json }
