$ErrorActionPreference = "Continue"
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$svc = "ALSysIO64"

foreach ($s in $svc, "SIVDRIVER", "ArgusMonitorCTL") {
    sc.exe stop $s | Out-Null
    sc.exe delete $s | Out-Null
}
Start-Sleep -Milliseconds 300

sc.exe create $svc type= kernel binPath= "$dir\ALSysIO64.sys" | Out-Null
sc.exe start $svc | Out-Null
Start-Sleep -Milliseconds 300

Remove-Item (Join-Path $dir "mock_state.txt") -ErrorAction SilentlyContinue
& (Join-Path $dir "mock_cheat.exe")
$code = $LASTEXITCODE

Get-Process mock_game -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
sc.exe stop $svc | Out-Null
sc.exe delete $svc | Out-Null

exit $code
