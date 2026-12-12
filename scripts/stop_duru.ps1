param(
    [string]$DataDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EffectiveDataDir = if ($DataDir) { $DataDir } else { $RootDir }
$MemoryDir = Join-Path $EffectiveDataDir "memory"
$PidFile = Join-Path $MemoryDir "duru_runtime.pid"
$LockFile = Join-Path $MemoryDir "duru_runtime.lock"
$PortsFile = Join-Path $MemoryDir "duru_runtime_ports.json"

if (-not (Test-Path -LiteralPath $PidFile)) {
    Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $PortsFile -Force -ErrorAction SilentlyContinue
    Write-Host "Duru.ai şu anda çalışmıyor." -ForegroundColor Yellow
    exit 0
}

$PidRaw = (Get-Content -LiteralPath $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
$TargetPid = 0
if (-not ([int]::TryParse($PidRaw, [ref]$TargetPid)) -or $TargetPid -le 0) {
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $PortsFile -Force -ErrorAction SilentlyContinue
    Write-Host "Geçersiz PID kaydı temizlendi." -ForegroundColor Yellow
    exit 0
}

$Proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
if ($null -ne $Proc) {
    Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 200
        if ($null -eq (Get-Process -Id $TargetPid -ErrorAction SilentlyContinue)) {
            break
        }
    }
}

Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue
Remove-Item -LiteralPath $PortsFile -Force -ErrorAction SilentlyContinue

Write-Host "Duru.ai durduruldu (PID=$TargetPid)." -ForegroundColor Green
