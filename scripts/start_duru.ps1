param(
    [string]$DataDir = "",
    [string]$ConfigPath = "",
    [switch]$NoWorker
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EffectiveDataDir = if ($DataDir) { $DataDir } else { $RootDir }
$EffectiveConfig = if ($ConfigPath) { $ConfigPath } else { Join-Path $RootDir "config\providers.toml" }

$MemoryDir = Join-Path $EffectiveDataDir "memory"
$LogsDir = Join-Path $EffectiveDataDir "logs"
$PidFile = Join-Path $MemoryDir "duru_runtime.pid"
$PortsFile = Join-Path $MemoryDir "duru_runtime_ports.json"
$StdoutLog = Join-Path $LogsDir "runtime_stdout.log"
$StderrLog = Join-Path $LogsDir "runtime_stderr.log"

[void][IO.Directory]::CreateDirectory($MemoryDir)
[void][IO.Directory]::CreateDirectory($LogsDir)

# Çift uygulama başlatılmasını engelle
if (Test-Path -LiteralPath $PidFile) {
    $ExistingPidRaw = (Get-Content -LiteralPath $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
    $ExistingPid = 0
    if ([int]::TryParse($ExistingPidRaw, [ref]$ExistingPid) -and $ExistingPid -gt 0) {
        $Proc = Get-Process -Id $ExistingPid -ErrorAction SilentlyContinue
        if ($null -ne $Proc) {
            Write-Host "Duru.ai zaten çalışıyor (PID=$ExistingPid). Çift başlatma engellendi." -ForegroundColor Yellow
            exit 1
        }
    }
}

$PythonCmd = Get-Command python -ErrorAction Stop
$PyArgs = @("-m", "core.runtime_app", "--root", $RootDir, "--data-dir", $EffectiveDataDir, "--config", $EffectiveConfig)
if ($NoWorker) {
    $PyArgs += "--no-worker"
}

$Started = Start-Process -FilePath $PythonCmd.Source `
    -ArgumentList $PyArgs `
    -WorkingDirectory $RootDir `
    -WindowStyle Hidden `
    -RedirectStandardOutput $StdoutLog `
    -RedirectStandardError $StderrLog `
    -PassThru

$Ready = $false
$DashPort = 8765
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 300
    if (Test-Path -LiteralPath $PortsFile) {
        try {
            $PortsJson = Get-Content -LiteralPath $PortsFile -Raw | ConvertFrom-Json
            if ($PortsJson.dashboard_port) { $DashPort = [int]$PortsJson.dashboard_port }
            $Health = Invoke-RestMethod -Uri "http://127.0.0.1:$DashPort/api/health" -TimeoutSec 2
            if ($Health.status -eq "ok") {
                $Ready = $true
                break
            }
        } catch {
            # Sunucu ayağa kalkana kadar bekle
        }
    }
    if ($Started.HasExited) {
        break
    }
}

if (-not $Ready) {
    Write-Host "Duru.ai başlatılamadı. Lütfen $StderrLog dosyasını kontrol edin." -ForegroundColor Red
    exit 1
}

$PortsInfo = Get-Content -LiteralPath $PortsFile -Raw | ConvertFrom-Json
$RealPid = if ($PortsInfo.pid) { $PortsInfo.pid } else { $Started.Id }
Write-Host "Duru.ai başlatıldı (PID=$RealPid)." -ForegroundColor Green
Write-Host "  Dashboard : http://$($PortsInfo.dashboard_host):$($PortsInfo.dashboard_port)"
Write-Host "  MCP HTTP  : http://$($PortsInfo.mcp_host):$($PortsInfo.mcp_port)/mcp"
