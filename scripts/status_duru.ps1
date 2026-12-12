param(
    [string]$DataDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$EffectiveDataDir = if ($DataDir) { $DataDir } else { $RootDir }
$MemoryDir = Join-Path $EffectiveDataDir "memory"
$PidFile = Join-Path $MemoryDir "duru_runtime.pid"
$PortsFile = Join-Path $MemoryDir "duru_runtime_ports.json"

if (-not (Test-Path -LiteralPath $PidFile)) {
    Write-Host "Durum: DURDU (çalışan PID kaydı yok)." -ForegroundColor Yellow
    exit 0
}

$PidRaw = (Get-Content -LiteralPath $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
$TargetPid = 0
$ProcVisible = ([int]::TryParse($PidRaw, [ref]$TargetPid)) -and ($null -ne (Get-Process -Id $TargetPid -ErrorAction SilentlyContinue))
$HeartbeatAlive = $false
$PortsInfo = $null

if (Test-Path -LiteralPath $PortsFile) {
    try {
        $PortsInfo = Get-Content -LiteralPath $PortsFile -Raw | ConvertFrom-Json
        if ($PortsInfo.PSObject.Properties["heartbeat_epoch"] -and $null -ne $PortsInfo.heartbeat_epoch) {
            $NowEpoch = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
            if (($NowEpoch - [double]$PortsInfo.heartbeat_epoch) -lt 20) {
                $HeartbeatAlive = $true
            }
        }
    } catch {
        $PortsInfo = $null
    }
}

if ((-not $ProcVisible) -and (-not $HeartbeatAlive)) {
    Write-Host "Durum: DURDU (eski PID dosyası mevcut: $PidRaw)." -ForegroundColor Yellow
    exit 0
}

if ($ProcVisible) {
    Write-Host "Durum: ÇALIŞIYOR (PID=$TargetPid)" -ForegroundColor Green
} else {
    Write-Host "Durum: ÇALIŞIYOR (PID=$PidRaw, heartbeat aktif — kısıtlı süreç görünümü)" -ForegroundColor Green
}

if ($null -ne $PortsInfo) {
    Write-Host "  Dashboard : http://$($PortsInfo.dashboard_host):$($PortsInfo.dashboard_port)"
    Write-Host "  MCP HTTP  : http://$($PortsInfo.mcp_host):$($PortsInfo.mcp_port)/mcp"
    try {
        $Overview = Invoke-RestMethod -Uri "http://$($PortsInfo.dashboard_host):$($PortsInfo.dashboard_port)/api/overview" -TimeoutSec 3
        Write-Host "  Görevler  : Toplam=$($Overview.summary.total) | Bekleyen=$($Overview.summary.pending) | Aktif=$($Overview.summary.active) | Biten=$($Overview.summary.finished)"
        foreach ($p in $Overview.providers) {
            Write-Host "  Sağlayıcı : #$($p.priority) $($p.display_name)"
            $AcceptsTasks = if ($p.can_accept_tasks) { "evet" } else { "hayır" }
            Write-Host "    Görev hazırlığı: $($p.readiness) | Görev alabilir: $AcceptsTasks | $($p.readiness_detail)"
            Write-Host "    Teknik sağlık : $($p.health_status) | $($p.health_detail)"
        }
    } catch {
        Write-Host "  API yanıtı alınamadı (kısıtlı sandbox ağı olabilir): $($_.Exception.Message)" -ForegroundColor Yellow
    }
}
