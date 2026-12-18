<#
.SYNOPSIS
    Safely stops PhoneKey Desktop, Background Service, and locally launched Local Wi-Fi Backend.
.DESCRIPTION
    Phase 08A safe shutdown helper using strictly relative paths:
      - Gracefully closes PhoneKey.exe (Desktop UI).
      - Stops PhoneKey.Service.exe so exclusive relay ownership mutex and named pipe close cleanly.
      - Stops ONLY the verified PhoneKey Node.js PID recorded in Server/data/local-tls/local-server.pid
        (never terminates unrelated Node.js processes).
#>
[CmdletBinding()]
param(
    [switch]$KeepDesktop,
    [switch]$KeepBackend
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$PidFile = Join-Path $RepoRoot "Server\data\local-tls\local-server.pid"

Write-Host ""
Write-Host "Stopping PhoneKey local stack..." -ForegroundColor Cyan

# 1. Stop Desktop WPF application gracefully
if (-not $KeepDesktop) {
    $desktopProcs = @(Get-Process -Name "PhoneKey" -ErrorAction SilentlyContinue)
    if ($desktopProcs.Count -eq 0) {
        Write-Host "[Desktop] Not running." -ForegroundColor Gray
    } else {
        foreach ($p in $desktopProcs) {
            try {
                if ($p.MainWindowHandle -ne [IntPtr]::Zero) {
                    $null = $p.CloseMainWindow()
                    $null = $p.WaitForExit(4000)
                }
                if (-not $p.HasExited) {
                    Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                }
                Write-Host "[Desktop] Stopped PhoneKey.exe (PID $($p.Id))." -ForegroundColor Green
            } catch {
                Write-Warning "[Desktop] Could not stop PID $($p.Id): $($_.Exception.Message)"
            }
        }
    }
}

# 2. Stop Background Service instances cleanly
$serviceProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
if ($serviceProcs.Count -eq 0) {
    Write-Host "[Service] Not running." -ForegroundColor Gray
} else {
    foreach ($p in $serviceProcs) {
        try {
            Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
            $null = $p.WaitForExit(4000)
            if (-not $p.HasExited) {
                Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
            }
            Write-Host "[Service] Stopped PhoneKey.Service.exe (PID $($p.Id))." -ForegroundColor Green
        } catch {
            Write-Warning "[Service] Could not stop PID $($p.Id): $($_.Exception.Message)"
        }
    }
}

# 3. Stop ONLY the verified PhoneKey Local Wi-Fi backend PID (never kill unrelated node processes)
if (-not $KeepBackend) {
    if (Test-Path $PidFile) {
        $rawPid = (Get-Content -Path $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        $targetPid = 0
        if ($rawPid -and [int]::TryParse($rawPid.Trim(), [ref]$targetPid) -and $targetPid -gt 0) {
            $nodeProc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
            if ($nodeProc -and -not $nodeProc.HasExited -and $nodeProc.ProcessName -like "*node*") {
                try {
                    Stop-Process -Id $targetPid -ErrorAction SilentlyContinue
                    $null = $nodeProc.WaitForExit(4000)
                    if (-not $nodeProc.HasExited) {
                        Stop-Process -Id $targetPid -Force -ErrorAction SilentlyContinue
                    }
                    Write-Host "[Backend] Stopped PhoneKey Local Wi-Fi backend (PID $targetPid)." -ForegroundColor Green
                } catch {
                    Write-Warning "[Backend] Could not stop PID ${targetPid}: $($_.Exception.Message)"
                }
            } else {
                Write-Host "[Backend] PID $targetPid is no longer running." -ForegroundColor Gray
            }
        }
        Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
    } else {
        Write-Host "[Backend] No active local-server.pid found." -ForegroundColor Gray
    }
}

Write-Host "PhoneKey shutdown complete." -ForegroundColor Cyan
Write-Host ""
