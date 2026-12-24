<#
.SYNOPSIS
    Safely stops PhoneKey Desktop, Background Service, and verified PhoneKey Backend instances.
.DESCRIPTION
    Phase 08A safe shutdown helper compatible with Windows PowerShell 5.1 and PowerShell 7+:
      - Uses strictly ASCII-safe script text and relative paths.
      - Gracefully closes PhoneKey.exe (Desktop UI).
      - Stops PhoneKey.Service.exe so exclusive relay ownership mutex and named pipe close cleanly.
      - Stops ONLY verified PhoneKey backend processes:
          1) The PID recorded in Server/data/local-tls/local-server.pid (Local Wi-Fi Mode), AND
          2) Verified PhoneKey backend processes launched from this repository's Server folder
             (such as npm run dev / tsx watch src/server.ts or node dist/server.js).
        NEVER terminates unrelated Node.js applications.
#>
[CmdletBinding()]
param(
    [int]$Port = 8443,
    [switch]$KeepDesktop,
    [switch]$KeepBackend
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServerDir = Join-Path $RepoRoot "Server"
$PidFile = Join-Path $ServerDir "data\local-tls\local-server.pid"

function Get-ProcessInfoTable {
    try {
        return @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop |
            Select-Object ProcessId, ParentProcessId, Name, CommandLine)
    } catch {
        try {
            return @(Get-WmiObject -Class Win32_Process -ErrorAction Stop |
                Select-Object ProcessId, ParentProcessId, Name, CommandLine)
        } catch {
            return @()
        }
    }
}

function Test-IsPhoneKeyServerCommandLine {
    param(
        [string]$CommandLine,
        [string]$ExpectedServerDir
    )
    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        return $false
    }

    $lowerCmd = $CommandLine.ToLowerInvariant()
    $winDir = $ExpectedServerDir.ToLowerInvariant()
    $slashDir = $winDir.Replace("\", "/")
    $uriDir = $slashDir.Replace(" ", "%20")

    $referencesThisServerDir =
        $lowerCmd.Contains($winDir) -or
        $lowerCmd.Contains($slashDir) -or
        $lowerCmd.Contains($uriDir)

    $referencesEntryPoint =
        $lowerCmd.Contains("scripts/start-local-wifi.mjs") -or
        $lowerCmd.Contains("scripts\start-local-wifi.mjs") -or
        $lowerCmd.Contains("scripts/dev-local-wifi.ts") -or
        $lowerCmd.Contains("scripts\dev-local-wifi.ts") -or
        $lowerCmd.Contains("src/server.ts") -or
        $lowerCmd.Contains("src\server.ts") -or
        $lowerCmd.Contains("dist/server.js") -or
        $lowerCmd.Contains("dist\server.js")

    return ($referencesThisServerDir -and $referencesEntryPoint)
}

function Stop-PidCleanly {
    param(
        [int]$TargetPid,
        [string]$Label
    )
    $proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
    if (-not $proc -or $proc.HasExited) {
        return $false
    }
    try {
        Stop-Process -Id $TargetPid -ErrorAction SilentlyContinue
        try { $null = $proc.WaitForExit(3000) } catch {}
        $still = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
        if ($still -and -not $still.HasExited) {
            Stop-Process -Id $TargetPid -Force -ErrorAction SilentlyContinue
            try { $null = $still.WaitForExit(2000) } catch {}
        }
        Write-Host "[Backend] Stopped $Label (PID $TargetPid)." -ForegroundColor Green
        return $true
    } catch {
        Write-Warning "[Backend] Could not stop $Label (PID ${TargetPid}): $($_.Exception.Message)"
        return $false
    }
}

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

# 2. Stop Background Service instances cleanly (Windows Service if active, else console processes)
$installedWinSvc = Get-Service -Name "PhoneKeyBackgroundService" -ErrorAction SilentlyContinue
if ($null -ne $installedWinSvc -and $installedWinSvc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    try {
        Stop-Service -Name "PhoneKeyBackgroundService" -Force -ErrorAction Stop
        $installedWinSvc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 15))
        Write-Host "[Service] Stopped Windows Service 'PhoneKeyBackgroundService'." -ForegroundColor Green
    } catch {
        Write-Warning "[Service] Windows Service 'PhoneKeyBackgroundService' requires Administrator rights to stop: run .\scripts\stop-phonekey-service.ps1 elevated."
    }
}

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

# 3. Stop ONLY verified PhoneKey Backend instances (Local Wi-Fi PID file + verified workspace Server processes)
if (-not $KeepBackend) {
    $stoppedAnyBackend = $false
    $stoppedPids = New-Object System.Collections.Generic.HashSet[int]

    # 3a. Stop Local Wi-Fi Mode backend recorded in local-server.pid
    if (Test-Path $PidFile) {
        $rawPid = (Get-Content -Path $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        $targetPid = 0
        if ($rawPid -and [int]::TryParse($rawPid.Trim(), [ref]$targetPid) -and $targetPid -gt 0) {
            $nodeProc = Get-Process -Id $targetPid -ErrorAction SilentlyContinue
            if ($nodeProc -and -not $nodeProc.HasExited -and $nodeProc.ProcessName -like "*node*") {
                if (Stop-PidCleanly -TargetPid $targetPid -Label "PhoneKey Local Wi-Fi backend") {
                    $stoppedAnyBackend = $true
                    $null = $stoppedPids.Add($targetPid)
                }
            }
        }
        Remove-Item -Path $PidFile -Force -ErrorAction SilentlyContinue
    }

    # 3b. Detect and stop verified PhoneKey dev/CLI backend instances from this repository's Server folder
    #     (e.g., npm run dev -> cmd.exe tsx watch -> node tsx -> node src/server.ts)
    $procTable = @(Get-ProcessInfoTable)
    $byId = @{}
    foreach ($entry in $procTable) {
        $byId[[int]$entry.ProcessId] = $entry
    }

    $matchedBackendPids = New-Object System.Collections.Generic.List[int]
    $watcherWrapperPids = New-Object System.Collections.Generic.List[int]

    foreach ($entry in $procTable) {
        $entryPid = [int]$entry.ProcessId
        if ($stoppedPids.Contains($entryPid)) {
            continue
        }
        $nameLower = ([string]$entry.Name).ToLowerInvariant()
        $cmd = [string]$entry.CommandLine
        if ($nameLower -ne "node.exe") {
            continue
        }
        if (Test-IsPhoneKeyServerCommandLine -CommandLine $cmd -ExpectedServerDir $ServerDir) {
            $isWatcher = $cmd.ToLowerInvariant().Contains("tsx") -and $cmd.ToLowerInvariant().Contains(" watch ")
            if ($isWatcher) {
                $watcherWrapperPids.Add($entryPid)
            } else {
                $matchedBackendPids.Add($entryPid)
            }

            # Also include immediate cmd.exe watcher wrapper ("cmd.exe /d /s /c tsx watch src/server.ts")
            $parentId = [int]$entry.ParentProcessId
            if ($parentId -gt 0 -and $byId.ContainsKey($parentId)) {
                $parent = $byId[$parentId]
                $parentName = ([string]$parent.Name).ToLowerInvariant()
                $parentCmd = ([string]$parent.CommandLine).ToLowerInvariant()
                if ($parentName -eq "cmd.exe" -and $parentCmd.Contains("tsx watch src/server.ts")) {
                    if (-not $watcherWrapperPids.Contains($parentId)) {
                        $watcherWrapperPids.Add($parentId)
                    }
                }
            }
        }
    }

    # Stop watcher wrappers FIRST so tsx watch cannot respawn src/server.ts during shutdown
    foreach ($wPid in $watcherWrapperPids) {
        if (-not $stoppedPids.Contains($wPid)) {
            if (Stop-PidCleanly -TargetPid $wPid -Label "PhoneKey backend watcher") {
                $stoppedAnyBackend = $true
                $null = $stoppedPids.Add($wPid)
            }
        }
    }

    foreach ($bPid in $matchedBackendPids) {
        if (-not $stoppedPids.Contains($bPid)) {
            if (Stop-PidCleanly -TargetPid $bPid -Label "PhoneKey backend process") {
                $stoppedAnyBackend = $true
                $null = $stoppedPids.Add($bPid)
            }
        }
    }

    if (-not $stoppedAnyBackend) {
        Write-Host "[Backend] No active PhoneKey backend process found." -ForegroundColor Gray
    }
}

Write-Host "PhoneKey shutdown complete." -ForegroundColor Cyan
Write-Host ""
