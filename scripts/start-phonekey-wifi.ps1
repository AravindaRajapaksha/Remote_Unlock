<#
.SYNOPSIS
    Starts PhoneKey in Self-Hosted Local Wi-Fi Mode (Backend + 1 Background Service + Desktop UI).
.DESCRIPTION
    Phase 08A unified launcher compatible with Windows PowerShell 5.1 and PowerShell 7+:
      - Uses strictly ASCII-safe script text and relative paths (no hardcoded developer paths).
      - Detects existing PhoneKey Local Wi-Fi or USB Development backend processes without
        touching unrelated Node.js applications.
      - Prevents duplicate backend, background service, and desktop processes.
      - Starts the PhoneKey Node.js backend in DEPLOYMENT_MODE=local_wifi (HTTPS/WSS + pinned ECDSA P-256 cert).
      - Waits for backend readiness and displays the PC's private LAN HTTPS URL and certificate fingerprints.
      - Starts exactly one PhoneKey.Service instance (exclusive relay WebSocket owner).
      - Launches the PhoneKey WPF desktop application (IPC control & QR code display).
      - NEVER installs permanent Windows services and NEVER modifies Windows Firewall rules.
.PARAMETER Port
    TCP port for Local Wi-Fi HTTPS/WSS server (default: 8443).
.PARAMETER BindAddress
    Optional local bind address (default: 0.0.0.0; server enforces RFC 1918 private LAN isolation).
.PARAMETER Configuration
    Windows build configuration to launch: Release (default) or Debug.
.PARAMETER StopExistingDevBackend
    If a PhoneKey USB Development Mode backend (npm run dev / tsx watch / dist/server.js) is
    already listening on the target port, stop that verified PhoneKey dev backend first before
    starting Local Wi-Fi Mode. Never terminates unrelated Node.js processes.
.PARAMETER NoDesktop
    Start only the Local Wi-Fi backend and Background Service without opening the WPF desktop window.
#>
[CmdletBinding()]
param(
    [int]$Port = 8443,
    [string]$BindAddress = "0.0.0.0",
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [switch]$StopExistingDevBackend,
    [switch]$NoDesktop
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServerDir = Join-Path $RepoRoot "Server"
$TlsDir = Join-Path $ServerDir "data\local-tls"
$PidFile = Join-Path $TlsDir "local-server.pid"
$InfoFile = Join-Path $TlsDir "local-server-info.json"
$ServerLogOut = Join-Path $TlsDir "local-server.stdout.log"
$ServerLogErr = Join-Path $TlsDir "local-server.stderr.log"

function Test-TcpPortListening {
    param(
        [string]$TargetHost,
        [int]$TargetPort
    )
    $client = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $async = $client.BeginConnect($TargetHost, $TargetPort, $null, $null)
        $connected = $async.AsyncWaitHandle.WaitOne(500, $false)
        if ($connected -and $client.Connected) {
            $client.EndConnect($async)
            return $true
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($null -ne $client) {
            try { $client.Close() } catch {}
        }
    }
}

function Get-ListeningPidsOnPort {
    param([int]$TargetPort)
    $pids = New-Object System.Collections.Generic.List[int]
    try {
        $conns = @(Get-NetTCPConnection -LocalPort $TargetPort -State Listen -ErrorAction Stop)
        foreach ($c in $conns) {
            $ownerPid = [int]$c.OwningProcess
            if ($ownerPid -gt 0 -and -not $pids.Contains($ownerPid)) {
                $pids.Add($ownerPid)
            }
        }
        if ($pids.Count -gt 0) {
            return $pids.ToArray()
        }
    } catch {
        # Fallback to netstat below
    }

    try {
        $lines = @(netstat -ano -p TCP 2>$null)
        $pattern = "^\s*TCP\s+\S+:" + [regex]::Escape([string]$TargetPort) + "\s+\S+\s+LISTENING\s+(\d+)\s*$"
        foreach ($line in $lines) {
            if ($line -match $pattern) {
                $parsed = [int]$Matches[1]
                if ($parsed -gt 0 -and -not $pids.Contains($parsed)) {
                    $pids.Add($parsed)
                }
            }
        }
    } catch {
        # Ignore netstat fallback errors
    }

    return $pids.ToArray()
}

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

    if ($referencesThisServerDir -and $referencesEntryPoint) {
        return $true
    }

    return $false
}

function Get-RunningLocalWifiBackendPid {
    if (Test-Path $PidFile) {
        $raw = (Get-Content -Path $PidFile -ErrorAction SilentlyContinue | Select-Object -First 1)
        $parsedPid = 0
        if ($raw -and [int]::TryParse($raw.Trim(), [ref]$parsedPid) -and $parsedPid -gt 0) {
            $proc = Get-Process -Id $parsedPid -ErrorAction SilentlyContinue
            if ($proc -and -not $proc.HasExited -and $proc.ProcessName -like "*node*") {
                return $parsedPid
            }
        }
    }
    return $null
}

function Get-VerifiedPhoneKeyBackendOnPort {
    param([int]$TargetPort)
    $listeningPids = @(Get-ListeningPidsOnPort -TargetPort $TargetPort)
    if ($listeningPids.Count -eq 0) {
        return $null
    }

    $procTable = @(Get-ProcessInfoTable)
    $byId = @{}
    foreach ($entry in $procTable) {
        $byId[[int]$entry.ProcessId] = $entry
    }

    foreach ($listenPid in $listeningPids) {
        if (-not $byId.ContainsKey($listenPid)) {
            continue
        }
        $p = $byId[$listenPid]
        $cmd = [string]$p.CommandLine
        $isPhoneKey = Test-IsPhoneKeyServerCommandLine -CommandLine $cmd -ExpectedServerDir $ServerDir

        # Also check immediate parent when node runs relative "scripts/start-local-wifi.mjs" or "src/server.ts"
        $ancestors = New-Object System.Collections.Generic.List[object]
        $cur = $p
        for ($depth = 0; $depth -lt 3; $depth++) {
            $parentId = [int]$cur.ParentProcessId
            if ($parentId -le 0 -or -not $byId.ContainsKey($parentId)) {
                break
            }
            $parent = $byId[$parentId]
            $parentCmd = [string]$parent.CommandLine
            $parentName = ([string]$parent.Name).ToLowerInvariant()
            if (Test-IsPhoneKeyServerCommandLine -CommandLine $parentCmd -ExpectedServerDir $ServerDir) {
                $isPhoneKey = $true
                $ancestors.Add($parent)
            } elseif (($parentName -eq "cmd.exe" -or $parentName -eq "node.exe") -and
                      ($parentCmd.ToLowerInvariant().Contains("tsx watch src/server.ts") -or
                       $parentCmd.ToLowerInvariant().Contains("scripts/start-local-wifi.mjs") -or
                       $parentCmd.ToLowerInvariant().Contains("scripts\start-local-wifi.mjs"))) {
                $ancestors.Add($parent)
            } else {
                break
            }
            $cur = $parent
        }

        if ($isPhoneKey) {
            $mode = "usb_development"
            if ($cmd.ToLowerInvariant().Contains("start-local-wifi") -or
                $cmd.ToLowerInvariant().Contains("dev-local-wifi")) {
                $mode = "local_wifi"
            }
            return [PSCustomObject]@{
                IsPhoneKey  = $true
                Mode        = $mode
                ListenerPid = $listenPid
                ProcessName = [string]$p.Name
                CommandLine = $cmd
                Ancestors   = $ancestors.ToArray()
            }
        }

        return [PSCustomObject]@{
            IsPhoneKey  = $false
            Mode        = "unknown"
            ListenerPid = $listenPid
            ProcessName = [string]$p.Name
            CommandLine = $cmd
            Ancestors   = @()
        }
    }

    return $null
}

function Resolve-WindowsBinary {
    param(
        [string]$ProjectRelativePath,
        [string]$ExeName
    )
    if ($Configuration -eq "Release") {
        $configs = @("Release", "Debug")
    } else {
        $configs = @("Debug", "Release")
    }

    foreach ($cfg in $configs) {
        $candidate = Join-Path $RepoRoot ("Windows\src\" + $ProjectRelativePath + "\bin\" + $cfg + "\net10.0-windows10.0.19041.0\" + $ExeName)
        if (Test-Path $candidate) {
            return $candidate
        }
    }
    return $null
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey - Self-Hosted Local Wi-Fi Mode Launcher (Phase 08A)" -ForegroundColor Cyan
Write-Host "  Your Phone. Your Key. | Nuranova Solutions" -ForegroundColor DarkCyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Start or reuse Local Wi-Fi Backend Server (zero duplicates)
$existingWifiPid = Get-RunningLocalWifiBackendPid
$portOwner = Get-VerifiedPhoneKeyBackendOnPort -TargetPort $Port

if ($existingWifiPid -and (Test-TcpPortListening -TargetHost "127.0.0.1" -TargetPort $Port)) {
    Write-Host "[Backend] Already running in Local Wi-Fi Mode (PID $existingWifiPid). Skipping duplicate start." -ForegroundColor Green
} elseif ($null -ne $portOwner) {
    if ($portOwner.IsPhoneKey -and $portOwner.Mode -eq "local_wifi") {
        Write-Host "[Backend] Already running in Local Wi-Fi Mode on port $Port (PID $($portOwner.ListenerPid)). Skipping duplicate start." -ForegroundColor Green
    } elseif ($portOwner.IsPhoneKey) {
        if ($StopExistingDevBackend) {
            Write-Host "[Backend] Stopping existing PhoneKey USB Development backend on port $Port (PID $($portOwner.ListenerPid))..." -ForegroundColor Yellow
            # Stop watcher parents first so tsx watch does not respawn src/server.ts
            $stopOrder = New-Object System.Collections.Generic.List[int]
            for ($idx = $portOwner.Ancestors.Length - 1; $idx -ge 0; $idx--) {
                $aPid = [int]$portOwner.Ancestors[$idx].ProcessId
                if (-not $stopOrder.Contains($aPid)) { $stopOrder.Add($aPid) }
            }
            if (-not $stopOrder.Contains([int]$portOwner.ListenerPid)) {
                $stopOrder.Add([int]$portOwner.ListenerPid)
            }
            foreach ($spid in $stopOrder) {
                $proc = Get-Process -Id $spid -ErrorAction SilentlyContinue
                if ($proc -and -not $proc.HasExited) {
                    Stop-Process -Id $spid -Force -ErrorAction SilentlyContinue
                    try { $null = $proc.WaitForExit(3000) } catch {}
                }
            }
            Start-Sleep -Milliseconds 600
            if (Test-TcpPortListening -TargetHost "127.0.0.1" -TargetPort $Port) {
                Write-Warning "[Backend] Port $Port is still occupied after stopping PhoneKey dev backend. Run .\scripts\stop-phonekey.ps1 and retry."
                exit 1
            }
            $portOwner = $null
        } else {
            Write-Warning "[Backend] PhoneKey USB Development Mode backend is currently listening on TCP port $Port (PID $($portOwner.ListenerPid))."
            Write-Host "  Stop it safely first with:  .\scripts\stop-phonekey.ps1" -ForegroundColor Yellow
            Write-Host "  Or re-run with switch:      .\scripts\start-phonekey-wifi.ps1 -StopExistingDevBackend" -ForegroundColor Yellow
            exit 1
        }
    } else {
        Write-Warning "[Backend] TCP port $Port is in use by a non-PhoneKey process: $($portOwner.ProcessName) (PID $($portOwner.ListenerPid))."
        Write-Host "  PhoneKey will NOT terminate unrelated processes. Free port $Port or run with -Port <alternatePort>." -ForegroundColor Yellow
        exit 1
    }
}

if (-not ($existingWifiPid -and (Test-TcpPortListening -TargetHost "127.0.0.1" -TargetPort $Port)) -and ($null -eq $portOwner)) {
    if (Test-TcpPortListening -TargetHost "127.0.0.1" -TargetPort $Port) {
        Write-Warning "[Backend] TCP port $Port is already in use. Run .\scripts\stop-phonekey.ps1 or specify -Port <alternatePort>."
        exit 1
    }

    New-Item -ItemType Directory -Path $TlsDir -Force | Out-Null
    $distEntry = Join-Path $ServerDir "dist\server.js"
    if (-not (Test-Path $distEntry)) {
        Write-Host "[Backend] Compiled Server\dist\server.js not found. Running npm run build..." -ForegroundColor Yellow
        Push-Location $ServerDir
        try {
            npm run build
            if ($LASTEXITCODE -ne 0) {
                throw "Server TypeScript build failed with exit code $LASTEXITCODE."
            }
        } finally {
            Pop-Location
        }
    }

    Write-Host "[Backend] Starting PhoneKey Local Wi-Fi HTTPS/WSS server on ${BindAddress}:${Port}..." -ForegroundColor Cyan
    $prevMode = $env:DEPLOYMENT_MODE
    $prevPort = $env:PORT
    $prevBind = $env:LOCAL_BIND_ADDRESS
    $prevHttps = $env:REQUIRE_HTTPS
    $prevLoop = $env:ALLOW_INSECURE_LOOPBACK_HTTP
    try {
        $env:DEPLOYMENT_MODE = "local_wifi"
        $env:PORT = [string]$Port
        $env:LOCAL_BIND_ADDRESS = $BindAddress
        $env:REQUIRE_HTTPS = "true"
        $env:ALLOW_INSECURE_LOOPBACK_HTTP = "false"

        $startWifiScript = Join-Path $ServerDir "scripts\start-local-wifi.mjs"
        $nodeProc = Start-Process -FilePath "node" `
            -ArgumentList ("`"" + $startWifiScript + "`"") `
            -WorkingDirectory $ServerDir `
            -WindowStyle Hidden `
            -RedirectStandardOutput $ServerLogOut `
            -RedirectStandardError $ServerLogErr `
            -PassThru
        Write-Host "[Backend] Launched Node.js server process (PID $($nodeProc.Id)). Waiting for readiness..." -ForegroundColor Gray
    } finally {
        $env:DEPLOYMENT_MODE = $prevMode
        $env:PORT = $prevPort
        $env:LOCAL_BIND_ADDRESS = $prevBind
        $env:REQUIRE_HTTPS = $prevHttps
        $env:ALLOW_INSECURE_LOOPBACK_HTTP = $prevLoop
    }

    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 500
        if ((Get-RunningLocalWifiBackendPid) -and (Test-Path $InfoFile) -and (Test-TcpPortListening -TargetHost "127.0.0.1" -TargetPort $Port)) {
            $ready = $true
            break
        }
    }

    if (-not $ready) {
        Write-Host "[Backend] ERROR: Local Wi-Fi server did not become ready within 20 seconds." -ForegroundColor Red
        if (Test-Path $ServerLogErr) {
            Write-Host "--- stderr ---" -ForegroundColor Red
            Get-Content $ServerLogErr -Tail 25
        }
        exit 1
    }
    Write-Host "[Backend] Local Wi-Fi HTTPS/WSS server is READY." -ForegroundColor Green
}

# 2. Display verified Local Wi-Fi connection details & certificate fingerprints
if (Test-Path $InfoFile) {
    $info = Get-Content -Path $InfoFile -Raw | ConvertFrom-Json
    Write-Host ""
    Write-Host "  Local HTTPS Address : $($info.httpsBaseUrl)" -ForegroundColor Green
    Write-Host "  Local WSS Relay     : $($info.wssUrl)" -ForegroundColor Green
    Write-Host "  Network Adapter     : $($info.adapterName)" -ForegroundColor White
    Write-Host "  Server ID           : $($info.serverId)" -ForegroundColor White
    Write-Host "  Cert SHA-256        : $($info.certFingerprintSha256)" -ForegroundColor Yellow
    Write-Host "  SPKI Pin SHA-256    : $($info.spkiPinSha256)" -ForegroundColor Yellow
    Write-Host "  LAN-Only Restricted : $($info.lanOnlyRestricted) (RFC 1918 Private LAN only)" -ForegroundColor White
    Write-Host "  Windows Unlock Auth : $($info.windowsUnlockAuthority) (Remote authorization only)" -ForegroundColor Gray
    Write-Host ""
}

# 3. Start exactly ONE PhoneKey.Service instance (exclusive WebSocket owner)
$installedWinSvc = Get-Service -Name "PhoneKeyBackgroundService" -ErrorAction SilentlyContinue
$existingServices = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
if ($null -ne $installedWinSvc -and $installedWinSvc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
    Write-Host "[Service] Native Windows Service 'PhoneKeyBackgroundService' is already RUNNING. Skipping duplicate console start." -ForegroundColor Green
} elseif ($existingServices.Count -gt 0) {
    $svcPids = ($existingServices | ForEach-Object { $_.Id }) -join ", "
    Write-Host "[Service] PhoneKey.Service is already running (PID $svcPids). Skipping duplicate start." -ForegroundColor Green
} else {
    $serviceExe = Resolve-WindowsBinary -ProjectRelativePath "PhoneKey.Service" -ExeName "PhoneKey.Service.exe"
    if (-not $serviceExe) {
        Write-Warning "[Service] PhoneKey.Service.exe not found. Build Windows solution first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
    } else {
        $svcProc = Start-Process -FilePath $serviceExe -WorkingDirectory (Split-Path $serviceExe -Parent) -WindowStyle Hidden -PassThru
        Write-Host "[Service] Started PhoneKey.Service (PID $($svcProc.Id), $Configuration)." -ForegroundColor Green
        Start-Sleep -Milliseconds 800
    }
}

# 4. Launch PhoneKey Desktop WPF Application (no duplicates)
if (-not $NoDesktop) {
    $existingDesktop = @(Get-Process -Name "PhoneKey" -ErrorAction SilentlyContinue)
    if ($existingDesktop.Count -gt 0) {
        $appPids = ($existingDesktop | ForEach-Object { $_.Id }) -join ", "
        Write-Host "[Desktop] PhoneKey.exe is already running (PID $appPids)." -ForegroundColor Green
    } else {
        $desktopExe = Resolve-WindowsBinary -ProjectRelativePath "PhoneKey.App" -ExeName "PhoneKey.exe"
        if (-not $desktopExe) {
            Write-Warning "[Desktop] PhoneKey.exe not found. Build Windows solution first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
        } else {
            $appProc = Start-Process -FilePath $desktopExe -WorkingDirectory (Split-Path $desktopExe -Parent) -PassThru
            Write-Host "[Desktop] Launched PhoneKey Desktop (PID $($appProc.Id), $Configuration)." -ForegroundColor Green
        }
    }
}

Write-Host ""
Write-Host "Next Steps:" -ForegroundColor Cyan
Write-Host "  1. Open PhoneKey Windows -> Connections -> click 'Enroll & Switch to Local Wi-Fi' (first time only)."
Write-Host "  2. On PhoneKey Android -> Connections -> tap 'Scan Local Wi-Fi QR' and scan the QR code shown on Windows."
Write-Host "  3. If your phone cannot reach the PC over Wi-Fi, allow Private LAN ports in an elevated PowerShell (see docs/PHASE08A_LOCAL_WIFI_MODE.md):"
Write-Host "     New-NetFirewallRule -DisplayName 'PhoneKey Local Wi-Fi HTTPS' -Direction Inbound -Protocol TCP -LocalPort $Port -Profile Private -RemoteAddress LocalSubnet -Action Allow" -ForegroundColor DarkGray
Write-Host "  4. To stop all PhoneKey processes cleanly, run: .\scripts\stop-phonekey.ps1" -ForegroundColor DarkGray
Write-Host ""
