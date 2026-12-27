<#
.SYNOPSIS
    Installs PhoneKeyBackgroundService as a hardened Session 0 Windows Service (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Security design:
      - Uses Windows Virtual Service Account 'NT SERVICE\PhoneKeyBackgroundService' by default:
        zero user passwords ever prompted or stored in Windows SCM, fully compatible with
        Windows 11 Home passwordless Microsoft Accounts and Windows Hello.
      - NEVER installs as LocalSystem.
      - Starts automatically at Windows boot (StartupType=Automatic, depends on Tcpip/Dnscache)
        BEFORE interactive user sign-in, with bounded SCM crash recovery (5s, 15s, 30s) and
        non-zero exit failure recovery enabled (failureflag 1).
      - Performs non-destructive, HMAC-verified migration of settings and trusted smartphone pins
        from %LOCALAPPDATA%\NuranovaSolutions\PhoneKey into ACL-hardened
        %ProgramData%\NuranovaSolutions\PhoneKey, keeping %LOCALAPPDATA% 100% untouched for
        instant zero-loss rollback (rollback-phonekey-service.ps1).
      - NEVER silently replaces non-exportable CurrentUser CNG private keys or deletes pairings.
      - Optionally enables pre-logon Local Wi-Fi HTTPS/WSS backend supervision inside Session 0
        so the local backend starts automatically before sign-in with Win32 Job Object cleanup.
      - NEVER registers Credential Providers, NEVER modifies LSASS, NEVER weakens Windows Hello.
.PARAMETER Configuration
    Windows build configuration: Release (default) or Debug.
.PARAMETER OwnerAccount
    Interactive Windows owner account authorized to control PhoneKeyBackgroundService over IPC
    (default: current user "$env:USERDOMAIN\$env:USERNAME").
.PARAMETER SourceUserDataDirectory
    Source per-user PhoneKey data directory (default: %LOCALAPPDATA%\NuranovaSolutions\PhoneKey).
.PARAMETER ServiceDataDirectory
    Hardened Session 0 service data directory (default: %ProgramData%\NuranovaSolutions\PhoneKey).
.PARAMETER StartupType
    Windows service startup mode: Automatic (default) or Manual.
.PARAMETER Port
    Local Wi-Fi HTTPS/WSS backend TCP port (default: 8443).
.PARAMETER DisableBackendSupervision
    Disable automatic Session 0 supervision of the Local Wi-Fi Node.js backend.
.PARAMETER StartAfterInstall
    Start PhoneKeyBackgroundService immediately after SCM registration.
.PARAMETER DryRun
    Perform complete non-destructive pre-flight audit without requiring elevation or modifying OS state.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$OwnerAccount = ("$env:USERDOMAIN\$env:USERNAME"),
    [string]$SourceUserDataDirectory = "",
    [string]$ServiceDataDirectory = "",
    [ValidateSet("Automatic", "Manual")]
    [string]$StartupType = "Automatic",
    [int]$Port = 8443,
    [switch]$DisableBackendSupervision,
    [switch]$StartAfterInstall,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$ServiceAccount = "NT SERVICE\$ServiceName"
$DisplayName = "PhoneKey Background Authentication Service"
$Description = "Nuranova Solutions PhoneKey hardened Session 0 relay and cryptographic verification service (windowsUnlockAuthority=false)."

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServerDir = Join-Path $RepoRoot "Server"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-WindowsBinary {
    param([string]$ProjectName, [string]$ExeName)
    $configs = if ($Configuration -eq "Release") { @("Release", "Debug") } else { @("Debug", "Release") }
    foreach ($cfg in $configs) {
        $candidate = Join-Path $RepoRoot ("Windows\src\" + $ProjectName + "\bin\" + $cfg + "\net10.0-windows10.0.19041.0\" + $ExeName)
        if (Test-Path $candidate) {
            return (Resolve-Path $candidate).Path
        }
    }
    return $null
}

function Resolve-NodeExecutable {
    $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path $cmd.Source)) {
        return $cmd.Source
    }
    $fallback = Join-Path $env:ProgramFiles "nodejs\node.exe"
    if (Test-Path $fallback) {
        return $fallback
    }
    return $null
}

function Resolve-AccountSid {
    param([string]$AccountName)
    $ntAccount = New-Object System.Security.Principal.NTAccount($AccountName)
    return $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey - Hardened Session 0 Service Installer (Phase 09A)" -ForegroundColor Cyan
Write-Host "  Virtual Service Account | Zero Passwords | Nuranova Solutions" -ForegroundColor DarkCyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

$serviceExe = Resolve-WindowsBinary -ProjectName "PhoneKey.Service" -ExeName "PhoneKey.Service.exe"
if (-not $serviceExe) {
    Write-Error "PhoneKey.Service.exe not found. Build first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
    exit 1
}

$cliExe = Resolve-WindowsBinary -ProjectName "PhoneKey.Cli" -ExeName "PhoneKey.Cli.exe"
if (-not $cliExe) {
    Write-Error "PhoneKey.Cli.exe not found. Build first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
    exit 1
}

$nodeExe = Resolve-NodeExecutable
$enableBackendSup = (-not $DisableBackendSupervision)
if ($enableBackendSup -and -not $nodeExe) {
    Write-Error "node.exe not found on PATH; cannot configure pre-logon Local Wi-Fi backend supervision (or pass -DisableBackendSupervision)."
    exit 1
}

if ([string]::IsNullOrWhiteSpace($SourceUserDataDirectory)) {
    $SourceUserDataDirectory = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
}
if ([string]::IsNullOrWhiteSpace($ServiceDataDirectory)) {
    $ServiceDataDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
}

$ownerSid = Resolve-AccountSid -AccountName $OwnerAccount
$binPathWithArgs = "`"$serviceExe`" --data-dir `"$ServiceDataDirectory`""

Write-Host "  Service Name         : $ServiceName" -ForegroundColor White
Write-Host "  Service Account      : $ServiceAccount (Virtual Service Account; zero password)" -ForegroundColor Green
Write-Host "  Authorized Owner     : $OwnerAccount ($ownerSid)" -ForegroundColor White
Write-Host "  Binary Path          : $binPathWithArgs" -ForegroundColor White
Write-Host "  Source User Data     : $SourceUserDataDirectory (preserved untouched for rollback)" -ForegroundColor White
Write-Host "  Service Data Dir     : $ServiceDataDirectory (ACL-hardened ProgramData)" -ForegroundColor White
Write-Host "  Startup Type         : $StartupType (depends on Tcpip, Dnscache)" -ForegroundColor White
Write-Host "  Backend Supervision  : $enableBackendSup (Port=$Port, Node=$nodeExe)" -ForegroundColor White
Write-Host "  Security Invariants  : windowsUnlockAuthority=false | CP_Registered=False" -ForegroundColor Gray
Write-Host ""

# Pre-flight rollback readiness audit on source %LOCALAPPDATA%
Write-Host "[Pre-Flight] Auditing source user data integrity and rollback readiness..." -ForegroundColor Cyan
& $cliExe verify-rollback --source $SourceUserDataDirectory
if ($LASTEXITCODE -ne 0) {
    Write-Warning "[Pre-Flight] Source user data check returned non-zero (exit=$LASTEXITCODE). Review before proceeding."
}

if ($DryRun) {
    Write-Host ""
    Write-Host "[DryRun] Pre-flight validation complete. Zero changes were made to Windows SCM, ACLs, or files." -ForegroundColor Yellow
    exit 0
}

if (-not (Test-IsAdministrator)) {
    Write-Error "Installing PhoneKeyBackgroundService requires an elevated Administrator PowerShell prompt. Re-run this script as Administrator."
    exit 1
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Install hardened Session 0 Windows Service under $ServiceAccount")) {
    # 1. Stop any running console PhoneKey.Service or existing service cleanly
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Write-Host "[Install] Existing $ServiceName found (Status=$($existing.Status)). Updating cleanly..." -ForegroundColor Yellow
        if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            $existing.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 15))
        }
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }

    $consoleProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
    foreach ($p in $consoleProcs) {
        Write-Host "[Install] Stopping standalone console PhoneKey.Service (PID $($p.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
        try { $null = $p.WaitForExit(3000) } catch {}
    }

    # 2. Non-destructive HMAC-verified migration into %ProgramData%\NuranovaSolutions\PhoneKey
    Write-Host "[Install] Performing non-destructive migration to $ServiceDataDirectory..." -ForegroundColor Cyan
    $migArgs = @(
        "migrate-service",
        "--source", $SourceUserDataDirectory,
        "--target", $ServiceDataDirectory,
        "--owner-sid", $ownerSid,
        "--owner-account", $OwnerAccount,
        "--port", [string]$Port
    )
    if ($enableBackendSup) {
        $migArgs += @("--enable-backend-supervision", "--node-exe", $nodeExe, "--server-dir", $ServerDir)
    }
    & $cliExe @migArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Error "Non-destructive migration failed (exit=$LASTEXITCODE). Aborting SCM registration."
        exit 1
    }

    # 3. Register Windows Service under passwordless Virtual Service Account NT SERVICE\PhoneKeyBackgroundService
    $scStart = if ($StartupType -eq "Automatic") { "auto" } else { "demand" }
    & sc.exe create $ServiceName "binPath= $binPathWithArgs" "DisplayName= $DisplayName" "start= $scStart" "obj= $ServiceAccount" "depend= Tcpip/Dnscache" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "sc.exe create failed with exit code $LASTEXITCODE."
        exit 1
    }

    & sc.exe description $ServiceName "$Description" | Out-Null
    # Enable unique per-service SID (S-1-5-80-...) in token for strict NTFS/CNG/IPC ACL enforcement
    & sc.exe sidtype $ServiceName unrestricted | Out-Null
    # Configure bounded SCM crash recovery (5s, 15s, 30s; reset after 24h) + non-zero exit recovery
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
    & sc.exe failureflag $ServiceName 1 | Out-Null

    # 4. Apply strict least-privilege NTFS ACLs for NT SERVICE\PhoneKeyBackgroundService
    Write-Host "[Install] Hardening NTFS ACLs for $ServiceAccount..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $ServiceDataDirectory -Force | Out-Null
    & icacls.exe $ServiceDataDirectory /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "${ServiceAccount}:(OI)(CI)F" | Out-Null

    $serviceBinDir = Split-Path $serviceExe -Parent
    & icacls.exe $serviceBinDir /grant "${ServiceAccount}:(OI)(CI)RX" | Out-Null

    if ($enableBackendSup -and (Test-Path $ServerDir)) {
        & icacls.exe $ServerDir /grant "${ServiceAccount}:(OI)(CI)RX" | Out-Null
        $tlsDir = Join-Path $ServerDir "data\local-tls"
        $prismaDir = Join-Path $ServerDir "prisma"
        if (Test-Path $tlsDir) {
            & icacls.exe $tlsDir /grant "${ServiceAccount}:(OI)(CI)M" | Out-Null
        }
        if (Test-Path $prismaDir) {
            & icacls.exe $prismaDir /grant "${ServiceAccount}:(OI)(CI)M" | Out-Null
        }
    }

    Write-Host "[Install] Installed $ServiceName under $ServiceAccount successfully." -ForegroundColor Green
    Write-Host "  NOTE: Your existing Console Mode identity and pairings in $SourceUserDataDirectory were preserved untouched." -ForegroundColor Yellow
    Write-Host "  Because non-exportable CurrentUser CNG keys cannot cross Windows principals, explicitly approve pairing the new Session 0 service identity when connecting." -ForegroundColor Yellow

    if ($StartAfterInstall) {
        Write-Host "[Install] Starting $ServiceName..." -ForegroundColor Cyan
        Start-Service -Name $ServiceName
        $svc = Get-Service -Name $ServiceName
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 20))
        Write-Host "[Install] $ServiceName is now RUNNING." -ForegroundColor Green
    } else {
        Write-Host "  Start with:    .\scripts\start-phonekey-service.ps1" -ForegroundColor Cyan
        Write-Host "  Status with:   .\scripts\status-phonekey-service.ps1" -ForegroundColor Cyan
        Write-Host "  Rollback with: .\scripts\rollback-phonekey-service.ps1" -ForegroundColor Cyan
    }
}
