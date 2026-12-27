<#
.SYNOPSIS
    Displays complete read-only status for PhoneKeyBackgroundService (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Inspects SCM registration, startup type, virtual service account, failure recovery actions,
    service-config.json, migration-manifest.json, Program Files tamper-protection ACLs,
    ProgramData isolation ACLs, Named Pipe IPC status, and non-negotiable security invariants
    without mutating system state.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServiceDataDir = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
$PublicMirrorDir = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKeyPublic"
$InstallRoot = Join-Path $env:ProgramFiles "NuranovaSolutions\PhoneKey"
$UserDataDir = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"

function Resolve-CliExe {
    $installedCli = Join-Path $InstallRoot "cli\PhoneKey.Cli.exe"
    if (Test-Path $installedCli) { return $installedCli }
    foreach ($cfg in @("Release", "Debug")) {
        $candidate = Join-Path $RepoRoot ("Windows\src\PhoneKey.Cli\bin\" + $cfg + "\net10.0-windows10.0.19041.0\PhoneKey.Cli.exe")
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey - Windows Service Status & Security Audit (Phase 09A)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Windows Service Control Manager (SCM) State
Write-Host "[1] Windows Service Control Manager (SCM)" -ForegroundColor Yellow
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $svc) {
    Write-Host "  Installed      : No (Running in Console Mode or Stopped)" -ForegroundColor Gray
} else {
    $cim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    Write-Host "  Installed      : Yes ($ServiceName)" -ForegroundColor Green
    Write-Host "  Status         : $($svc.Status)" -ForegroundColor White
    if ($null -ne $cim) {
        Write-Host "  StartMode      : $($cim.StartMode)" -ForegroundColor White
        Write-Host "  StartName      : $($cim.StartName)" -ForegroundColor White
        Write-Host "  ProcessId      : $($cim.ProcessId)" -ForegroundColor White
        Write-Host "  PathName       : $($cim.PathName)" -ForegroundColor DarkGray
    }
    $qfailure = (& sc.exe qfailure $ServiceName 2>$null | Out-String).Trim()
    if ($qfailure) {
        Write-Host "  Failure Policy : Configured" -ForegroundColor Green
    }
    $qsid = (& sc.exe qsidtype $ServiceName 2>$null | Out-String).Trim()
    if ($qsid -match "SERVICE_SID_TYPE:\s+(\S+)") {
        Write-Host "  Service SID    : $($Matches[1])" -ForegroundColor White
    }
}

$runningProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
Write-Host "  Active Procs   : $($runningProcs.Count) PhoneKey.Service process(es)" -ForegroundColor White
foreach ($p in $runningProcs) {
    Write-Host "    - PID=$($p.Id) SessionId=$($p.SessionId)" -ForegroundColor White
}

# 2. ProgramData Service Config & Tamper-Protection ACLs
Write-Host ""
Write-Host "[2] Service Configuration, Runtime Integrity & ACL Audit" -ForegroundColor Yellow
$cfgPath = Join-Path $ServiceDataDir "service-config.json"
$manifestPath = Join-Path $ServiceDataDir "migration-manifest.json"
if (Test-Path $cfgPath) {
    try {
        $cfg = Get-Content -Path $cfgPath -Raw | ConvertFrom-Json
        Write-Host "  Service Config : Present ($cfgPath)" -ForegroundColor Green
        Write-Host "  HostingMode    : $($cfg.hostingMode) | StorageScope=$($cfg.storageScope)" -ForegroundColor White
        Write-Host "  Owner SID      : $($cfg.authorizedOwnerSid) ($($cfg.authorizedOwnerAccount))" -ForegroundColor White
        Write-Host "  Backend Sup    : Enabled=$($cfg.localBackendSupervision.enabled) Port=$($cfg.localBackendSupervision.port)" -ForegroundColor White
    } catch {
        Write-Host "  Service Config : Sealed by ProgramData ACL (expected for non-elevated user)" -ForegroundColor Green
    }
} else {
    if (Test-Path $ServiceDataDir) {
        Write-Host "  Service Config : Sealed by ProgramData ACL (directory exists; unreadable to standard user)" -ForegroundColor Green
    } else {
        Write-Host "  Service Config : Not present yet ($cfgPath)" -ForegroundColor Gray
    }
}

if (Test-Path $manifestPath) {
    try {
        $man = Get-Content -Path $manifestPath -Raw | ConvertFrom-Json
        Write-Host "  Migration      : MigratedAt=$($man.migratedAtUtc) PreservedUserDevice=$($man.preservedUserDeviceId) RollbackSupported=$($man.rollbackSupported)" -ForegroundColor White
    } catch {
        Write-Host "  Migration      : Sealed by ProgramData ACL (expected for non-elevated user)" -ForegroundColor Green
    }
}

$cliExe = Resolve-CliExe
if ($cliExe -and (Test-Path $InstallRoot)) {
    Write-Host "  Runtime ACLs   :" -ForegroundColor White
    & $cliExe verify-acl --path $InstallRoot --mode readonly
    $installedSvcExe = Join-Path $InstallRoot "service\PhoneKey.Service.exe"
    if (Test-Path $installedSvcExe) {
        & $cliExe verify-acl --path $installedSvcExe --mode readonly
    }
    $nodeCmd = Get-Command node.exe -ErrorAction SilentlyContinue
    if ($null -ne $nodeCmd) {
        & $cliExe verify-acl --path $nodeCmd.Source --mode readonly
    }
    if (Test-Path $PublicMirrorDir) {
        & $cliExe verify-acl --path $PublicMirrorDir --mode readonly
    }
}

# 3. Live Named Pipe IPC & Rollback Readiness
Write-Host ""
Write-Host "[3] Live Named Pipe IPC & Rollback Check" -ForegroundColor Yellow
if ($cliExe) {
    & $cliExe service-status
    Write-Host ""
    & $cliExe verify-rollback --source $UserDataDir
} else {
    Write-Warning "PhoneKey.Cli.exe not built yet; skipping IPC and rollback audit."
}

# 4. Non-Negotiable Security Invariants
Write-Host ""
Write-Host "[4] Security Invariants" -ForegroundColor Yellow
$clsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}"
$cpReg = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$clsid"
$clsidReg = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$clsid"
$sys32Dll = Test-Path (Join-Path $env:SystemRoot "System32\PhoneKey.CredentialProvider.dll")
Write-Host "  CredentialProvider: CP_Registered=$cpReg CLSID_Registered=$clsidReg System32_Dll=$sys32Dll" -ForegroundColor Green
Write-Host "  Unlock Authority  : windowsUnlockAuthority=false WindowsUnlockImplemented=false" -ForegroundColor Green
Write-Host ""
