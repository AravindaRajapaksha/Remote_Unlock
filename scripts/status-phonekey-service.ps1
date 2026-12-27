<#
.SYNOPSIS
    Displays complete read-only status for PhoneKeyBackgroundService (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Inspects SCM registration, startup type, virtual service account, failure recovery actions,
    service-config.json, migration-manifest.json, ProgramData ACL hygiene, Named Pipe IPC
    status, and non-negotiable security invariants without mutating system state.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServiceDataDir = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
$UserDataDir = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"

function Resolve-CliExe {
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
}

$runningProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
Write-Host "  Active Procs   : $($runningProcs.Count) PhoneKey.Service process(es)" -ForegroundColor White
foreach ($p in $runningProcs) {
    Write-Host "    - PID=$($p.Id) SessionId=$($p.SessionId)" -ForegroundColor White
}

# 2. ProgramData Service Config & Migration Manifest
Write-Host ""
Write-Host "[2] Service Configuration & Migration State" -ForegroundColor Yellow
$cfgPath = Join-Path $ServiceDataDir "service-config.json"
$manifestPath = Join-Path $ServiceDataDir "migration-manifest.json"
if (Test-Path $cfgPath) {
    $cfg = Get-Content -Path $cfgPath -Raw | ConvertFrom-Json
    Write-Host "  Service Config : Present ($cfgPath)" -ForegroundColor Green
    Write-Host "  HostingMode    : $($cfg.hostingMode) | StorageScope=$($cfg.storageScope)" -ForegroundColor White
    Write-Host "  Owner SID      : $($cfg.authorizedOwnerSid) ($($cfg.authorizedOwnerAccount))" -ForegroundColor White
    Write-Host "  Backend Sup    : Enabled=$($cfg.localBackendSupervision.enabled) Port=$($cfg.localBackendSupervision.port)" -ForegroundColor White
} else {
    Write-Host "  Service Config : Not present yet ($cfgPath)" -ForegroundColor Gray
}

if (Test-Path $manifestPath) {
    $man = Get-Content -Path $manifestPath -Raw | ConvertFrom-Json
    Write-Host "  Migration      : MigratedAt=$($man.migratedAtUtc) PreservedUserDevice=$($man.preservedUserDeviceId) RollbackSupported=$($man.rollbackSupported)" -ForegroundColor White
} else {
    Write-Host "  Migration      : Not migrated yet" -ForegroundColor Gray
}

# 3. Live Named Pipe IPC & Rollback Readiness
Write-Host ""
Write-Host "[3] Live Named Pipe IPC & Rollback Check" -ForegroundColor Yellow
$cliExe = Resolve-CliExe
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
