<#
.SYNOPSIS
    Safely rolls back PhoneKey from permanent Windows Service Mode to Console Mode (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Reversible rollback guarantees:
      1. Verifies %LOCALAPPDATA%\NuranovaSolutions\PhoneKey settings, CNG device identity,
         and HMAC-protected trusted smartphones are 100% intact BEFORE touching SCM.
      2. Cleanly stops and removes PhoneKeyBackgroundService (requires Administrator if installed).
      3. Preserves %ProgramData%\NuranovaSolutions\PhoneKey in place (with its hardened ACL and
         service identity) unless -RemoveServiceData is explicitly specified, enabling seamless
         restoration of Service Mode later without losing the service Machine CNG identity.
      4. Optionally relaunches verified Phase 08B Console Mode (start-phonekey-wifi.ps1).
         NOTE: If running elevated, prefer omitting -RestartConsoleMode and starting Console Mode
         from your normal non-elevated interactive PowerShell session.
      5. NEVER deletes cryptographic keys, device pairings, or workspace Server\prisma\phonekey.db.
.PARAMETER SourceUserDataDirectory
    User data directory to verify for Console Mode rollback (default: %LOCALAPPDATA%\NuranovaSolutions\PhoneKey).
.PARAMETER ServiceDataDirectory
    Service data directory under ProgramData (default: %ProgramData%\NuranovaSolutions\PhoneKey).
.PARAMETER RestartConsoleMode
    Automatically launch Phase 08B Console Mode (start-phonekey-wifi.ps1) after rollback completes.
.PARAMETER RemoveServiceData
    Remove %ProgramData%\NuranovaSolutions\PhoneKey after uninstalling the service (default preserves it).
.PARAMETER DryRun
    Audit rollback readiness without modifying SCM or files.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$SourceUserDataDirectory = "",
    [string]$ServiceDataDirectory = "",
    [switch]$RestartConsoleMode,
    [switch]$RemoveServiceData,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-CliExe {
    $installedCli = Join-Path $env:ProgramFiles "NuranovaSolutions\PhoneKey\cli\PhoneKey.Cli.exe"
    if (Test-Path $installedCli) { return $installedCli }
    foreach ($cfg in @("Release", "Debug")) {
        $candidate = Join-Path $RepoRoot ("Windows\src\PhoneKey.Cli\bin\" + $cfg + "\net10.0-windows10.0.19041.0\PhoneKey.Cli.exe")
        if (Test-Path $candidate) { return $candidate }
    }
    return $null
}

if ([string]::IsNullOrWhiteSpace($SourceUserDataDirectory)) {
    $SourceUserDataDirectory = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
}
if ([string]::IsNullOrWhiteSpace($ServiceDataDirectory)) {
    $ServiceDataDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey - Safe Reversible Rollback to Console Mode (Phase 09A)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

$cliExe = Resolve-CliExe
if (-not $cliExe) {
    Write-Error "PhoneKey.Cli.exe not found. Build Windows solution first."
    exit 1
}

Write-Host "[Rollback] Step 1: Verifying %LOCALAPPDATA% identity, CNG key, and HMAC trust store..." -ForegroundColor Cyan
& $cliExe verify-rollback --source $SourceUserDataDirectory
if ($LASTEXITCODE -ne 0) {
    Write-Error "[Rollback] Aborted: user data directory '$SourceUserDataDirectory' failed rollback readiness verification."
    exit 1
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($DryRun) {
    Write-Host ""
    Write-Host "[DryRun] Rollback readiness VERIFIED PASSED. ServiceInstalled=$($null -ne $svc). Zero changes made." -ForegroundColor Yellow
    exit 0
}

if ($null -ne $svc) {
    if (-not (Test-IsAdministrator)) {
        Write-Error "Stopping and removing installed Windows Service '$ServiceName' requires an elevated Administrator PowerShell prompt."
        exit 1
    }

    if ($PSCmdlet.ShouldProcess($ServiceName, "Stop and uninstall PhoneKeyBackgroundService for Console Mode rollback")) {
        $uninstallScript = Join-Path $PSScriptRoot "uninstall-phonekey-service.ps1"
        if ($RemoveServiceData) {
            & $uninstallScript -RemoveServiceData -ServiceDataDirectory $ServiceDataDirectory
        } else {
            & $uninstallScript
        }
    }
} else {
    Write-Host "[Rollback] Windows Service '$ServiceName' is not installed (already in Console Mode)." -ForegroundColor Green
}

if ($RestartConsoleMode) {
    if (Test-IsAdministrator) {
        Write-Warning "[Rollback] Skipping auto-launch of Console Mode from an elevated Administrator prompt to avoid running PhoneKey.exe elevated. Run .\scripts\start-phonekey-wifi.ps1 from your normal interactive PowerShell prompt."
    } else {
        Write-Host "[Rollback] Step 2: Relaunching verified Phase 08B Console Mode..." -ForegroundColor Cyan
        $startScript = Join-Path $PSScriptRoot "start-phonekey-wifi.ps1"
        & $startScript
    }
}

Write-Host "[Rollback] Rollback completed safely. Existing keys, pairings, and SQLite database remain intact." -ForegroundColor Green
