<#
.SYNOPSIS
    Stops and removes the PhoneKeyBackgroundService Windows Service cleanly (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Preserves all existing user device registrations, CNG keys, trusted smartphone pairings,
    settings, and SQLite data under %LOCALAPPDATA% and Server\prisma\phonekey.db.
.PARAMETER RemoveServiceData
    Optionally remove the migrated service directory under %ProgramData%\NuranovaSolutions\PhoneKey.
    Never touches %LOCALAPPDATA%\NuranovaSolutions\PhoneKey.
.PARAMETER ServiceDataDirectory
    Service data directory path (default: %ProgramData%\NuranovaSolutions\PhoneKey).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$RemoveServiceData,
    [string]$ServiceDataDirectory = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
if ([string]::IsNullOrWhiteSpace($ServiceDataDirectory)) {
    $ServiceDataDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $svc) {
    Write-Host "[Uninstall] Windows Service '$ServiceName' is not installed." -ForegroundColor Gray
    exit 0
}

if (-not (Test-IsAdministrator)) {
    Write-Error "Uninstalling a Windows Service requires an elevated Administrator PowerShell prompt."
    exit 1
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Stop and remove Windows Service")) {
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "[Uninstall] Stopping $ServiceName..." -ForegroundColor Cyan
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 20))
    }

    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "sc.exe delete failed with exit code $LASTEXITCODE."
        exit 1
    }

    if ($RemoveServiceData -and (Test-Path $ServiceDataDirectory)) {
        $userDataDir = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
        if ([string]::Equals((Resolve-Path $ServiceDataDirectory).Path.TrimEnd('\'), $userDataDir.TrimEnd('\'), [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Warning "[Uninstall] Refusing to remove user data directory ($userDataDir)."
        } else {
            Remove-Item -Path $ServiceDataDirectory -Recurse -Force
            Write-Host "[Uninstall] Removed migrated service data directory: $ServiceDataDirectory" -ForegroundColor Yellow
        }
    }

    Write-Host "[Uninstall] Removed $ServiceName successfully. User registrations, CNG keys, pairings, and SQLite DB were preserved." -ForegroundColor Green
}
