<#
.SYNOPSIS
    Stops and removes the PhoneKeyBackgroundService Windows Service cleanly (Phase 08B).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Preserves all existing device registrations, CNG keys, trusted devices, settings, and SQLite data.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"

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
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 15))
    }

    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "sc.exe delete failed with exit code $LASTEXITCODE."
        exit 1
    }

    Write-Host "[Uninstall] Removed $ServiceName successfully. Device registrations, keys, and pairings were preserved." -ForegroundColor Green
}
