<#
.SYNOPSIS
    Safely stops the installed PhoneKeyBackgroundService Windows Service (Phase 08B).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Ensures exclusive relay ownership and named pipe IPC shut down cleanly.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

if ($null -eq $svc) {
    Write-Host "[Service] Windows Service '$ServiceName' is not installed." -ForegroundColor Gray
    exit 0
}

if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
    Write-Host "[Service] $ServiceName is already STOPPED." -ForegroundColor Gray
    exit 0
}

Write-Host "[Service] Stopping $ServiceName..." -ForegroundColor Cyan
Stop-Service -Name $ServiceName -Force
$svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 15))
Write-Host "[Service] $ServiceName STOPPED cleanly." -ForegroundColor Green
