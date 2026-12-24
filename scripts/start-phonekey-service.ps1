<#
.SYNOPSIS
    Starts the installed PhoneKeyBackgroundService Windows Service without duplicates (Phase 08B).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Prevents duplicate console + Windows Service PhoneKey.Service instances.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue

if ($null -eq $svc) {
    Write-Error "Windows Service '$ServiceName' is not installed. Install first with: .\scripts\install-phonekey-service.ps1 (or run console mode via .\scripts\start-phonekey-wifi.ps1)."
    exit 1
}

if ($svc.Status -eq [System.ServiceProcess.ServiceControllerStatus]::Running) {
    Write-Host "[Service] $ServiceName is already RUNNING." -ForegroundColor Green
    exit 0
}

# Stop any standalone console PhoneKey.Service.exe so Windows Service acquires exclusive ownership cleanly
$consoleProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
if ($consoleProcs.Count -gt 0) {
    Write-Host "[Service] Stopping standalone console PhoneKey.Service process before starting Windows Service..." -ForegroundColor Yellow
    foreach ($p in $consoleProcs) {
        Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
        try { $null = $p.WaitForExit(3000) } catch {}
    }
}

Write-Host "[Service] Starting $ServiceName..." -ForegroundColor Cyan
Start-Service -Name $ServiceName
$svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 15))
Write-Host "[Service] $ServiceName is RUNNING." -ForegroundColor Green
