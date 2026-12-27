<#
.SYNOPSIS
    Unified PhoneKey developer workflow controller (delegates to existing start/stop/diagnostics/android scripts).
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Avoids duplicate launcher logic by delegating to scripts/start-phonekey-wifi.ps1,
    scripts/stop-phonekey.ps1, scripts/phonekey-diagnostics.ps1, and scripts/android-run.ps1.
.PARAMETER Action
    Operation to execute: start, stop, restart, status, or android-full.
.PARAMETER NoDesktop
    When starting, omit launching PhoneKey.exe (backend + service only).
.PARAMETER Serial
    Optional ADB device serial for android-full.
.PARAMETER UserId
    Android user profile for android-full (default: 0).
.EXAMPLE
    .\scripts\phonekey-dev.ps1 -Action start
.EXAMPLE
    .\scripts\phonekey-dev.ps1 -Action status
.EXAMPLE
    .\scripts\phonekey-dev.ps1 -Action android-full
#>
[CmdletBinding()]
param(
    [ValidateSet("start", "stop", "restart", "status", "android-full")]
    [string]$Action = "status",
    [switch]$NoDesktop,
    [string]$Serial = "",
    [int]$UserId = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

switch ($Action) {
    "start" {
        $p = @{}
        if ($NoDesktop) { $p["NoDesktop"] = $true }
        & (Join-Path $PSScriptRoot "start-phonekey-wifi.ps1") @p
        exit $LASTEXITCODE
    }
    "stop" {
        & (Join-Path $PSScriptRoot "stop-phonekey.ps1")
        exit $LASTEXITCODE
    }
    "restart" {
        & (Join-Path $PSScriptRoot "stop-phonekey.ps1")
        Start-Sleep -Seconds 1
        $p = @{}
        if ($NoDesktop) { $p["NoDesktop"] = $true }
        & (Join-Path $PSScriptRoot "start-phonekey-wifi.ps1") @p
        exit $LASTEXITCODE
    }
    "status" {
        & (Join-Path $PSScriptRoot "phonekey-diagnostics.ps1") -Serial $Serial
        exit $LASTEXITCODE
    }
    "android-full" {
        & (Join-Path $PSScriptRoot "android-run.ps1") -Build -Install -Serial $Serial -UserId $UserId
        exit $LASTEXITCODE
    }
}
