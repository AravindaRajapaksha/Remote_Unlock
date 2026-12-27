<#
.SYNOPSIS
    Captures a binary PNG screenshot from the connected Android smartphone into gitignored .phonekey-tmp/screenshots/.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Uses on-device screencap + adb pull (avoiding PowerShell UTF-16 stdout corruption).
.PARAMETER Serial
    Optional ADB device serial number.
.PARAMETER Name
    Optional base filename (without extension). Defaults to timestamped name.
.EXAMPLE
    .\scripts\android-screenshot.ps1
.EXAMPLE
    .\scripts\android-screenshot.ps1 -Name paired-dashboard
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [string]$Name = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot
$adb = Resolve-AdbExecutable -RepoRoot $repoRoot
$targetSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial

$tmpRoot = Get-PhoneKeyTempRoot -RepoRoot $repoRoot
$shotDir = Join-Path $tmpRoot "screenshots"
New-Item -ItemType Directory -Path $shotDir -Force | Out-Null

$baseName = if ([string]::IsNullOrWhiteSpace($Name)) {
    "android-" + (Get-Date -Format "yyyyMMdd-HHmmss")
} else {
    ($Name -replace '[^A-Za-z0-9._\-]', '_')
}

$remotePath = "/sdcard/phonekey_cap_" + (Get-Date -Format "HHmmssfff") + ".png"
$localPath = Join-Path $shotDir ($baseName + ".png")

try {
    & $adb -s $targetSerial shell screencap -p $remotePath
    if ($LASTEXITCODE -ne 0) {
        Write-Error "screencap failed on device $targetSerial."
        exit $LASTEXITCODE
    }
    & $adb -s $targetSerial pull $remotePath $localPath | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $localPath)) {
        Write-Error "adb pull failed for $remotePath."
        exit 1
    }
} finally {
    & $adb -s $targetSerial shell rm -f $remotePath 2>$null | Out-Null
}

$item = Get-Item $localPath
Write-Host "[Android Screenshot] Saved: $($item.FullName) ($($item.Length) bytes)" -ForegroundColor Green
exit 0
