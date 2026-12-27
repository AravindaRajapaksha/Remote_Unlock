<#
.SYNOPSIS
    Launches (and optionally builds/installs) PhoneKey on the connected Android smartphone.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Targets com.nuranova.phonekey/.MainActivity on user 0 by default, wakes the screen if needed,
    and verifies the running process PID.
.PARAMETER Serial
    Optional ADB device serial number.
.PARAMETER UserId
    Target Android user profile ID (default: 0).
.PARAMETER Build
    Build Debug APK before launching.
.PARAMETER Install
    Install Debug APK (preserving app data) before launching.
.PARAMETER ForceRestart
    Force-stop the existing PhoneKey process before launching fresh (does NOT clear data).
.EXAMPLE
    .\scripts\android-run.ps1
.EXAMPLE
    .\scripts\android-run.ps1 -Build -Install -UserId 0
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [int]$UserId = 0,
    [switch]$Build,
    [switch]$Install,
    [switch]$ForceRestart
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot

if ($Build) {
    & (Join-Path $PSScriptRoot "android-build.ps1") -Task "assembleDebug"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($Install) {
    & (Join-Path $PSScriptRoot "android-install.ps1") -Serial $Serial -UserId $UserId
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

$adb = Resolve-AdbExecutable -RepoRoot $repoRoot
$targetSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial

if ($ForceRestart) {
    Write-Host "[Android Run] Restarting process com.nuranova.phonekey (preserving data)..." -ForegroundColor Yellow
    & $adb -s $targetSerial shell am force-stop --user $UserId com.nuranova.phonekey | Out-Null
    Start-Sleep -Milliseconds 400
}

& $adb -s $targetSerial shell input keyevent KEYCODE_WAKEUP | Out-Null
Write-Host "[Android Run] Launching com.nuranova.phonekey/.MainActivity on $targetSerial (user $UserId)..." -ForegroundColor Cyan
& $adb -s $targetSerial shell am start --user $UserId -n com.nuranova.phonekey/.MainActivity
if ($LASTEXITCODE -ne 0) {
    Write-Error "Failed to launch com.nuranova.phonekey/.MainActivity."
    exit $LASTEXITCODE
}

Start-Sleep -Seconds 2
$pidVal = (& $adb -s $targetSerial shell pidof com.nuranova.phonekey 2>$null)
if ($pidVal) { $pidVal = ([string]$pidVal).Trim() }
Write-Host "[Android Run] PhoneKey running (PID=$pidVal, User=$UserId)." -ForegroundColor Green
exit 0
