<#
.SYNOPSIS
    Installs the PhoneKey Android Debug APK onto the connected smartphone preserving all app data and keys.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Uses 'adb install -r --user <UserId>' so Android Keystore keys, device registration,
    TLS certificate pins, and paired computers are strictly preserved.
    NEVER uninstalls com.nuranova.phonekey and NEVER clears application data.
.PARAMETER Serial
    Optional ADB device serial number.
.PARAMETER UserId
    Target Android user profile ID (default: 0, primary owner profile).
.PARAMETER ApkPath
    Optional path to APK (default: Android/app/build/outputs/apk/debug/app-debug.apk).
.PARAMETER BuildFirst
    Build the Debug APK before installing.
.EXAMPLE
    .\scripts\android-install.ps1
.EXAMPLE
    .\scripts\android-install.ps1 -UserId 0 -BuildFirst
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [int]$UserId = 0,
    [string]$ApkPath = "",
    [switch]$BuildFirst
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot

if ($BuildFirst) {
    & (Join-Path $PSScriptRoot "android-build.ps1") -Task "assembleDebug"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ([string]::IsNullOrWhiteSpace($ApkPath)) {
    $ApkPath = Join-Path $repoRoot "Android\app\build\outputs\apk\debug\app-debug.apk"
}
if (-not (Test-Path $ApkPath)) {
    Write-Error "APK not found at '$ApkPath'. Run .\scripts\android-build.ps1 first."
    exit 1
}

$adb = Resolve-AdbExecutable -RepoRoot $repoRoot
$targetSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial
$apkItem = Get-Item $ApkPath

Write-Host "[Android Install] Device=$targetSerial User=$UserId APK=$($apkItem.Name) ($($apkItem.Length) bytes)" -ForegroundColor Cyan
Write-Host "[Android Install] Preserving application data and Android Keystore keys (-r)..." -ForegroundColor Gray

& $adb -s $targetSerial install -r --user $UserId $apkItem.FullName
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Error "adb install failed with exit code $code. App data was NOT cleared."
    exit $code
}

Write-Host "[Android Install] Successfully updated com.nuranova.phonekey on user $UserId." -ForegroundColor Green
exit 0
