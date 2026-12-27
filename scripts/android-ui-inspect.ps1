<#
.SYNOPSIS
    Inspects the connected Android device profile/package state and/or dumps the current UI hierarchy.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Saves UI hierarchy XML into gitignored .phonekey-tmp/ui/ and prints interactive/text elements
    with exact screen bounds so automation never relies on blind hardcoded coordinates.
.PARAMETER Serial
    Optional ADB device serial number.
.PARAMETER InspectDevice
    Print detailed device metadata (users, Samsung Dual App check, package version, PID, Wi-Fi IP, focus).
.PARAMETER Filter
    Optional substring filter applied to resource-id, text, or content-desc.
.PARAMETER ShowAll
    Include nodes that have no text and no content-desc.
.EXAMPLE
    .\scripts\android-ui-inspect.ps1
.EXAMPLE
    .\scripts\android-ui-inspect.ps1 -InspectDevice
.EXAMPLE
    .\scripts\android-ui-inspect.ps1 -Filter Authenticate
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [switch]$InspectDevice,
    [string]$Filter = "",
    [switch]$ShowAll
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot
$adb = Resolve-AdbExecutable -RepoRoot $repoRoot
$targetSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial

if ($InspectDevice) {
    Write-Host "=== Android Device Inspection ($targetSerial) ===" -ForegroundColor Cyan
    & $adb devices -l
    Write-Host "--- Android User Profiles ---" -ForegroundColor Cyan
    & $adb -s $targetSerial shell pm list users
    Write-Host "--- Package com.nuranova.phonekey (All Users / Dual App Check) ---" -ForegroundColor Cyan
    (& $adb -s $targetSerial shell dumpsys package com.nuranova.phonekey) |
        Select-String -Pattern 'versionCode|versionName|firstInstallTime|lastUpdateTime|User \d+:|installed=|enabled='
    Write-Host "--- Process PID ---" -ForegroundColor Cyan
    $pidVal = & $adb -s $targetSerial shell pidof com.nuranova.phonekey 2>$null
    Write-Output ("PID=" + $(if ($pidVal) { ([string]$pidVal).Trim() } else { "Not running" }))
    Write-Host "--- Wi-Fi IPv4 ---" -ForegroundColor Cyan
    (& $adb -s $targetSerial shell ip -4 addr show wlan0 2>$null) | Select-String -Pattern 'inet '
    Write-Host "--- Focus & Screen State ---" -ForegroundColor Cyan
    (& $adb -s $targetSerial shell dumpsys window) | Select-String -Pattern 'mCurrentFocus|mFocusedApp|mAwake|mDreamingLockscreen'
    exit 0
}

$tmpRoot = Get-PhoneKeyTempRoot -RepoRoot $repoRoot
$uiDir = Join-Path $tmpRoot "ui"
New-Item -ItemType Directory -Path $uiDir -Force | Out-Null

$remoteXml = "/sdcard/phonekey_ui_" + (Get-Date -Format "HHmmssfff") + ".xml"
$localXml = Join-Path $uiDir ("ui-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".xml")

try {
    & $adb -s $targetSerial shell uiautomator dump $remoteXml | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "uiautomator dump failed on device $targetSerial."
        exit $LASTEXITCODE
    }
    & $adb -s $targetSerial pull $remoteXml $localXml | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $localXml)) {
        Write-Error "Failed to pull UI hierarchy XML from $targetSerial."
        exit 1
    }
} finally {
    & $adb -s $targetSerial shell rm -f $remoteXml 2>$null | Out-Null
}

Write-Host "[Android UI] Saved XML: $localXml" -ForegroundColor Green
[xml]$doc = Get-Content -Path $localXml -Raw
$xpath = if ($ShowAll) { '//node' } else { '//node[@text!="" or @content-desc!="" or @clickable="true"]' }
$nodes = $doc.SelectNodes($xpath)
foreach ($n in $nodes) {
    $rid = [string]$n.'resource-id'
    $txt = ([string]$n.text) -replace "`r?`n", " "
    $desc = ([string]$n.'content-desc') -replace "`r?`n", " "
    $clk = [string]$n.clickable
    $en = [string]$n.enabled
    $bnd = [string]$n.bounds
    if (-not [string]::IsNullOrWhiteSpace($Filter)) {
        $f = $Filter.ToLowerInvariant()
        if (-not ($rid.ToLowerInvariant().Contains($f) -or $txt.ToLowerInvariant().Contains($f) -or $desc.ToLowerInvariant().Contains($f))) {
            continue
        }
    }
    Write-Output ("$rid | text='$txt' | desc='$desc' | click=$clk | en=$en | $bnd")
}
exit 0
