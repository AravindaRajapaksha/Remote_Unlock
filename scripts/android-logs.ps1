<#
.SYNOPSIS
    Displays or saves redacted Android logcat output for the PhoneKey process.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Applies defensive secret redaction so bearer tokens or secrets are never exposed in logs.
.PARAMETER Serial
    Optional ADB device serial number.
.PARAMETER Lines
    Number of recent log lines to fetch (default: 200).
.PARAMETER Follow
    Stream live logcat continuously until Ctrl+C.
.PARAMETER Save
    Save redacted output to gitignored .phonekey-tmp/logs/.
.EXAMPLE
    .\scripts\android-logs.ps1 -Lines 150
.EXAMPLE
    .\scripts\android-logs.ps1 -Save
#>
[CmdletBinding()]
param(
    [string]$Serial = "",
    [int]$Lines = 200,
    [switch]$Follow,
    [switch]$Save
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot
$adb = Resolve-AdbExecutable -RepoRoot $repoRoot
$targetSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial

$pidRaw = & $adb -s $targetSerial shell pidof com.nuranova.phonekey 2>$null
$appPid = if ($pidRaw) { ([string]$pidRaw).Trim().Split(" ")[0] } else { "" }

if ($Follow) {
    Write-Host "[Android Logs] Streaming logcat from $targetSerial (PID=$appPid). Press Ctrl+C to stop." -ForegroundColor Cyan
    if (-not [string]::IsNullOrWhiteSpace($appPid)) {
        & $adb -s $targetSerial logcat --pid=$appPid | ForEach-Object { Protect-LogLine -Line ([string]$_) }
    } else {
        & $adb -s $targetSerial logcat | Where-Object { $_ -match 'PhoneKey|nuranova|Biometric|OkHttp|AndroidRuntime' } | ForEach-Object { Protect-LogLine -Line ([string]$_) }
    }
    exit 0
}

$rawOutput = if (-not [string]::IsNullOrWhiteSpace($appPid)) {
    @(& $adb -s $targetSerial logcat -d --pid=$appPid -t $Lines 2>&1)
} else {
    @(& $adb -s $targetSerial logcat -d -t ($Lines * 3) 2>&1 | Where-Object { $_ -match 'PhoneKey|nuranova|Biometric|OkHttp|AndroidRuntime' } | Select-Object -Last $Lines)
}

$redacted = @($rawOutput | ForEach-Object { Protect-LogLine -Line ([string]$_) })
foreach ($l in $redacted) { Write-Output $l }

if ($Save) {
    $tmpRoot = Get-PhoneKeyTempRoot -RepoRoot $repoRoot
    $logDir = Join-Path $tmpRoot "logs"
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $outPath = Join-Path $logDir ("android-logcat-" + $stamp + ".txt")
    $redacted | Set-Content -Path $outPath -Encoding UTF8
    Write-Host "[Android Logs] Saved redacted logcat to $outPath" -ForegroundColor Green
}

exit 0
