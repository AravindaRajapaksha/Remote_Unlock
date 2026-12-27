<#
.SYNOPSIS
    Builds PhoneKey Android APKs or runs Gradle tests using the project Gradle wrapper.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Auto-discovers repository root and Android SDK without hardcoded machine paths.
.PARAMETER Task
    Gradle task(s) to run (default: assembleDebug). Examples: assembleDebug, assembleRelease,
    testDebugUnitTest, connectedDebugAndroidTest.
.PARAMETER Offline
    Pass --offline to Gradle (recommended when dependencies are already cached).
.PARAMETER Serial
    Optional Android device serial (forwarded via ANDROID_SERIAL for connectedDebugAndroidTest).
.EXAMPLE
    .\scripts\android-build.ps1
.EXAMPLE
    .\scripts\android-build.ps1 -Task testDebugUnitTest -Offline
#>
[CmdletBinding()]
param(
    [ValidateSet("assembleDebug", "assembleRelease", "testDebugUnitTest", "connectedDebugAndroidTest")]
    [string]$Task = "assembleDebug",
    [switch]$Offline,
    [string]$Serial = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot
$androidDir = Join-Path $repoRoot "Android"
$gradlew = Join-Path $androidDir "gradlew.bat"

if (-not (Test-Path $gradlew)) {
    Write-Error "Gradle wrapper not found at '$gradlew'."
    exit 1
}

$sdkRoot = Resolve-AndroidSdkRoot -RepoRoot $repoRoot
if (-not $sdkRoot) {
    Write-Error "Android SDK directory could not be discovered. Configure ANDROID_HOME or Android/local.properties."
    exit 1
}

$prevAndroidHome = $env:ANDROID_HOME
$prevSerial = $env:ANDROID_SERIAL
try {
    if ([string]::IsNullOrWhiteSpace($env:ANDROID_HOME)) {
        $env:ANDROID_HOME = $sdkRoot
    }
    if ($Task -eq "connectedDebugAndroidTest") {
        $adb = Resolve-AdbExecutable -RepoRoot $repoRoot
        $targetSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial
        $env:ANDROID_SERIAL = $targetSerial
        Write-Host "[Android Build] Target connected device: $targetSerial" -ForegroundColor Cyan
    }

    $gradleArgs = @("-p", $androidDir, $Task, "--no-daemon")
    if ($Offline) {
        $gradleArgs += "--offline"
    }

    Write-Host "[Android Build] Running Gradle task '$Task' (SDK: $sdkRoot)..." -ForegroundColor Cyan
    & $gradlew @gradleArgs
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        Write-Error "Gradle task '$Task' failed with exit code $exitCode."
        exit $exitCode
    }

    if ($Task -eq "assembleDebug") {
        $apk = Join-Path $androidDir "app\build\outputs\apk\debug\app-debug.apk"
        if (Test-Path $apk) {
            $item = Get-Item $apk
            Write-Host "[Android Build] Debug APK ready: $($item.FullName) ($($item.Length) bytes, $($item.LastWriteTime))" -ForegroundColor Green
        }
    } elseif ($Task -eq "assembleRelease") {
        $apk = Join-Path $androidDir "app\build\outputs\apk\release\app-release-unsigned.apk"
        if (Test-Path $apk) {
            $item = Get-Item $apk
            Write-Host "[Android Build] Release APK ready: $($item.FullName) ($($item.Length) bytes)" -ForegroundColor Green
        }
    } elseif ($Task -eq "testDebugUnitTest") {
        $xmlDir = Join-Path $androidDir "app\build\test-results\testDebugUnitTest"
        if (Test-Path $xmlDir) {
            $xmls = @(Get-ChildItem -Path $xmlDir -Filter "*.xml" -ErrorAction SilentlyContinue)
            $tot = 0; $fail = 0; $err = 0; $skip = 0
            foreach ($x in $xmls) {
                [xml]$doc = Get-Content $x.FullName
                $tot += [int]$doc.testsuite.tests
                $fail += [int]$doc.testsuite.failures
                $err += [int]$doc.testsuite.errors
                $skip += [int]$doc.testsuite.skipped
            }
            $passed = $tot - $fail - $err - $skip
            Write-Host "[Android Tests] Suites=$($xmls.Count) Passed=$passed Failed=$fail Errors=$err Skipped=$skip Total=$tot" -ForegroundColor Green
        }
    }
    exit 0
} finally {
    $env:ANDROID_HOME = $prevAndroidHome
    $env:ANDROID_SERIAL = $prevSerial
}
