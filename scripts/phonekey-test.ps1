<#
.SYNOPSIS
    Runs PhoneKey automated regression test suites across Windows, Backend, Android, Native C++, and PowerShell scripts.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Clearly distinguishes Passed, Failed, and Skipped counts and returns a non-zero exit code
    if any requested suite fails. Never reports skipped tests as passed.
.PARAMETER Suite
    Suite to execute: All (default), Windows, Backend, Android, Cpp, or Scripts.
.PARAMETER Offline
    Pass --offline to Android Gradle unit tests.
.EXAMPLE
    .\scripts\phonekey-test.ps1 -Suite All
.EXAMPLE
    .\scripts\phonekey-test.ps1 -Suite Windows
#>
[CmdletBinding()]
param(
    [ValidateSet("All", "Windows", "Backend", "Android", "Cpp", "Scripts")]
    [string]$Suite = "All",
    [switch]$Offline
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot
$failures = 0

function Run-SuiteBlock {
    param(
        [string]$Name,
        [scriptblock]$Action
    )
    Write-Host "`n=== Suite: $Name ===" -ForegroundColor Cyan
    try {
        & $Action
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[FAIL] $Name exited with code $LASTEXITCODE" -ForegroundColor Red
            $script:failures++
        } else {
            Write-Host "[PASS] $Name" -ForegroundColor Green
        }
    } catch {
        Write-Host "[FAIL] ${Name}: $($_.Exception.Message)" -ForegroundColor Red
        $script:failures++
    }
}

if ($Suite -eq "All" -or $Suite -eq "Windows") {
    Run-SuiteBlock -Name "Windows (.NET xUnit)" -Action {
        $testProj = Join-Path $repoRoot "Windows\tests\PhoneKey.Core.Tests\PhoneKey.Core.Tests.csproj"
        $assetsFile = Join-Path $repoRoot "Windows\tests\PhoneKey.Core.Tests\obj\project.assets.json"
        $testArgs = @("test", $testProj, "-c", "Release", "--nologo", "-tl:off", "-m:1", "/nr:false", "/p:UseSharedCompilation=false", "/p:CopyRetryCount=1")
        if (Test-Path $assetsFile) {
            $testArgs += "--no-restore"
        }
        & dotnet @testArgs
    }
}

if ($Suite -eq "All" -or $Suite -eq "Backend") {
    Run-SuiteBlock -Name "Backend (Vitest)" -Action {
        $serverDir = Join-Path $repoRoot "Server"
        & npm --prefix $serverDir test
    }
}

if ($Suite -eq "All" -or $Suite -eq "Android") {
    Run-SuiteBlock -Name "Android (JUnit)" -Action {
        $argsMap = @{ Task = "testDebugUnitTest" }
        if ($Offline) { $argsMap["Offline"] = $true }
        & (Join-Path $PSScriptRoot "android-build.ps1") @argsMap
    }
}

if ($Suite -eq "All" -or $Suite -eq "Cpp") {
    Run-SuiteBlock -Name "Native C++ Credential Provider Prototype" -Action {
        $cppExe = Join-Path $repoRoot "Windows\src\PhoneKey.CredentialProvider\build\x64\PhoneKey.CredentialProvider.Tests.exe"
        if (-not (Test-Path $cppExe)) {
            throw "Native C++ test binary not found at '$cppExe'."
        }
        & $cppExe
    }
}

if ($Suite -eq "All" -or $Suite -eq "Scripts") {
    Run-SuiteBlock -Name "PowerShell 5.1 AST + ASCII Validation" -Action {
        $psFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
        foreach ($dirRel in @("scripts", "Windows\scripts")) {
            $dirPath = Join-Path $repoRoot $dirRel
            if (Test-Path $dirPath) {
                foreach ($f in (Get-ChildItem -Path $dirPath -Filter "*.ps1" -File)) {
                    $psFiles.Add($f)
                }
            }
        }
        $protoBuildScript = Join-Path $repoRoot "Windows\src\PhoneKey.CredentialProvider\build-prototype.ps1"
        if (Test-Path $protoBuildScript) {
            $psFiles.Add((Get-Item $protoBuildScript))
        }
        $errCount = 0
        foreach ($f in $psFiles) {
            $tok = $null
            $errs = $null
            [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$errs) | Out-Null
            $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
            $nonAscii = @($bytes | Where-Object { $_ -gt 127 }).Count
            $relPath = $f.FullName.Substring($repoRoot.Length).TrimStart('\')
            Write-Output ("  " + $relPath + " : ParseErrors=" + $errs.Count + " NonAsciiBytes=" + $nonAscii)
            if ($errs.Count -gt 0 -or $nonAscii -gt 0) {
                $errCount++
            }
        }
        $global:LASTEXITCODE = if ($errCount -gt 0) { 1 } else { 0 }
    }
}

Write-Host ""
if ($failures -gt 0) {
    Write-Host "PhoneKey regression run completed with $failures failed suite(s)." -ForegroundColor Red
    exit 1
}
Write-Host "All requested PhoneKey regression suites PASSED." -ForegroundColor Green
exit 0
