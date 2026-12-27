<#
.SYNOPSIS
    Builds the isolated Phase 07 native C++ Credential Provider V2 prototype DLL and
    its standalone native C++ automated test suite strictly inside build\x64\.

    SAFETY: Does NOT copy anything to System32 and does NOT modify the Windows registry.
#>
param(
    [switch]$RunTests = $true
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$outDir = Join-Path $scriptDir "build\x64"
$objDir = Join-Path $outDir "obj"
$testObjDir = Join-Path $outDir "obj_tests"
New-Item -ItemType Directory -Force -Path $objDir | Out-Null
New-Item -ItemType Directory -Force -Path $testObjDir | Out-Null

# Locate vcvars64.bat dynamically via vswhere.exe (supports any custom install drive/path) with fallback search
$vcvarsPath = $null
$vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    $vsInstallPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null | Select-Object -First 1)
    if ($vsInstallPath) {
        $candidate = Join-Path $vsInstallPath.Trim() "VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path $candidate) {
            $vcvarsPath = $candidate
        }
    }
}
if (-not $vcvarsPath) {
    $fallbackRoots = @(
        (Join-Path $env:ProgramFiles "Microsoft Visual Studio"),
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio")
    ) | Where-Object { Test-Path $_ }
    $foundFile = if ($fallbackRoots) {
        Get-ChildItem -Path $fallbackRoots -Filter "vcvars64.bat" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    } else { $null }
    if ($foundFile) {
        $vcvarsPath = $foundFile.FullName
    }
}
if (-not $vcvarsPath) {
    throw "MSVC x64 Build Tools (vcvars64.bat) not found. Install Visual Studio C++ Build Tools (VCTools) and Windows 11 SDK."
}

Write-Host "Using MSVC environment: $vcvarsPath"
Write-Host "Output directory (isolated, UNREGISTERED): $outDir"

$dllOut = Join-Path $outDir "PhoneKey.CredentialProvider.dll"
$testOut = Join-Path $outDir "PhoneKey.CredentialProvider.Tests.exe"

$cmdScript = @"
call "$vcvarsPath" >nul
if errorlevel 1 exit /b 1
cl.exe /nologo /std:c++20 /EHsc /W4 /O2 /MD /GS /guard:cf /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /Fo"$objDir\\" /LD "$scriptDir\IpcPipeClient.cpp" "$scriptDir\PhoneKeyCredential.cpp" "$scriptDir\PhoneKeyProvider.cpp" "$scriptDir\DllMain.cpp" /Fe"$dllOut" /link /DEF:"$scriptDir\PhoneKey.CredentialProvider.def" ole32.lib shlwapi.lib bcrypt.lib uuid.lib
if errorlevel 1 exit /b 1
cl.exe /nologo /std:c++20 /EHsc /W4 /O2 /MD /GS /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX /I"$scriptDir" /Fo"$testObjDir\\" "$scriptDir\IpcPipeClient.cpp" "$scriptDir\PhoneKeyCredential.cpp" "$scriptDir\PhoneKeyProvider.cpp" "$scriptDir\tests\CredentialProviderTests.cpp" /Fe"$testOut" /link ole32.lib shlwapi.lib bcrypt.lib uuid.lib
if errorlevel 1 exit /b 1
"@

$tempBat = Join-Path $objDir "build_proto.cmd"
Set-Content -Path $tempBat -Value $cmdScript -Encoding ASCII
& cmd.exe /c "`"$tempBat`""
if ($LASTEXITCODE -ne 0) {
    throw "Native C++ Credential Provider prototype build failed with exit code $LASTEXITCODE."
}

Write-Host "Built isolated prototype DLL (UNREGISTERED): $dllOut"
Write-Host "Built native C++ test harness: $testOut"

if ($RunTests) {
    Write-Host "Running native C++ Credential Provider prototype tests..."
    & $testOut
    if ($LASTEXITCODE -ne 0) {
        throw "Credential Provider prototype tests failed with exit code $LASTEXITCODE."
    }
}
