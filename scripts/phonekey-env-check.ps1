<#
.SYNOPSIS
    Multi-computer session startup environment, Git sync, tool, and security restriction detector.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Dynamically detects current workstation identity, OS edition/build, workspace root,
    Git branch/commit/sync status, installed toolchains, local PhoneKey runtime state,
    machine-specific Windows security restrictions (Smart App Control, UMCI/HVCI, LSA RunAsPPL),
    and the resulting matrix of available vs. blocked development and physical tests.
    Never assumes a specific computer name, username, drive letter, workspace path, or IP address.
.PARAMETER Fetch
    Optionally run 'git fetch origin' (read-only metadata update) before comparing local vs. remote commits.
.EXAMPLE
    .\scripts\phonekey-env-check.ps1
.EXAMPLE
    .\scripts\phonekey-env-check.ps1 -Fetch
#>
[CmdletBinding()]
param(
    [switch]$Fetch
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

. (Join-Path $PSScriptRoot "android-common.ps1")

function Get-SafePropValue {
    param([object]$Obj, [string]$Name, [object]$Default = "NotSet")
    if ($null -eq $Obj) { return $Default }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -eq $prop -or $null -eq $prop.Value) { return $Default }
    return $prop.Value
}

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey Multi-Computer Session Startup & Environment Check" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# 1. Dynamic Host, Hardware, OS & Workspace Detection
Write-Host "`n[1] Host, OS & Workspace (Dynamic Detection)" -ForegroundColor Yellow
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cs = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$cpu = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction SilentlyContinue
$sidValue = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value
$localUser = Get-LocalUser -Name $env:USERNAME -ErrorAction SilentlyContinue
$principalSource = if ($localUser) { [string]$localUser.PrincipalSource } else { "Unknown" }

$editionId = Get-SafePropValue -Obj $cv -Name "EditionID" -Default "Unknown"
$displayVer = Get-SafePropValue -Obj $cv -Name "DisplayVersion" -Default "Unknown"
$ubrVal = Get-SafePropValue -Obj $cv -Name "UBR" -Default "0"

Write-Output ("ComputerName   : {0}" -f $env:COMPUTERNAME)
Write-Output ("Hardware       : {0} {1}" -f $(if ($cs) { $cs.Manufacturer } else { "Unknown" }), $(if ($cs) { $cs.Model } else { "" }))
Write-Output ("OS             : {0} (EditionID={1}, DisplayVersion={2}, Build={3}.{4})" -f $(if ($os) { $os.Caption } else { "Windows" }), $editionId, $displayVer, $(if ($os) { $os.BuildNumber } else { "?" }), $ubrVal)
Write-Output ("User           : {0}\{1} (SID={2}, Source={3})" -f $env:USERDOMAIN, $env:USERNAME, $sidValue, $principalSource)
Write-Output ("WorkspaceRoot  : {0}" -f $repoRoot)

# 2. Git Repository, Branch & Remote Sync Check
Write-Host "`n[2] Git Status, Branch & Remote Sync" -ForegroundColor Yellow
Push-Location $repoRoot
try {
    if ($Fetch) {
        & git fetch origin --quiet 2>$null
    }
    $branch = (& git rev-parse --abbrev-ref HEAD 2>$null | Out-String).Trim()
    $headShort = (& git rev-parse --short HEAD 2>$null | Out-String).Trim()
    $headSubject = (& git log -1 --pretty=%s 2>$null | Out-String).Trim()
    $originUrl = (& git remote get-url origin 2>$null | Out-String).Trim()
    $dirtyLines = @(& git status --short 2>$null)
    $aheadBehind = (& git rev-list --left-right --count "HEAD...origin/$branch" 2>$null | Out-String).Trim()

    Write-Output ("Branch         : {0} @ {1} ({2})" -f $branch, $headShort, $headSubject)
    Write-Output ("Remote Origin  : {0}" -f $originUrl)
    if ($aheadBehind -match "^(\d+)\s+(\d+)$") {
        Write-Output ("Remote Sync    : Ahead={0}, Behind={1} (vs origin/{2})" -f $Matches[1], $Matches[2], $branch)
    } else {
        Write-Output "Remote Sync    : Tracking info unavailable (run with -Fetch when online)"
    }
    if ($dirtyLines.Count -gt 0) {
        Write-Output ("Working Tree   : {0} uncommitted change(s) -- DO NOT pull/reset without preserving local work!" -f $dirtyLines.Count)
    } else {
        Write-Output "Working Tree   : Clean (safe to pull fast-forward)"
    }
} finally {
    Pop-Location
}

# 3. Installed Development Tools & Build Artifacts
Write-Host "`n[3] Installed Development Tools & Build Readiness" -ForegroundColor Yellow
$hasDotnet = $null -ne (Get-Command dotnet -ErrorAction SilentlyContinue)
$hasNode = $null -ne (Get-Command node -ErrorAction SilentlyContinue)
$hasNpm = $null -ne (Get-Command npm -ErrorAction SilentlyContinue)
$hasJava = $null -ne (Get-Command java -ErrorAction SilentlyContinue)
$hasCl = $null -ne (Get-Command cl -ErrorAction SilentlyContinue)
$adbExe = $null
try { $adbExe = Resolve-AdbExecutable -RepoRoot $repoRoot } catch { $adbExe = $null }

$dotnetVer = if ($hasDotnet) { (& dotnet --version 2>$null | Out-String).Trim() } else { "MISSING" }
$nodeVer = if ($hasNode) { (& node -v 2>$null | Out-String).Trim() } else { "MISSING" }
Write-Output ("dotnet         : {0}" -f $dotnetVer)
Write-Output ("node / npm     : {0} / {1}" -f $nodeVer, $(if ($hasNpm) { "Installed" } else { "MISSING" }))
Write-Output ("java           : {0}" -f $(if ($hasJava) { (Get-Command java).Source } else { "MISSING" }))
Write-Output ("adb            : {0}" -f $(if ($adbExe) { $adbExe } else { "MISSING" }))
Write-Output ("MSVC cl.exe    : {0}" -f $(if ($hasCl) { (Get-Command cl).Source } else { "Not on default PATH" }))

$winServiceExe = Join-Path $repoRoot "Windows\src\PhoneKey.Service\bin\Release\net10.0-windows10.0.19041.0\PhoneKey.Service.exe"
$serverDist = Join-Path $repoRoot "Server\dist\server.js"
$serverDeps = Join-Path $repoRoot "Server\node_modules\@prisma\client"
$cppTestExe = Join-Path $repoRoot "Windows\src\PhoneKey.CredentialProvider\build\x64\PhoneKey.CredentialProvider.Tests.exe"
Write-Output ("Build Artifacts: WinRelease={0} | ServerDist={1} | ServerDeps={2} | CppTests={3}" -f (Test-Path $winServiceExe), (Test-Path $serverDist), (Test-Path $serverDeps), (Test-Path $cppTestExe))

# 4. Local PhoneKey Configuration & Connected Device
Write-Host "`n[4] Local PhoneKey Configuration & Runtime State (Host-Specific)" -ForegroundColor Yellow
$localDataDir = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
$progDataDir = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
$progFilesDir = Join-Path $env:ProgramFiles "NuranovaSolutions\PhoneKey"
$workspaceDb = Join-Path $repoRoot "Server\prisma\phonekey.db"
$workspaceTls = Join-Path $repoRoot "Server\data\local-tls\server-cert.pem"
$winSvc = Get-Service -Name "PhoneKeyBackgroundService" -ErrorAction SilentlyContinue
$fwRules = @(Get-NetFirewallRule -DisplayName "*PhoneKey*" -ErrorAction SilentlyContinue)

Write-Output ("LocalUserData  : Exists={0} ({1})" -f (Test-Path $localDataDir), $localDataDir)
if (Test-Path $localDataDir) {
    Write-Output ("  Files        : Settings={0} Identity={1} TrustedDevices={2}" -f (Test-Path (Join-Path $localDataDir "settings.json")), (Test-Path (Join-Path $localDataDir "windows-identity.json")), (Test-Path (Join-Path $localDataDir "trusted-devices.json")))
}
Write-Output ("ProgramDataDir : Exists={0} ({1})" -f (Test-Path $progDataDir), $progDataDir)
Write-Output ("ProgramFiles   : Exists={0} ({1})" -f (Test-Path $progFilesDir), $progFilesDir)
Write-Output ("Server Runtime : WorkspaceDB={0} | WorkspaceTLS={1}" -f (Test-Path $workspaceDb), (Test-Path $workspaceTls))
Write-Output ("WinService     : {0}" -f $(if ($winSvc) { "$($winSvc.Name) ($($winSvc.Status), $($winSvc.StartType))" } else { "Not Installed" }))
Write-Output ("Firewall Rules : {0} PhoneKey rule(s)" -f $fwRules.Count)

$connectedSerial = $null
if ($adbExe) {
    try { $connectedSerial = Resolve-TargetAndroidSerial -AdbPath $adbExe } catch { $connectedSerial = $null }
}
Write-Output ("Android ADB    : {0}" -f $(if ($connectedSerial) { "Connected ($connectedSerial)" } else { "No authorized device connected" }))

$lanAdapters = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" })
foreach ($a in $lanAdapters) {
    Write-Output ("LAN Adapter    : {0} -> {1}" -f $a.InterfaceAlias, $a.IPAddress)
}

# 5. Machine-Specific Windows Security Restrictions & Invariants
Write-Host "`n[5] Security Restrictions & Non-Negotiable Invariants" -ForegroundColor Yellow
$ciPol = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy" -ErrorAction SilentlyContinue
$sacRaw = if ($null -ne $ciPol -and $null -ne $ciPol.PSObject.Properties["VerifiedAndReputablePolicyState"]) { [int]$ciPol.VerifiedAndReputablePolicyState } else { -1 }
$sacLabel = switch ($sacRaw) {
    0 { "Off (0)" }
    1 { "On / Enforced (1) -- BLOCKS unsigned locally compiled .NET binaries (0x800711C7)" }
    2 { "Evaluation (2)" }
    default { "Unknown ($sacRaw)" }
}
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -ErrorAction SilentlyContinue
$lsa = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -ErrorAction SilentlyContinue
$devUnlock = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\AppModelUnlock" -ErrorAction SilentlyContinue
$btDevices = @(Get-PnpDevice -Class Bluetooth -Status OK -ErrorAction SilentlyContinue)
$hasHypervisor = ($null -ne $cs -and [bool](Get-SafePropValue -Obj $cs -Name "HypervisorPresent" -Default $false)) -or ($null -ne $cpu -and [bool](Get-SafePropValue -Obj $cpu -Name "VirtualizationFirmwareEnabled" -Default $false))
$hasConfigCi = $null -ne (Get-Command New-CIPolicy -ErrorAction SilentlyContinue)
$runAsPpl = Get-SafePropValue -Obj $lsa -Name "RunAsPPL" -Default "NotSet"
$runAsPplBoot = Get-SafePropValue -Obj $lsa -Name "RunAsPPLBoot" -Default "NotSet"
$devUnlockVal = Get-SafePropValue -Obj $devUnlock -Name "AllowDevelopmentWithoutDevLicense" -Default "NotSet"

Write-Output ("SmartAppControl: {0}" -f $sacLabel)
Write-Output ("DeviceGuard    : VBS={0} | UMCI={1} | KMCI/HVCI={2}" -f $(Get-SafePropValue -Obj $dg -Name "VirtualizationBasedSecurityStatus" -Default "?"), $(Get-SafePropValue -Obj $dg -Name "UsermodeCodeIntegrityPolicyEnforcementStatus" -Default "?"), $(Get-SafePropValue -Obj $dg -Name "CodeIntegrityPolicyEnforcementStatus" -Default "?"))
Write-Output ("LSA Protection : RunAsPPL={0} | RunAsPPLBoot={1}" -f $runAsPpl, $runAsPplBoot)
Write-Output ("Developer Mode : AllowDevelopmentWithoutDevLicense={0}" -f $devUnlockVal)
Write-Output ("Pro Features   : Edition={0} | VirtualizationReady={1} | AppControlForBusiness={2} | BluetoothDevices={3}" -f $editionId, $hasHypervisor, $hasConfigCi, $btDevices.Count)

$protoClsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}"
$cpReg = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$protoClsid"
$clsidReg = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$protoClsid"
$sysDll = Test-Path (Join-Path $env:WINDIR "System32\PhoneKey.CredentialProvider.dll")
Write-Output ("Invariants     : CP_Registered={0} CLSID_Registered={1} System32_Dll={2} windowsUnlockAuthority=false WindowsUnlockImplemented=false" -f $cpReg, $clsidReg, $sysDll)

# 6. Available vs. Blocked Development & Physical Test Matrix
Write-Host "`n[6] Development & Test Capability Matrix ($env:COMPUTERNAME)" -ForegroundColor Yellow
$sacBlocksUnsigned = ($sacRaw -eq 1)
$winBuildStatus = if ($hasDotnet) { "AVAILABLE" } else { "BLOCKED (dotnet SDK missing)" }
$winRunStatus = if (-not $hasDotnet) { "BLOCKED (dotnet SDK missing)" } elseif ($sacBlocksUnsigned) { "BLOCKED (Smart App Control enforces signing on local .NET DLLs)" } else { "AVAILABLE" }
$backendStatus = if ($hasNode -and $hasNpm) { "AVAILABLE" } else { "BLOCKED (Node.js/npm missing)" }
$androidBuildStatus = if ($hasJava -and $adbExe) { "AVAILABLE" } else { "BLOCKED (Java or Android SDK missing)" }
$androidPhysicalStatus = if ($connectedSerial) { "AVAILABLE ($connectedSerial)" } else { "UNAVAILABLE (Connect phone via USB)" }
$cppStatus = if (-not (Test-Path $cppTestExe)) { "UNAVAILABLE (Binary not built on this host)" } elseif ($sacBlocksUnsigned) { "BLOCKED (Smart App Control)" } else { "AVAILABLE" }
$serviceInstallStatus = if ($sacBlocksUnsigned) { "BLOCKED (Resolve Smart App Control policy before SCM install)" } elseif (-not (Test-Path $localDataDir)) { "NEEDS BASELINE (Initialize Console Mode first for rollback safety)" } else { "READY (Requires explicit Admin UAC approval)" }

Write-Output ("  Windows Release Build     : {0}" -f $winBuildStatus)
Write-Output ("  Windows xUnit & CLI Run   : {0}" -f $winRunStatus)
Write-Output ("  Windows Console/Service   : {0}" -f $serviceInstallStatus)
Write-Output ("  Backend Build & Vitest    : {0}" -f $backendStatus)
Write-Output ("  Android Build & JUnit     : {0}" -f $androidBuildStatus)
Write-Output ("  Android Physical (ADB)    : {0}" -f $androidPhysicalStatus)
Write-Output ("  Native C++ Prototype Tests: {0}" -f $cppStatus)
Write-Output ("  PowerShell AST & ASCII    : AVAILABLE")
Write-Output ""
exit 0
