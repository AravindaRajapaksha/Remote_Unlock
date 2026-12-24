<#
.SYNOPSIS
    Installs PhoneKey.Service as a least-privilege native Windows Service (Phase 08B).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Security design:
      - Requires explicit Administrator elevation ONLY to register the Windows Service in SCM.
      - Runs PhoneKeyBackgroundService under the specified least-privilege owner Windows user
        account (NEVER LocalSystem by default) so existing user CNG keys, DPAPI session storage,
        and trusted smartphone pairings under %LOCALAPPDATA%\NuranovaSolutions\PhoneKey remain
        intact and inaccessible to other local accounts.
      - Passes --data-dir explicitly so Session 0 service mode uses the exact same PhoneKey
        data directory as the owner's desktop UI.
      - Configures bounded SCM crash-recovery restart actions.
      - NEVER registers Credential Providers, NEVER disables Windows Hello, NEVER modifies LSASS.
.PARAMETER Configuration
    Windows build configuration: Release (default) or Debug.
.PARAMETER ServiceAccount
    Windows user account to run the service under (default: current user "$env:USERDOMAIN\$env:USERNAME").
.PARAMETER Credential
    Optional PSCredential for the service account; if omitted, prompts securely via Get-Credential.
.PARAMETER DataDirectory
    Optional PhoneKey data directory path (default: current user's %LOCALAPPDATA%\NuranovaSolutions\PhoneKey).
.PARAMETER StartupType
    Windows service startup mode: Manual (default) or Automatic.
.PARAMETER StartAfterInstall
    Start the service immediately after installation.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$ServiceAccount = ("$env:USERDOMAIN\$env:USERNAME"),
    [System.Management.Automation.PSCredential]$Credential,
    [string]$DataDirectory = "",
    [ValidateSet("Manual", "Automatic")]
    [string]$StartupType = "Manual",
    [switch]$StartAfterInstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$DisplayName = "PhoneKey Background Authentication Service"
$Description = "Nuranova Solutions PhoneKey secure background relay and cryptographic verification service (windowsUnlockAuthority=false)."

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-ServiceExePath {
    if ($Configuration -eq "Release") {
        $configs = @("Release", "Debug")
    } else {
        $configs = @("Debug", "Release")
    }
    foreach ($cfg in $configs) {
        $candidate = Join-Path $RepoRoot ("Windows\src\PhoneKey.Service\bin\" + $cfg + "\net10.0-windows10.0.19041.0\PhoneKey.Service.exe")
        if (Test-Path $candidate) {
            return (Resolve-Path $candidate).Path
        }
    }
    return $null
}

function Grant-LogonAsServiceRight {
    param([string]$AccountName)
    $ntAccount = New-Object System.Security.Principal.NTAccount($AccountName)
    $sid = $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("phonekey_svc_" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpDir -Force | Out-Null
    $cfgIn = Join-Path $tmpDir "secpol.inf"
    $cfgOut = Join-Path $tmpDir "secpol_new.inf"
    $sdbPath = Join-Path $tmpDir "secpol.sdb"

    try {
        & secedit.exe /export /cfg $cfgIn /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path $cfgIn)) {
            Write-Warning "Could not export local security policy to verify SeServiceLogonRight. Grant 'Log on as a service' manually if service start fails."
            return
        }

        $lines = Get-Content -Path $cfgIn
        $sidToken = "*$sid"
        $found = $false
        $newLines = New-Object System.Collections.Generic.List[string]
        foreach ($line in $lines) {
            if ($line -match "^\s*SeServiceLogonRight\s*=") {
                $found = $true
                if ($line -notlike "*$sidToken*") {
                    $line = $line.TrimEnd() + "," + $sidToken
                }
            }
            $newLines.Add($line)
        }
        if (-not $found) {
            $inserted = $false
            $updated = New-Object System.Collections.Generic.List[string]
            foreach ($line in $newLines) {
                $updated.Add($line)
                if ($line -match "^\[Privilege Rights\]") {
                    $updated.Add("SeServiceLogonRight = $sidToken")
                    $inserted = $true
                }
            }
            if (-not $inserted) {
                $updated.Add("[Privilege Rights]")
                $updated.Add("SeServiceLogonRight = $sidToken")
            }
            $newLines = $updated
        }

        Set-Content -Path $cfgOut -Value $newLines -Encoding Unicode
        & secedit.exe /configure /db $sdbPath /cfg $cfgOut /areas USER_RIGHTS | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "secedit returned exit code $LASTEXITCODE when configuring SeServiceLogonRight."
        }
    } finally {
        Remove-Item -Path $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey - Windows Service Installer (Phase 08B)" -ForegroundColor Cyan
Write-Host "  Least-Privilege Service Hosting | Nuranova Solutions" -ForegroundColor DarkCyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

$serviceExe = Resolve-ServiceExePath
if (-not $serviceExe) {
    Write-Error "PhoneKey.Service.exe not found. Build first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($DataDirectory)) {
    $DataDirectory = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
}

$binPathWithArgs = "`"$serviceExe`" --data-dir `"$DataDirectory`""
Write-Host "  Service Name   : $ServiceName" -ForegroundColor White
Write-Host "  Binary Path    : $binPathWithArgs" -ForegroundColor White
Write-Host "  Run-As Account : $ServiceAccount (least-privilege user account)" -ForegroundColor Yellow
Write-Host "  Startup Type   : $StartupType" -ForegroundColor White
Write-Host "  Unlock Bypass  : Disabled (windowsUnlockAuthority=false)" -ForegroundColor Gray
Write-Host ""

if (-not (Test-IsAdministrator)) {
    Write-Error "Installing a Windows Service requires an elevated Administrator PowerShell prompt. Re-run this script as Administrator."
    exit 1
}

if ($ServiceAccount -match "LocalSystem|SYSTEM") {
    Write-Error "Refusing to install PhoneKeyBackgroundService as LocalSystem. Use your least-privilege Windows user account to preserve user CNG keys and security isolation."
    exit 1
}

if ($null -eq $Credential) {
    Write-Host "Enter Windows password for least-privilege service account '$ServiceAccount' (used only by Windows SCM; never stored by PhoneKey):" -ForegroundColor Yellow
    $Credential = Get-Credential -UserName $ServiceAccount -Message "Windows SCM service logon credential for $ServiceName"
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Install Windows Service under $ServiceAccount")) {
    # Stop any running console instance first to prevent duplicate ownership
    $consoleProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
    if ($consoleProcs.Count -gt 0) {
        Write-Host "[Install] Stopping existing console PhoneKey.Service instance before SCM registration..." -ForegroundColor Yellow
        foreach ($p in $consoleProcs) {
            Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
            try { $null = $p.WaitForExit(3000) } catch {}
        }
    }

    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Write-Host "[Install] Existing $ServiceName found (Status=$($existing.Status)). Updating cleanly..." -ForegroundColor Yellow
        if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            $existing.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 15))
        }
        & sc.exe delete $ServiceName | Out-Null
        Start-Sleep -Seconds 2
    }

    Grant-LogonAsServiceRight -AccountName $Credential.UserName

    New-Service `
        -Name $ServiceName `
        -BinaryPathName $binPathWithArgs `
        -DisplayName $DisplayName `
        -Description $Description `
        -StartupType $StartupType `
        -Credential $Credential | Out-Null

    # Configure bounded SCM crash recovery (restart after 5s, 15s, 30s; reset counter after 1 day)
    & sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

    Write-Host "[Install] Installed $ServiceName successfully." -ForegroundColor Green

    if ($StartAfterInstall) {
        Write-Host "[Install] Starting $ServiceName..." -ForegroundColor Cyan
        Start-Service -Name $ServiceName
        $svc = Get-Service -Name $ServiceName
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 15))
        Write-Host "[Install] $ServiceName is now RUNNING." -ForegroundColor Green
    } else {
        Write-Host "  Start with:     .\scripts\start-phonekey-service.ps1" -ForegroundColor Cyan
        Write-Host "  Stop with:      .\scripts\stop-phonekey-service.ps1" -ForegroundColor Cyan
        Write-Host "  Uninstall with: .\scripts\uninstall-phonekey-service.ps1" -ForegroundColor Cyan
    }
}
