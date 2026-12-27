<#
.SYNOPSIS
    Stops and removes the PhoneKeyBackgroundService Windows Service cleanly (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Preserves all existing user device registrations, CNG keys, trusted smartphone pairings,
    settings, and workspace SQLite data under %LOCALAPPDATA% and Server\prisma\phonekey.db.
    By default, also preserves %ProgramData%\NuranovaSolutions\PhoneKey and
    %ProgramFiles%\NuranovaSolutions\PhoneKey so service restoration is fast and non-destructive.
.PARAMETER RemoveServiceData
    Optionally remove the migrated service directory under %ProgramData%\NuranovaSolutions\PhoneKey
    and public mirror under %ProgramData%\NuranovaSolutions\PhoneKeyPublic.
    Never touches %LOCALAPPDATA%\NuranovaSolutions\PhoneKey.
.PARAMETER RemoveInstalledRuntime
    Optionally remove %ProgramFiles%\NuranovaSolutions\PhoneKey after uninstalling the service.
.PARAMETER ServiceDataDirectory
    Service data directory path (default: %ProgramData%\NuranovaSolutions\PhoneKey).
.PARAMETER PublicTlsInfoDirectory
    Public TLS mirror directory path (default: %ProgramData%\NuranovaSolutions\PhoneKeyPublic).
.PARAMETER InstallRoot
    Installed immutable runtime root (default: %ProgramFiles%\NuranovaSolutions\PhoneKey).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$RemoveServiceData,
    [switch]$RemoveInstalledRuntime,
    [string]$ServiceDataDirectory = "",
    [string]$PublicTlsInfoDirectory = "",
    [string]$InstallRoot = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
if ([string]::IsNullOrWhiteSpace($ServiceDataDirectory)) {
    $ServiceDataDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
}
if ([string]::IsNullOrWhiteSpace($PublicTlsInfoDirectory)) {
    $PublicTlsInfoDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKeyPublic"
}
if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
    $InstallRoot = Join-Path $env:ProgramFiles "NuranovaSolutions\PhoneKey"
}

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($null -eq $svc) {
    Write-Host "[Uninstall] Windows Service '$ServiceName' is not installed." -ForegroundColor Gray
    exit 0
}

if (-not (Test-IsAdministrator)) {
    Write-Error "Uninstalling a Windows Service requires an elevated Administrator PowerShell prompt."
    exit 1
}

if ($PSCmdlet.ShouldProcess($ServiceName, "Stop and remove Windows Service")) {
    if ($svc.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
        Write-Host "[Uninstall] Stopping $ServiceName..." -ForegroundColor Cyan
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 20))
    }

    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-Error "sc.exe delete failed with exit code $LASTEXITCODE."
        exit 1
    }

    # Wait briefly for SCM deletion to complete
    for ($i = 0; $i -lt 15; $i++) {
        Start-Sleep -Milliseconds 400
        if ($null -eq (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
            break
        }
    }

    if ($RemoveServiceData) {
        $userDataDir = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
        foreach ($dirToClean in @($ServiceDataDirectory, $PublicTlsInfoDirectory)) {
            if (Test-Path $dirToClean) {
                $resolvedTarget = (Resolve-Path $dirToClean).Path.TrimEnd('\')
                $resolvedUser = $userDataDir.TrimEnd('\')
                if ([string]::Equals($resolvedTarget, $resolvedUser, [System.StringComparison]::OrdinalIgnoreCase)) {
                    Write-Warning "[Uninstall] Refusing to remove user data directory ($userDataDir)."
                } else {
                    Remove-Item -Path $dirToClean -Recurse -Force
                    Write-Host "[Uninstall] Removed service data directory: $dirToClean" -ForegroundColor Yellow
                }
            }
        }
    }

    if ($RemoveInstalledRuntime -and (Test-Path $InstallRoot)) {
        Remove-Item -Path $InstallRoot -Recurse -Force
        Write-Host "[Uninstall] Removed installed runtime directory: $InstallRoot" -ForegroundColor Yellow
    }

    Write-Host "[Uninstall] Removed $ServiceName successfully. User registrations, CNG keys, pairings, and workspace SQLite DB were preserved." -ForegroundColor Green
}
