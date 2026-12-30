<#
.SYNOPSIS
    Installs PhoneKeyBackgroundService as a hardened Session 0 Windows Service (Phase 09A).
.DESCRIPTION
    Compatible with Windows PowerShell 5.1 and PowerShell 7+ (strictly 7-bit ASCII).
    Security design:
      - Deploys immutable service binaries, backend runtime, and operational scripts into an
        administrator-owned installation root (%ProgramFiles%\NuranovaSolutions\PhoneKey) where
        unauthorized standard users hold ZERO write/modify/delete permissions.
      - Audits node.exe, deployed executables, scripts, and dependencies to guarantee standard
        users cannot tamper with any service or backend runtime artifact.
      - Uses Windows Virtual Service Account 'NT SERVICE\PhoneKeyBackgroundService': zero user
        passwords prompted or stored in SCM, compatible with Windows 11 passwordless accounts.
      - NEVER installs as LocalSystem.
      - Starts automatically at Windows boot (StartupType=Automatic, depends on Tcpip/Dnscache)
        BEFORE interactive user sign-in, with bounded SCM crash recovery (5s, 15s, 30s) and
        non-zero exit failure recovery enabled (failureflag 1).
      - Isolates mutable service backend state (SQLite DB and TLS private key) inside
        ACL-hardened %ProgramData%\NuranovaSolutions\PhoneKey\backend (SYSTEM, Administrators,
        and NT SERVICE\PhoneKeyBackgroundService ONLY).
      - Performs non-destructive, HMAC-verified migration from %LOCALAPPDATA%\NuranovaSolutions\PhoneKey,
        keeping %LOCALAPPDATA% and workspace Server\ files 100% untouched for zero-loss rollback.
      - NEVER silently replaces non-exportable CurrentUser CNG private keys or deletes pairings.
      - NEVER registers Credential Providers, NEVER modifies LSASS, NEVER weakens Windows Hello.
.PARAMETER Configuration
    Windows build configuration: Release (default) or Debug.
.PARAMETER OwnerAccount
    Interactive Windows owner account authorized to control PhoneKeyBackgroundService over IPC
    (default: current user "$env:USERDOMAIN\$env:USERNAME").
.PARAMETER SourceUserDataDirectory
    Source per-user PhoneKey data directory (default: %LOCALAPPDATA%\NuranovaSolutions\PhoneKey).
.PARAMETER ServiceDataDirectory
    Hardened Session 0 service data directory (default: %ProgramData%\NuranovaSolutions\PhoneKey).
.PARAMETER PublicTlsInfoDirectory
    Read-only public non-secret metadata mirror directory (default: %ProgramData%\NuranovaSolutions\PhoneKeyPublic).
.PARAMETER InstallRoot
    Administrator-owned immutable runtime install root (default: %ProgramFiles%\NuranovaSolutions\PhoneKey).
.PARAMETER StartupType
    Windows service startup mode: Automatic (default) or Manual.
.PARAMETER Port
    Local Wi-Fi HTTPS/WSS backend TCP port (default: 8443).
.PARAMETER DisableBackendSupervision
    Disable automatic Session 0 supervision of the Local Wi-Fi Node.js backend.
.PARAMETER StartAfterInstall
    Start PhoneKeyBackgroundService immediately after SCM registration.
.PARAMETER DryRun
    Perform complete non-destructive pre-flight audit without requiring elevation or modifying OS state.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",
    [string]$OwnerAccount = ("$env:USERDOMAIN\$env:USERNAME"),
    [string]$SourceUserDataDirectory = "",
    [string]$ServiceDataDirectory = "",
    [string]$PublicTlsInfoDirectory = "",
    [string]$InstallRoot = "",
    [ValidateSet("Automatic", "Manual")]
    [string]$StartupType = "Automatic",
    [int]$Port = 8443,
    [switch]$DisableBackendSupervision,
    [switch]$StartAfterInstall,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ServiceName = "PhoneKeyBackgroundService"
$ServiceAccount = "NT SERVICE\$ServiceName"
$DisplayName = "PhoneKey Background Authentication Service"
$Description = "Nuranova Solutions PhoneKey hardened Session 0 relay and cryptographic verification service (windowsUnlockAuthority=false)."

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ServerDir = Join-Path $RepoRoot "Server"

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Resolve-WindowsBinary {
    param([string]$ProjectName, [string]$ExeName)
    $configs = if ($Configuration -eq "Release") { @("Release", "Debug") } else { @("Debug", "Release") }
    foreach ($cfg in $configs) {
        $candidate = Join-Path $RepoRoot ("Windows\src\" + $ProjectName + "\bin\" + $cfg + "\net10.0-windows10.0.19041.0\" + $ExeName)
        if (Test-Path $candidate) {
            return (Resolve-Path $candidate).Path
        }
    }
    return $null
}

function Resolve-NodeExecutable {
    $cmd = Get-Command node.exe -ErrorAction SilentlyContinue
    if ($null -ne $cmd -and (Test-Path $cmd.Source)) {
        return $cmd.Source
    }
    $fallback = Join-Path $env:ProgramFiles "nodejs\node.exe"
    if (Test-Path $fallback) {
        return $fallback
    }
    return $null
}

function Resolve-AccountSid {
    param([string]$AccountName)
    $ntAccount = New-Object System.Security.Principal.NTAccount($AccountName)
    return $ntAccount.Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Invoke-NativeExe {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [int[]]$AllowedExitCodes = @(0)
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $stdout = $proc.StandardOutput.ReadToEnd()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    $proc.WaitForExit()
    if ($AllowedExitCodes -notcontains $proc.ExitCode) {
        throw "Command failed (exit=$($proc.ExitCode)): `"$FilePath`" $Arguments`nSTDOUT: $stdout`nSTDERR: $stderr"
    }
    return $stdout
}

function Copy-DirectoryMirror {
    param(
        [string]$SourceDir,
        [string]$TargetDir
    )
    New-Item -ItemType Directory -Path $TargetDir -Force | Out-Null
    $robocopy = Join-Path $env:SystemRoot "System32\robocopy.exe"
    $argsStr = "`"$SourceDir`" `"$TargetDir`" /MIR /R:2 /W:1 /NFL /NDL /NJH /NJS /NP"
    $null = Invoke-NativeExe -FilePath $robocopy -Arguments $argsStr -AllowedExitCodes @(0, 1, 2, 3, 4, 5, 6, 7)
}

function Assert-PathTamperProtected {
    param(
        [string]$CliExePath,
        [string]$TargetPath,
        [string]$Mode = "readonly",
        [string]$Label = ""
    )
    $desc = if ([string]::IsNullOrWhiteSpace($Label)) { $TargetPath } else { "$Label ($TargetPath)" }
    $output = & $CliExePath verify-acl --path $TargetPath --mode $Mode 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) {
        throw "ACL tamper-protection verification FAILED for ${desc}:`n$output"
    }
    Write-Host "  [ACL OK] $desc" -ForegroundColor Green
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey - Hardened Session 0 Service Installer (Phase 09A)" -ForegroundColor Cyan
Write-Host "  Immutable Runtime | Virtual Service Account | Zero Passwords" -ForegroundColor DarkCyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host ""

$sourceServiceExe = Resolve-WindowsBinary -ProjectName "PhoneKey.Service" -ExeName "PhoneKey.Service.exe"
if (-not $sourceServiceExe) {
    Write-Error "PhoneKey.Service.exe not found. Build first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
    exit 1
}
$sourceServiceBinDir = Split-Path $sourceServiceExe -Parent

$sourceCliExe = Resolve-WindowsBinary -ProjectName "PhoneKey.Cli" -ExeName "PhoneKey.Cli.exe"
if (-not $sourceCliExe) {
    Write-Error "PhoneKey.Cli.exe not found. Build first: dotnet build .\Windows\PhoneKey.Windows.sln -c $Configuration"
    exit 1
}
$sourceCliBinDir = Split-Path $sourceCliExe -Parent

$nodeExe = Resolve-NodeExecutable
$enableBackendSup = (-not $DisableBackendSupervision)
if ($enableBackendSup) {
    if (-not $nodeExe) {
        Write-Error "node.exe not found on PATH; cannot configure pre-logon Local Wi-Fi backend supervision (or pass -DisableBackendSupervision)."
        exit 1
    }
    $distEntry = Join-Path $ServerDir "dist\server.js"
    $startScript = Join-Path $ServerDir "scripts\start-local-wifi.mjs"
    $prismaClientDir = Join-Path $ServerDir "node_modules\@prisma\client"
    if (-not (Test-Path $distEntry)) {
        Write-Error "Server compiled output missing at $distEntry. Run: npm --prefix Server run build"
        exit 1
    }
    if (-not (Test-Path $startScript)) {
        Write-Error "Server Local Wi-Fi entry script missing at $startScript."
        exit 1
    }
    if (-not (Test-Path $prismaClientDir)) {
        Write-Error "Server dependencies missing at $prismaClientDir. Run: npm --prefix Server ci"
        exit 1
    }
}

if ([string]::IsNullOrWhiteSpace($SourceUserDataDirectory)) {
    $SourceUserDataDirectory = Join-Path $env:LOCALAPPDATA "NuranovaSolutions\PhoneKey"
}
if ([string]::IsNullOrWhiteSpace($ServiceDataDirectory)) {
    $ServiceDataDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKey"
}
if ([string]::IsNullOrWhiteSpace($PublicTlsInfoDirectory)) {
    $PublicTlsInfoDirectory = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKeyPublic"
}
if ([string]::IsNullOrWhiteSpace($InstallRoot)) {
    $InstallRoot = Join-Path $env:ProgramFiles "NuranovaSolutions\PhoneKey"
}

$installedServiceDir = Join-Path $InstallRoot "service"
$installedCliDir = Join-Path $InstallRoot "cli"
$installedServerDir = Join-Path $InstallRoot "server"
$installedScriptsDir = Join-Path $InstallRoot "scripts"
$installedServiceExe = Join-Path $installedServiceDir "PhoneKey.Service.exe"
$installedCliExe = Join-Path $installedCliDir "PhoneKey.Cli.exe"

$serviceBackendDir = Join-Path $ServiceDataDirectory "backend"
$serviceBackendTlsDir = Join-Path $serviceBackendDir "local-tls"
$serviceBackendPrismaDir = Join-Path $serviceBackendDir "prisma"
$serviceDbPath = Join-Path $serviceBackendPrismaDir "phonekey.db"
$serviceDatabaseUrl = "file:" + ($serviceDbPath.Replace("\", "/"))
$serviceLogsDir = Join-Path $ServiceDataDirectory "logs"

$ownerSid = Resolve-AccountSid -AccountName $OwnerAccount
$binPathDisplay = "`"$installedServiceExe`" --data-dir `"$ServiceDataDirectory`""

Write-Host "  Service Name         : $ServiceName" -ForegroundColor White
Write-Host "  Service Account      : $ServiceAccount (Virtual Service Account; zero password)" -ForegroundColor Green
Write-Host "  Authorized Owner     : $OwnerAccount ($ownerSid)" -ForegroundColor White
Write-Host "  Immutable Runtime    : $InstallRoot (Admin-write only; Users RX)" -ForegroundColor Green
Write-Host "  SCM Binary Path      : $binPathDisplay" -ForegroundColor White
Write-Host "  Source User Data     : $SourceUserDataDirectory (preserved untouched for rollback)" -ForegroundColor White
Write-Host "  Service Data Dir     : $ServiceDataDirectory (ACL-hardened ProgramData)" -ForegroundColor White
Write-Host "  Public TLS Mirror    : $PublicTlsInfoDirectory (non-secret cert/info only; Owner Read)" -ForegroundColor White
Write-Host "  Startup Type         : $StartupType (depends on Tcpip, Dnscache)" -ForegroundColor White
Write-Host "  Backend Supervision  : $enableBackendSup (Port=$Port, Node=$nodeExe)" -ForegroundColor White
Write-Host "  Backend Isolated DB  : $serviceDbPath" -ForegroundColor White
Write-Host "  Security Invariants  : windowsUnlockAuthority=false | CP_Registered=False" -ForegroundColor Gray
Write-Host ""

# Pre-flight tamper-protection checks on node.exe and target Program Files parent
Write-Host "[Pre-Flight] Auditing runtime tamper-protection ACLs..." -ForegroundColor Cyan
$installParent = Split-Path $InstallRoot -Parent
$parentToAudit = if (Test-Path $installParent) { $installParent } else { $env:ProgramFiles }
Assert-PathTamperProtected -CliExePath $sourceCliExe -TargetPath $parentToAudit -Mode "readonly" -Label "Install Parent"
if ($enableBackendSup) {
    Assert-PathTamperProtected -CliExePath $sourceCliExe -TargetPath $nodeExe -Mode "readonly" -Label "Node.js Executable"
    Assert-PathTamperProtected -CliExePath $sourceCliExe -TargetPath (Split-Path $nodeExe -Parent) -Mode "readonly" -Label "Node.js Directory"
}

# Pre-flight rollback readiness audit on source %LOCALAPPDATA%
Write-Host "[Pre-Flight] Auditing source user data integrity and rollback readiness..." -ForegroundColor Cyan
& $sourceCliExe verify-rollback --source $SourceUserDataDirectory
$rollbackReadyExit = $LASTEXITCODE
if ($rollbackReadyExit -ne 0) {
    Write-Warning "[Pre-Flight] Source user data check returned non-zero (exit=$rollbackReadyExit). Existing Console Mode identity/settings must exist before migration."
}

if ($DryRun) {
    Write-Host ""
    Write-Host "[DryRun] Pre-flight validation complete. Zero changes were made to Windows SCM, Program Files, ACLs, or files." -ForegroundColor Yellow
    exit 0
}

if (-not (Test-IsAdministrator)) {
    Write-Error "Installing PhoneKeyBackgroundService requires an elevated Administrator PowerShell prompt. Re-run this script as Administrator."
    exit 1
}

if (-not (Test-Path $SourceUserDataDirectory)) {
    Write-Error "Source user data directory does not exist: '$SourceUserDataDirectory'. Initialize Console Mode first so a rollback baseline exists."
    exit 1
}

$scExe = Join-Path $env:SystemRoot "System32\sc.exe"
$icaclsExe = Join-Path $env:SystemRoot "System32\icacls.exe"

if ($PSCmdlet.ShouldProcess($ServiceName, "Install hardened Session 0 Windows Service under $ServiceAccount")) {
    # 1. Stop any running existing Windows Service or standalone Console PhoneKey.Service cleanly
    $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Write-Host "[Install] Existing $ServiceName found (Status=$($existing.Status)). Updating cleanly..." -ForegroundColor Yellow
        if ($existing.Status -ne [System.ServiceProcess.ServiceControllerStatus]::Stopped) {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            $existing.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, (New-TimeSpan -Seconds 20))
        }
        $null = Invoke-NativeExe -FilePath $scExe -Arguments "delete $ServiceName"
        for ($wait = 0; $wait -lt 20; $wait++) {
            Start-Sleep -Milliseconds 500
            if ($null -eq (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)) {
                break
            }
        }
    }

    $consoleProcs = @(Get-Process -Name "PhoneKey.Service" -ErrorAction SilentlyContinue)
    foreach ($p in $consoleProcs) {
        Write-Host "[Install] Stopping standalone console PhoneKey.Service (PID $($p.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $p.Id -ErrorAction SilentlyContinue
        try { $null = $p.WaitForExit(3000) } catch {}
    }

    # Stop any running workspace Local Wi-Fi backend before copying SQLite DB so SQLite cleanly
    # checkpoints WAL (-wal/-shm) into phonekey.db and no duplicate backend competes on port $Port.
    $stopScript = Join-Path $PSScriptRoot "stop-phonekey.ps1"
    if ($enableBackendSup -and (Test-Path $stopScript)) {
        Write-Host "[Install] Stopping workspace Local Wi-Fi backend cleanly before SQLite copy..." -ForegroundColor Cyan
        try {
            & $stopScript -Port $Port -KeepDesktop
        } catch {
            Write-Warning "[Install] Non-fatal warning stopping workspace backend: $($_.Exception.Message)"
        }
    }

    # 2. Deploy immutable runtime binaries, backend bundle, and scripts into %ProgramFiles%\NuranovaSolutions\PhoneKey
    Write-Host "[Install] Deploying immutable runtime to $InstallRoot..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $InstallRoot -Force | Out-Null
    Copy-DirectoryMirror -SourceDir $sourceServiceBinDir -TargetDir $installedServiceDir
    Copy-DirectoryMirror -SourceDir $sourceCliBinDir -TargetDir $installedCliDir

    New-Item -ItemType Directory -Path $installedScriptsDir -Force | Out-Null
    $operationalScripts = @(
        "status-phonekey-service.ps1",
        "start-phonekey-service.ps1",
        "stop-phonekey-service.ps1",
        "rollback-phonekey-service.ps1",
        "uninstall-phonekey-service.ps1",
        "start-phonekey-wifi.ps1",
        "stop-phonekey.ps1",
        "phonekey-diagnostics.ps1",
        "android-common.ps1"
    )
    foreach ($scName in $operationalScripts) {
        $srcSc = Join-Path $PSScriptRoot $scName
        if (Test-Path $srcSc) {
            Copy-Item -Path $srcSc -Destination (Join-Path $installedScriptsDir $scName) -Force
        }
    }

    if ($enableBackendSup) {
        New-Item -ItemType Directory -Path $installedServerDir -Force | Out-Null
        Copy-DirectoryMirror -SourceDir (Join-Path $ServerDir "dist") -TargetDir (Join-Path $installedServerDir "dist")
        Copy-DirectoryMirror -SourceDir (Join-Path $ServerDir "node_modules") -TargetDir (Join-Path $installedServerDir "node_modules")
        New-Item -ItemType Directory -Path (Join-Path $installedServerDir "scripts") -Force | Out-Null
        Copy-Item -Path (Join-Path $ServerDir "scripts\start-local-wifi.mjs") -Destination (Join-Path $installedServerDir "scripts\start-local-wifi.mjs") -Force
        Copy-Item -Path (Join-Path $ServerDir "package.json") -Destination (Join-Path $installedServerDir "package.json") -Force
        New-Item -ItemType Directory -Path (Join-Path $installedServerDir "prisma") -Force | Out-Null
        Copy-Item -Path (Join-Path $ServerDir "prisma\schema.prisma") -Destination (Join-Path $installedServerDir "prisma\schema.prisma") -Force
        $migrationsSrc = Join-Path $ServerDir "prisma\migrations"
        if (Test-Path $migrationsSrc) {
            Copy-DirectoryMirror -SourceDir $migrationsSrc -TargetDir (Join-Path $installedServerDir "prisma\migrations")
        }
    }

    # 3. Register Windows Service under passwordless Virtual Service Account NT SERVICE\PhoneKeyBackgroundService
    #    Wrap Steps 3-7 in transactional rollback so any ACL or migration failure never leaves
    #    a half-configured SCM service behind.
    $scmCreated = $false
    try {
    Write-Host "[Install] Registering $ServiceName in Windows SCM..." -ForegroundColor Cyan
    $scStart = if ($StartupType -eq "Automatic") { "auto" } else { "demand" }
    $escapedBinPath = "\`"$installedServiceExe\`" --data-dir \`"$ServiceDataDirectory\`""
    $createArgs = "create $ServiceName binPath= `"$escapedBinPath`" DisplayName= `"$DisplayName`" start= $scStart obj= `"$ServiceAccount`" depend= Tcpip/Dnscache"
    $null = Invoke-NativeExe -FilePath $scExe -Arguments $createArgs
    $scmCreated = $true
    $null = Invoke-NativeExe -FilePath $scExe -Arguments "description $ServiceName `"$Description`""
    $null = Invoke-NativeExe -FilePath $scExe -Arguments "sidtype $ServiceName unrestricted"
    $null = Invoke-NativeExe -FilePath $scExe -Arguments "failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000"
    $null = Invoke-NativeExe -FilePath $scExe -Arguments "failureflag $ServiceName 1"

    # Verify SCM recorded exact quoted PathName and StartName
    $cimSvc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'"
    if ($null -eq $cimSvc -or $cimSvc.PathName -ne $binPathDisplay) {
        throw "SCM PathName mismatch after creation. Expected: [$binPathDisplay] Actual: [$($cimSvc.PathName)]"
    }

    # Pre-register Application EventLog source so least-privilege virtual service account logs cleanly
    try {
        if (-not [System.Diagnostics.EventLog]::SourceExists($ServiceName)) {
            [System.Diagnostics.EventLog]::CreateEventSource($ServiceName, "Application")
            Write-Host "[Install] Registered Application EventLog source '$ServiceName'." -ForegroundColor Green
        }
    } catch {
        Write-Warning "[Install] Could not pre-register EventLog source '$ServiceName': $($_.Exception.Message)"
    }

    # 4. Apply strict least-privilege NTFS ACLs BEFORE writing sensitive service data (zero TOCTOU window)
    #    Use locale-neutral well-known SIDs (*S-1-5-18 SYSTEM, *S-1-5-32-544 Administrators, *S-1-5-32-545 Users).
    Write-Host "[Install] Applying non-inherited NTFS ACLs to Program Files & ProgramData..." -ForegroundColor Cyan

    function Reset-ChildInheritanceIfNonEmpty {
        param([string]$TargetDirectory)
        if ((Test-Path $TargetDirectory) -and @(Get-ChildItem -Path $TargetDirectory -Force -ErrorAction SilentlyContinue).Count -gt 0) {
            $null = Invoke-NativeExe -FilePath $icaclsExe -Arguments "`"$TargetDirectory\*`" /reset /T /C /Q" -AllowedExitCodes @(0, 1)
        }
    }

    # 4a. Immutable runtime root (%ProgramFiles%\NuranovaSolutions\PhoneKey): Admin/SYSTEM Full, Service & Users Read+Execute ONLY
    $null = Invoke-NativeExe -FilePath $icaclsExe -Arguments "`"$InstallRoot`" /inheritance:r /grant:r `"*S-1-5-18:(OI)(CI)F`" /grant:r `"*S-1-5-32-544:(OI)(CI)F`" /grant:r `"${ServiceAccount}:(OI)(CI)RX`" /grant:r `"*S-1-5-32-545:(OI)(CI)RX`""
    Reset-ChildInheritanceIfNonEmpty -TargetDirectory $InstallRoot

    # 4b. Service data directory (%ProgramData%\NuranovaSolutions\PhoneKey): SYSTEM, Administrators, and Virtual Service Account ONLY
    New-Item -ItemType Directory -Path $ServiceDataDirectory -Force | Out-Null
    New-Item -ItemType Directory -Path $serviceBackendTlsDir -Force | Out-Null
    New-Item -ItemType Directory -Path $serviceBackendPrismaDir -Force | Out-Null
    New-Item -ItemType Directory -Path $serviceLogsDir -Force | Out-Null
    $null = Invoke-NativeExe -FilePath $icaclsExe -Arguments "`"$ServiceDataDirectory`" /inheritance:r /grant:r `"*S-1-5-18:(OI)(CI)F`" /grant:r `"*S-1-5-32-544:(OI)(CI)F`" /grant:r `"${ServiceAccount}:(OI)(CI)F`""
    Reset-ChildInheritanceIfNonEmpty -TargetDirectory $ServiceDataDirectory

    # 4c. Public read-only TLS info mirror (%ProgramData%\NuranovaSolutions\PhoneKeyPublic): Service Modify, Owner Read-Only
    New-Item -ItemType Directory -Path $PublicTlsInfoDirectory -Force | Out-Null
    $null = Invoke-NativeExe -FilePath $icaclsExe -Arguments "`"$PublicTlsInfoDirectory`" /inheritance:r /grant:r `"*S-1-5-18:(OI)(CI)F`" /grant:r `"*S-1-5-32-544:(OI)(CI)F`" /grant:r `"${ServiceAccount}:(OI)(CI)M`" /grant:r `"*${ownerSid}:(OI)(CI)R`""
    Reset-ChildInheritanceIfNonEmpty -TargetDirectory $PublicTlsInfoDirectory

    # 5. Non-destructively seed isolated backend SQLite DB & Local TLS identity in ProgramData (preserving existing service state on restore)
    if ($enableBackendSup) {
        $workspaceTlsDir = Join-Path $ServerDir "data\local-tls"
        $targetKeyPem = Join-Path $serviceBackendTlsDir "server-key.pem"
        if (-not (Test-Path $targetKeyPem) -and (Test-Path (Join-Path $workspaceTlsDir "server-key.pem"))) {
            Write-Host "[Install] Non-destructively copying existing Local TLS identity into ProgramData\backend\local-tls (preserving SPKI pin)..." -ForegroundColor Cyan
            foreach ($tlsFile in @("server-key.pem", "server-cert.pem", "server-identity.json")) {
                $srcTls = Join-Path $workspaceTlsDir $tlsFile
                if (Test-Path $srcTls) {
                    Copy-Item -Path $srcTls -Destination (Join-Path $serviceBackendTlsDir $tlsFile) -Force
                }
            }
        }

        $workspaceDbFile = Join-Path $ServerDir "prisma\phonekey.db"
        if (-not (Test-Path $serviceDbPath)) {
            if (Test-Path $workspaceDbFile) {
                Write-Host "[Install] Non-destructively copying existing SQLite database (including WAL/SHM sidecars if present) into ProgramData\backend\prisma..." -ForegroundColor Cyan
                Copy-Item -Path $workspaceDbFile -Destination $serviceDbPath -Force
                foreach ($walSuffix in @("-wal", "-shm")) {
                    $srcSidecar = $workspaceDbFile + $walSuffix
                    if (Test-Path $srcSidecar) {
                        Copy-Item -Path $srcSidecar -Destination ($serviceDbPath + $walSuffix) -Force
                    }
                }
            } else {
                Write-Host "[Install] Initializing fresh SQLite database schema at $serviceDbPath..." -ForegroundColor Cyan
                $prismaEntry = Join-Path $installedServerDir "node_modules\prisma\build\index.js"
                $schemaPath = Join-Path $installedServerDir "prisma\schema.prisma"
                $prevDbUrl = $env:DATABASE_URL
                try {
                    $env:DATABASE_URL = $serviceDatabaseUrl
                    $null = Invoke-NativeExe -FilePath $nodeExe -Arguments "`"$prismaEntry`" migrate deploy --schema `"$schemaPath`""
                } finally {
                    $env:DATABASE_URL = $prevDbUrl
                }
            }
        } else {
            Write-Host "[Install] Preserving existing service SQLite database at $serviceDbPath." -ForegroundColor Green
        }
    }

    # 6. Non-destructive HMAC-verified migration into hardened %ProgramData%\NuranovaSolutions\PhoneKey
    Write-Host "[Install] Performing non-destructive migration to $ServiceDataDirectory..." -ForegroundColor Cyan
    $migArgs = @(
        "migrate-service",
        "--source", $SourceUserDataDirectory,
        "--target", $ServiceDataDirectory,
        "--owner-sid", $ownerSid,
        "--owner-account", $OwnerAccount,
        "--port", [string]$Port
    )
    if ($enableBackendSup) {
        $migArgs += @(
            "--enable-backend-supervision",
            "--node-exe", $nodeExe,
            "--server-dir", $installedServerDir,
            "--database-url", $serviceDatabaseUrl,
            "--local-tls-dir", $serviceBackendTlsDir,
            "--public-tls-dir", $PublicTlsInfoDirectory,
            "--log-dir", $serviceLogsDir
        )
    }
    & $installedCliExe @migArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Non-destructive migration failed (exit=$LASTEXITCODE). Rolling back SCM service registration."
    }

    # Re-apply child inheritance cleanly after migration writes so every file strictly inherits hardened DACLs
    Reset-ChildInheritanceIfNonEmpty -TargetDirectory $ServiceDataDirectory

    # 7. Post-install security ACL audit (fail-closed)
    Write-Host "[Install] Verifying post-install NTFS tamper-protection & ProgramData isolation..." -ForegroundColor Cyan
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $ServiceDataDirectory -Mode "strict" -Label "ProgramData Service Dir"
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $serviceBackendTlsDir -Mode "strict" -Label "ProgramData Backend TLS"
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $serviceBackendPrismaDir -Mode "strict" -Label "ProgramData Backend DB"
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $InstallRoot -Mode "readonly" -Label "Program Files Runtime Root"
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $installedServiceExe -Mode "readonly" -Label "Service Executable"
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $installedScriptsDir -Mode "readonly" -Label "Operational Scripts"
    Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $PublicTlsInfoDirectory -Mode "readonly" -Label "Public TLS Mirror"
    if ($enableBackendSup) {
        Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath $nodeExe -Mode "readonly" -Label "Node.js Runtime"
        Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath (Join-Path $installedServerDir "scripts\start-local-wifi.mjs") -Mode "readonly" -Label "Backend Entry Script"
        Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath (Join-Path $installedServerDir "dist\server.js") -Mode "readonly" -Label "Backend Compiled Bundle"
        Assert-PathTamperProtected -CliExePath $installedCliExe -TargetPath (Join-Path $installedServerDir "node_modules") -Mode "readonly" -Label "Backend Dependencies"
    }

    Write-Host "[Install] Installed $ServiceName under $ServiceAccount successfully." -ForegroundColor Green
    Write-Host "  NOTE: Your existing Console Mode identity and pairings in $SourceUserDataDirectory were preserved untouched." -ForegroundColor Yellow
    Write-Host "  Because non-exportable CurrentUser CNG keys cannot cross Windows principals, explicitly approve pairing the new Session 0 service identity when connecting." -ForegroundColor Yellow

    if ($StartAfterInstall) {
        Write-Host "[Install] Starting $ServiceName..." -ForegroundColor Cyan
        Start-Service -Name $ServiceName
        $svc = Get-Service -Name $ServiceName
        $svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running, (New-TimeSpan -Seconds 20))
        Write-Host "[Install] $ServiceName is now RUNNING." -ForegroundColor Green
    } else {
        Write-Host "  Start with:    .\scripts\start-phonekey-service.ps1" -ForegroundColor Cyan
        Write-Host "  Status with:   .\scripts\status-phonekey-service.ps1" -ForegroundColor Cyan
        Write-Host "  Rollback with: .\scripts\rollback-phonekey-service.ps1" -ForegroundColor Cyan
    }
    } catch {
        if ($scmCreated) {
            Write-Warning "[Install] Rolling back partial SCM registration for $ServiceName due to error: $($_.Exception.Message)"
            try { $null = Invoke-NativeExe -FilePath $scExe -Arguments "delete $ServiceName" -AllowedExitCodes @(0, 1060, 1072) } catch {}
        }
        throw
    }
}
