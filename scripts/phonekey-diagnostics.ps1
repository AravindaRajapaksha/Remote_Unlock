<#
.SYNOPSIS
    Runs comprehensive non-destructive diagnostics across Backend, Windows, SQLite, IPC, and Android.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Never exposes private keys, session tokens, pairing secrets, or enrollment tokens.
    Auto-discovers actual current LAN IP, backend health, SQLite metadata, Windows service IPC
    status, Credential Provider safety invariants, and connected Android device state.
.PARAMETER Port
    Backend HTTPS port (default: 8443).
.PARAMETER Serial
    Optional ADB device serial number.
.EXAMPLE
    .\scripts\phonekey-diagnostics.ps1
#>
[CmdletBinding()]
param(
    [int]$Port = 8443,
    [string]$Serial = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Continue"

. (Join-Path $PSScriptRoot "android-common.ps1")

$repoRoot = Get-PhoneKeyRepoRoot -ScriptDir $PSScriptRoot
Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  PhoneKey Full-Stack Non-Destructive Diagnostics" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan

# 1. Host & Current LAN IPv4
Write-Host "`n[1] Host & Private LAN Network" -ForegroundColor Yellow
Write-Output ("ComputerName : " + $env:COMPUTERNAME)
$lanIps = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' })
foreach ($ip in $lanIps) {
    Write-Output ("Adapter      : " + $ip.InterfaceAlias + " -> " + $ip.IPAddress)
}

$publicMirrorDir = Join-Path $env:ProgramData "NuranovaSolutions\PhoneKeyPublic"
$publicInfoFile = Join-Path $publicMirrorDir "local-server-info.json"
$workspaceInfoFile = Join-Path $repoRoot "Server\data\local-tls\local-server-info.json"
$infoFile = if (Test-Path $publicInfoFile) { $publicInfoFile } else { $workspaceInfoFile }
$targetHost = "127.0.0.1"
if (Test-Path $infoFile) {
    $info = Get-Content -Path $infoFile -Raw | ConvertFrom-Json
    if ($info.lanIp) { $targetHost = [string]$info.lanIp }
    Write-Output ("InfoFile URL : " + $info.httpsBaseUrl + " (serverId=" + $info.serverId + ", pid=" + $info.pid + ", source=" + $infoFile + ")")
}

# 2. Backend Pinned HTTPS Health
Write-Host "`n[2] Backend HTTPS Health (Pinned Certificate)" -ForegroundColor Yellow
$publicCertFile = Join-Path $publicMirrorDir "server-cert.pem"
$workspaceCertFile = Join-Path $repoRoot "Server\data\local-tls\server-cert.pem"
$certFile = if (Test-Path $publicCertFile) { $publicCertFile } else { $workspaceCertFile }
if (Test-Path $certFile) {
    $probeJs = "const fs=require('fs'),https=require('https');const ca=fs.readFileSync(process.argv[1]);https.get({hostname:process.argv[2],port:Number(process.argv[3]),path:'/api/v1/health',ca,rejectUnauthorized:true,timeout:4000},r=>{let d='';r.on('data',c=>d+=c);r.on('end',()=>console.log('HTTP '+r.statusCode+' '+d));}).on('error',e=>{console.log('UNREACHABLE: '+e.code+' '+e.message);process.exit(1);});"
    & node -e $probeJs $certFile $targetHost $Port
} else {
    Write-Output "Local TLS certificate not found at $certFile."
}

# 3. Windows Processes & Named Pipe IPC
Write-Host "`n[3] Windows Processes, Service & Named Pipe IPC" -ForegroundColor Yellow
$procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -like '*PhoneKey*' -or $_.ProcessName -eq 'node' })
foreach ($p in $procs) {
    Write-Output ("Process      : " + $p.ProcessName + " (PID=" + $p.Id + ", Title='" + $p.MainWindowTitle + "')")
}
$winSvc = Get-Service -Name "PhoneKeyBackgroundService" -ErrorAction SilentlyContinue
Write-Output ("WinService   : " + $(if ($winSvc) { "$($winSvc.Name) ($($winSvc.Status), $($winSvc.StartType))" } else { "Not Installed (Console mode)" }))

try {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'PhoneKey.AuthService.v1', [System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(1500)
    $writer = New-Object System.IO.StreamWriter($pipe)
    $writer.AutoFlush = $true
    $reader = New-Object System.IO.StreamReader($pipe)
    $writer.WriteLine('{"protocolVersion":1,"command":"GET_STATUS"}')
    $ipcJson = $reader.ReadLine()
    $pipe.Dispose()
    $ipcObj = $ipcJson | ConvertFrom-Json
    $st = $ipcObj.status
    Write-Output ("IPC Status   : Ok=$($ipcObj.ok) Mode=$($st.hostingMode) Scope=$($st.storageScope) Owner=$($st.isConnectionOwner) WSAuth=$($st.isWebSocketAuthenticated) WinSession=$($st.windowsSessionState)")
    Write-Output ("IPC Backend  : Supervision=$($st.localBackendSupervisionState) ManagedPid=$($st.localBackendManagedPid) Restarts=$($st.localBackendRestartCount)")
    Write-Output ("IPC Pairing  : Paired=$($st.pairedSmartphoneCount) Online=$($st.onlinePairedSmartphoneCount) Primary=$($st.primarySmartphoneDeviceId) ReadyAuth=$($st.readyForLiveAuthentication)")
    Write-Output ("IPC Unlock   : WindowsUnlockImplemented=$($st.windowsUnlockImplemented) WindowsUnlockAuthority=$($st.windowsUnlockAuthority)")
    if (-not [string]::IsNullOrWhiteSpace($st.blockingReason)) {
        Write-Output ("IPC Blocking : " + $st.blockingReason)
    }
} catch {
    Write-Output ("IPC Status   : Unavailable (" + $_.Exception.Message + ")")
}

# 4. Credential Provider Safety Invariants (exact C++ prototype CLSID)
Write-Host "`n[4] Security Invariants" -ForegroundColor Yellow
$protoClsid = "{7E6C5F8B-4B73-4F5A-8B72-5C21D9A8E307}"
$cpReg = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$protoClsid"
$clsidReg = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$protoClsid"
$sysDll = Test-Path "$env:WINDIR\System32\PhoneKey.CredentialProvider.dll"
Write-Output ("CredentialProvider: CP_Registered=$cpReg CLSID_Registered=$clsidReg System32_Dll=$sysDll")

# 5. Android ADB State
Write-Host "`n[5] Connected Android Smartphone" -ForegroundColor Yellow
try {
    $adb = Resolve-AdbExecutable -RepoRoot $repoRoot
    $devSerial = Resolve-TargetAndroidSerial -AdbPath $adb -RequestedSerial $Serial
    $pidVal = & $adb -s $devSerial shell pidof com.nuranova.phonekey 2>$null
    $wifiLine = (& $adb -s $devSerial shell ip -4 addr show wlan0 2>$null | Select-String -Pattern 'inet ' | Select-Object -First 1)
    Write-Output ("ADB Device   : $devSerial (ADB=$adb)")
    Write-Output ("App PID      : " + $(if ($pidVal) { ([string]$pidVal).Trim() } else { "Not running" }))
    Write-Output ("Wi-Fi IP     : " + $(if ($wifiLine) { ([string]$wifiLine).Trim() } else { "Disconnected" }))
} catch {
    Write-Output ("ADB Status   : " + $_.Exception.Message)
}

Write-Host "`nDiagnostics complete." -ForegroundColor Green
exit 0
