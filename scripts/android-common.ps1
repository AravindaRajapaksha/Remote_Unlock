<#
.SYNOPSIS
    Shared helper functions for PhoneKey Android and full-stack PowerShell automation scripts.
.DESCRIPTION
    Strictly 7-bit ASCII; compatible with Windows PowerShell 5.1 and PowerShell 7+.
    Automatically discovers repository root, Android SDK, ADB executable, Java/JDK, and
    connected Android device serial without hardcoded machine-specific developer paths.
#>

function Get-PhoneKeyRepoRoot {
    param([string]$ScriptDir = $PSScriptRoot)
    return (Resolve-Path (Join-Path $ScriptDir "..")).Path
}

function Get-PhoneKeyTempRoot {
    param([string]$RepoRoot)
    $tmp = Join-Path $RepoRoot ".phonekey-tmp"
    if (-not (Test-Path $tmp)) {
        New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    }
    return $tmp
}

function Resolve-AndroidSdkRoot {
    param([string]$RepoRoot)

    $candidates = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($env:ANDROID_HOME)) { $candidates.Add($env:ANDROID_HOME) }
    if (-not [string]::IsNullOrWhiteSpace($env:ANDROID_SDK_ROOT)) { $candidates.Add($env:ANDROID_SDK_ROOT) }

    $localProps = Join-Path $RepoRoot "Android\local.properties"
    if (Test-Path $localProps) {
        $lines = Get-Content -Path $localProps -ErrorAction SilentlyContinue
        foreach ($line in $lines) {
            if ($line -match '^\s*sdk\.dir\s*=\s*(.+)$') {
                $rawPath = $Matches[1].Trim()
                $unescaped = $rawPath -replace '\\\\', '\' -replace '\\:', ':'
                if (-not [string]::IsNullOrWhiteSpace($unescaped)) {
                    $candidates.Add($unescaped)
                }
            }
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $candidates.Add((Join-Path $env:LOCALAPPDATA "Android\Sdk"))
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $candidates.Add((Join-Path $env:USERPROFILE "AppData\Local\Android\Sdk"))
    }

    foreach ($c in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path $c)) {
            return (Resolve-Path $c).Path
        }
    }
    return $null
}

function Resolve-AdbExecutable {
    param([string]$RepoRoot)

    $fromPath = Get-Command adb -ErrorAction SilentlyContinue
    if ($null -ne $fromPath -and -not [string]::IsNullOrWhiteSpace($fromPath.Source) -and (Test-Path $fromPath.Source)) {
        return $fromPath.Source
    }

    $sdkRoot = Resolve-AndroidSdkRoot -RepoRoot $RepoRoot
    if ($sdkRoot) {
        $adbPath = Join-Path $sdkRoot "platform-tools\adb.exe"
        if (Test-Path $adbPath) {
            return $adbPath
        }
    }

    throw "ADB executable not found. Set ANDROID_HOME / ANDROID_SDK_ROOT, add platform-tools to PATH, or configure Android/local.properties."
}

function Get-ConnectedAndroidDevices {
    param([string]$AdbPath)
    $rawLines = @(& $AdbPath devices -l 2>&1)
    $devices = New-Object System.Collections.Generic.List[object]
    foreach ($line in $rawLines) {
        $s = [string]$line
        if ($s -match '^(\S+)\s+(device|unauthorized|offline)(.*)$') {
            $serial = $Matches[1]
            $state = $Matches[2]
            $meta = $Matches[3].Trim()
            $model = ""
            if ($meta -match 'model:(\S+)') { $model = $Matches[1] }
            $devices.Add([PSCustomObject]@{
                Serial = $serial
                State  = $state
                Model  = $model
                Detail = $meta
            })
        }
    }
    return $devices.ToArray()
}

function Resolve-TargetAndroidSerial {
    param(
        [string]$AdbPath,
        [string]$RequestedSerial = ""
    )

    $all = @(Get-ConnectedAndroidDevices -AdbPath $AdbPath)
    $ready = @($all | Where-Object { $_.State -eq "device" })

    if (-not [string]::IsNullOrWhiteSpace($RequestedSerial)) {
        $match = $all | Where-Object { $_.Serial -eq $RequestedSerial.Trim() } | Select-Object -First 1
        if ($null -eq $match) {
            throw "Requested Android device serial '$RequestedSerial' is not connected."
        }
        if ($match.State -ne "device") {
            throw "Requested Android device '$RequestedSerial' is in state '$($match.State)'. Check USB debugging authorization."
        }
        return $match.Serial
    }

    if ($ready.Count -eq 0) {
        $unauth = @($all | Where-Object { $_.State -eq "unauthorized" })
        if ($unauth.Count -gt 0) {
            throw "Connected Android device ($($unauth[0].Serial)) is UNAUTHORIZED. Approve USB debugging on the phone screen."
        }
        throw "No authorized Android device connected via ADB. Connect the phone via USB with USB debugging enabled."
    }

    if ($ready.Count -gt 1) {
        $list = ($ready | ForEach-Object { "$($_.Serial) ($($_.Model))" }) -join ", "
        throw "Multiple Android devices connected ($list). Pass -Serial <deviceSerial> explicitly."
    }

    return $ready[0].Serial
}

function Protect-LogLine {
    param([string]$Line)
    if ([string]::IsNullOrEmpty($Line)) { return $Line }
    $redacted = $Line
    $redacted = [regex]::Replace($redacted, '(?i)(Bearer\s+)[A-Za-z0-9._\-~+/=]+', '$1[REDACTED]')
    $redacted = [regex]::Replace($redacted, '(?i)(X-PhoneKey-Enrollment-Token\s*[:=]\s*)\S+', '$1[REDACTED]')
    $redacted = [regex]::Replace($redacted, '(?i)\b(pke|pkd|pks)_[A-Za-z0-9_\-]{8,}\b', '$1_[REDACTED]')
    $redacted = [regex]::Replace($redacted, '(?i)("?(?:sessionToken|pairingSecret|enrollmentToken|privateKey|password|pin)"?\s*[:=]\s*"?)[^"\s,&}]+', '$1[REDACTED]')
    return $redacted
}
