param(
    [switch]$SelfContained
)

$ErrorActionPreference = "Stop"
$selfFlag = if ($SelfContained) { "true" } else { "false" }

Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    dotnet publish .\src\PhoneKey.App\PhoneKey.App.csproj -c Release -r win-x64 --self-contained $selfFlag -o .\publish\PhoneKey-App-win-x64
    dotnet publish .\src\PhoneKey.Service\PhoneKey.Service.csproj -c Release -r win-x64 --self-contained $selfFlag -o .\publish\PhoneKey-Service-win-x64
    dotnet publish .\src\PhoneKey.Cli\PhoneKey.Cli.csproj -c Release -r win-x64 --self-contained $selfFlag -o .\publish\PhoneKey-Cli-win-x64
    Write-Output "Published PhoneKey Windows x64 binaries to .\publish\"
} finally {
    Pop-Location
}
