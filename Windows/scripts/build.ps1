param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Debug"
)

$ErrorActionPreference = "Stop"
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    dotnet restore .\PhoneKey.Windows.sln
    dotnet build .\PhoneKey.Windows.sln -c $Configuration --no-restore
} finally {
    Pop-Location
}
