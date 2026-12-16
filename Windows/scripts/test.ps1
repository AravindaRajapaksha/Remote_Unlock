param(
    [ValidateSet("Debug", "Release")]
    [string]$Configuration = "Debug"
)

$ErrorActionPreference = "Stop"
Push-Location (Split-Path $PSScriptRoot -Parent)
try {
    dotnet test .\PhoneKey.Windows.sln -c $Configuration --verbosity normal
} finally {
    Pop-Location
}
