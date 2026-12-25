# Bygger VaultNote med én kommando: tests, publicering af appen og WiX MSI.
# Brug:  powershell -ExecutionPolicy Bypass -File build.ps1
#        powershell -ExecutionPolicy Bypass -File build.ps1 -SkipTests
param(
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

# Brug .NET fra PATH eller fra brugerprofilen (C:\Users\<bruger>\.dotnet).
$dotnetDirs = @("$env:USERPROFILE\.dotnet", "$env:USERPROFILE\.dotnet\tools")
foreach ($d in $dotnetDirs) {
    if ((Test-Path $d) -and ($env:PATH -notlike "*$d*")) { $env:PATH = "$d;$env:PATH" }
}

function Invoke-Step([string]$name, [scriptblock]$block) {
    Write-Host ""
    Write-Host "== $name ==" -ForegroundColor Cyan
    & $block
    if ($LASTEXITCODE -ne 0) { throw "$name fejlede (exitkode $LASTEXITCODE)." }
}

Invoke-Step "Gendan værktøjer (WiX)" { dotnet tool restore }

if (-not $SkipTests) {
    Invoke-Step "Kør tests" { dotnet test tests\VaultNote.Core.Tests -c Release --nologo }
}

$publishDir = Join-Path $root 'src\VaultNote.App\bin\publish'
if (Test-Path $publishDir) { Remove-Item $publishDir -Recurse -Force }

Invoke-Step "Publicer app (selvforsynende win-x64)" {
    dotnet publish src\VaultNote.App -c Release -r win-x64 --self-contained true -o $publishDir --nologo
}

Invoke-Step "Byg MSI-installator (WiX v5)" {
    dotnet build src\VaultNote.Installer\VaultNote.Installer.wixproj -c Release --nologo
}

$msi = Get-ChildItem -Path (Join-Path $root 'src\VaultNote.Installer\bin') -Recurse -Filter 'VaultNoteSetup.msi' |
    Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $msi) { throw "Fandt ingen VaultNoteSetup.msi." }

$dist = Join-Path $root 'dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Copy-Item $msi.FullName (Join-Path $dist 'VaultNoteSetup.msi') -Force

Write-Host ""
Write-Host "Færdig. Installationsfil: $dist\VaultNoteSetup.msi" -ForegroundColor Green
