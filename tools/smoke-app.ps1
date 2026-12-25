# Røgtest af den publicerede app: starter den med en test-bokssti, tjekker at vinduet
# kommer frem, lukker pænt, og sammenligner fil-lister i almindelige mapper før/efter.
param(
    [string]$Exe = (Join-Path $PSScriptRoot '..\src\VaultNote.App\bin\publish\VaultNote.exe')
)

$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path
$vault = Join-Path $env:USERPROFILE 'Documents\VaultNote-SmokeTest'
if (Test-Path $vault) { Remove-Item $vault -Recurse -Force }
New-Item -ItemType Directory -Force -Path $vault | Out-Null

$watchDirs = @($env:TEMP, $env:LOCALAPPDATA, $env:APPDATA, (Join-Path $env:USERPROFILE 'Documents'))
function Get-Snapshot {
    $set = @{}
    foreach ($d in $watchDirs) {
        if (Test-Path $d) {
            Get-ChildItem $d -Force -ErrorAction SilentlyContinue | ForEach-Object { $set[$_.FullName] = $true }
        }
    }
    $set
}

$before = Get-Snapshot
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Exe
$psi.UseShellExecute = $false
$psi.EnvironmentVariables['VAULTNOTE_VAULT'] = $vault
$proc = [System.Diagnostics.Process]::Start($psi)
Start-Sleep -Seconds 6

$proc.Refresh()
Write-Host "App kører: $(-not $proc.HasExited)"
Write-Host "Vindutitel: '$($proc.MainWindowTitle)'"

$proc.CloseMainWindow() | Out-Null
if (-not $proc.WaitForExit(8000)) { $proc.Kill(); Write-Host "App måtte lukkes med Kill." }
else { Write-Host "App lukkede pænt. Exitkode: $($proc.ExitCode)" }

$after = Get-Snapshot
$new = $after.Keys | Where-Object { -not $before.ContainsKey($_) }
Write-Host "Nye filer i TEMP/LOCALAPPDATA/APPDATA/Documents: $((@($new) | Measure-Object).Count)"
$new | ForEach-Object { Write-Host "  NY: $_" }

Write-Host "Filer i boksmappen (før nøgle er sat): $((Get-ChildItem $vault -Force -Recurse -ErrorAction SilentlyContinue | Measure-Object).Count)"

if (Test-Path $vault) { Remove-Item $vault -Recurse -Force }
