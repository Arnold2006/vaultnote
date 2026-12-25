# Verificerer VaultNoteSetup.msi: installerer (stille), tjekker filer, registrering og
# "Tilføj eller fjern programmer", og afinstallerer igen.
# Kræver administratorrettigheder. Brug:
#   powershell -ExecutionPolicy Bypass -File tools\verify-installer.ps1
param(
    [string]$Msi = (Join-Path $PSScriptRoot '..\dist\VaultNoteSetup.msi')
)

$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path $Msi).Path
$vault = Join-Path $env:PUBLIC 'VaultNoteInstallTest'
if (Test-Path $vault) { Remove-Item $vault -Recurse -Force }

$log = Join-Path $env:TEMP 'vaultnote-install-test.log'
$uninstallKeys = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)

function Get-Arp {
    Get-ItemProperty $uninstallKeys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -like 'VaultNote*' } |
        Select-Object -First 1
}

Write-Host "MSI: $Msi"
$p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$Msi`"", '/qn', '/l*v', "`"$log`"", "VAULTDIR=`"$vault`"") -Wait -PassThru
Write-Host "Install exit code: $($p.ExitCode)"

$exe = Join-Path $env:ProgramFiles 'VaultNote\VaultNote.exe'
$arp = Get-Arp
$reg = Get-ItemProperty 'HKLM:\SOFTWARE\VaultNote' -ErrorAction SilentlyContinue

Write-Host "App exe findes: $(Test-Path $exe)"
Write-Host "Boksmappe oprettet: $(Test-Path $vault)"
Write-Host "Registry VaultPath: $($reg.VaultPath)"
Write-Host "Tilføj/fjern-programmer: $($arp.DisplayName) $($arp.DisplayVersion) (udgiver: $($arp.Publisher))"

$p2 = Start-Process msiexec.exe -ArgumentList @('/x', "`"$Msi`"", '/qn') -Wait -PassThru
Write-Host "Uninstall exit code: $($p2.ExitCode)"

Write-Host "App exe findes efter afinstallation: $(Test-Path $exe)"
Write-Host "Programmappe findes efter afinstallation: $(Test-Path (Join-Path $env:ProgramFiles 'VaultNote'))"
Write-Host "Registry findes efter afinstallation: $(Test-Path 'HKLM:\SOFTWARE\VaultNote')"
Write-Host "Boksmappe findes efter afinstallation (tom): $(Test-Path $vault)"
Write-Host "Tilføj/fjern-programmer efter: $([bool](Get-Arp))"

if (Test-Path $vault) { Remove-Item $vault -Recurse -Force }
if (Test-Path $log) { Remove-Item $log -Force }
