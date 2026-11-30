$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Push-Location $RepoRoot
$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "$env:LOCALAPPDATA\Axyron-Core" }
$Venv = Join-Path $Prefix "venv"
$ConfigDir = Join-Path $Prefix "config"
$TrustDir = Join-Path $Prefix "trust"
$Config = Join-Path $ConfigDir "service.json"
$Keys = Join-Path $TrustDir "core-license-keys.json"

New-Item -ItemType Directory -Force -Path $ConfigDir, $TrustDir | Out-Null
python -m venv $Venv
& "$Venv\Scripts\pip.exe" install --upgrade pip
& "$Venv\Scripts\pip.exe" install .

if (Test-Path $Config) {
    $ConfigData = Get-Content -Raw -Path $Config | ConvertFrom-Json
} else {
    $ConfigData = [pscustomobject]@{ host = "127.0.0.1"; port = 8765 }
}
$ConfigData | Add-Member -NotePropertyName license_required -NotePropertyValue $true -Force
if (-not $ConfigData.license_public_keys_path) {
    $ConfigData | Add-Member -NotePropertyName license_public_keys_path -NotePropertyValue $Keys -Force
}
$ConfigData | ConvertTo-Json -Depth 10 | Set-Content -Encoding UTF8 $Config

# Restrict configuration and trust anchors to this Windows account and SYSTEM.
$Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $Prefix /inheritance:r /grant:r "${Identity}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not secure CORE installation directory ACLs." }

Write-Output "CORE installed. Production service config: $Config"
Write-Output "Provision the trusted ATOMIC public key at $Keys, then activate this installation:"
Write-Output "  $Venv\Scripts\axyron-core.exe core-activate --license-public-keys `"$Keys`""
Write-Output "After activation, start the protected local service:"
Write-Output "  $Venv\Scripts\axyron-core.exe serve --config `"$Config`""
