$ErrorActionPreference = "Stop"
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

if (-not (Test-Path $Config)) {
    @{
        host = "127.0.0.1"
        port = 8765
        license_required = $true
        license_public_keys_path = $Keys
    } | ConvertTo-Json | Set-Content -Encoding UTF8 $Config
}

Write-Output "CORE installed. Production service config: $Config"
Write-Output "Provision the trusted ATOMIC public key at $Keys, then activate this installation:"
Write-Output "  $Venv\Scripts\axyron-core.exe core-activate --license-public-keys `"$Keys`""
Write-Output "After activation, start the protected local service:"
Write-Output "  $Venv\Scripts\axyron-core.exe serve --config `"$Config`""
