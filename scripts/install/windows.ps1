$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $RepoRoot
$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "$env:LOCALAPPDATA\Axyron-Core" }
$Venv = Join-Path $Prefix "venv"
$ConfigDir = Join-Path $Prefix "config"
$TrustDir = Join-Path $Prefix "trust"
$Config = Join-Path $ConfigDir "service.json"
$Keys = Join-Path $TrustDir "core-license-keys.json"
$ReleasePublicKey = Join-Path $TrustDir "axyron-release-ed25519.pub"

New-Item -ItemType Directory -Force -Path $ConfigDir, $TrustDir | Out-Null
python -m venv $Venv
$UvInstallDir = Join-Path $Venv "Scripts"
$env:UV_INSTALL_DIR = $UvInstallDir
$env:UV_NO_MODIFY_PATH = "1"
$env:UV_PROJECT_ENVIRONMENT = $Venv
Invoke-Expression (Invoke-RestMethod https://astral.sh/uv/0.13.6/install.ps1)
$Uv = Join-Path $UvInstallDir "uv.exe"
if (-not (Test-Path $Uv)) { throw "uv installer did not create the expected executable: $Uv" }
& $Uv --version
if ($LASTEXITCODE -ne 0) { throw "uv version check failed." }
& $Uv lock --project $RepoRoot
if ($LASTEXITCODE -ne 0) { throw "uv could not resolve and write the project lockfile." }
& $Uv sync --project $RepoRoot --python (Join-Path $Venv "Scripts\python.exe") --no-dev --no-editable
if ($LASTEXITCODE -ne 0) { throw "uv dependency installation failed." }

# Optional first-client bootstrap from an independently authenticated source.
if ($env:AXYRON_CORE_LICENSE_KEYRING_SOURCE) {
    $Python = Join-Path $Venv "Scripts\python.exe"
    & $Python (Join-Path $RepoRoot "scripts\install\provision_license_keyring.py") --source $env:AXYRON_CORE_LICENSE_KEYRING_SOURCE --destination $Keys
    if ($LASTEXITCODE -ne 0) { throw "Trusted CORE license keyring provisioning failed." }
}


# AXYRON Platform supplies only the release-verification PUBLIC key.
# The private signing key must never be sent to or stored on this client.
if ($env:AXYRON_RELEASE_PUBLIC_KEY_PEM) {
    $Python = Join-Path $Venv "Scripts\\python.exe"
    & $Python (Join-Path $RepoRoot "scripts\\install\\provision_release_public_key.py") $ReleasePublicKey
    if ($LASTEXITCODE -ne 0) { throw "AXYRON Platform release public-key provisioning failed." }
} else {
    Write-Warning "Platform release public key not supplied; signed update verification remains unavailable."
}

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
