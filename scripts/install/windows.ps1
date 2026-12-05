$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $RepoRoot

$Lockfile = Join-Path $RepoRoot "uv.lock"
if (-not (Test-Path -LiteralPath $Lockfile -PathType Leaf)) {
    throw "A reviewed, committed uv.lock is required; refusing dynamic dependency resolution."
}
$LockItem = Get-Item -LiteralPath $Lockfile -Force
if (($LockItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Refusing a reparse-point uv.lock: $Lockfile"
}
$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "$env:ProgramData\Axyron-Core" }
$Prefix = [IO.Path]::GetFullPath($Prefix).TrimEnd('\')
$ProgramDataRoot = [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
$AllowedPrefix = $ProgramDataRoot + '\'
if (-not $Prefix.StartsWith($AllowedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Windows installation prefix must be below ProgramData: $ProgramDataRoot"
}
$RelativePrefix = $Prefix.Substring($AllowedPrefix.Length)
$PrefixComponents = @($RelativePrefix -split '[\\/]')
if ($PrefixComponents.Count -eq 0 -or $PrefixComponents -contains '' -or $PrefixComponents -contains '.' -or $PrefixComponents -contains '..') {
    throw "Windows installation prefix contains an unsafe path component: $Prefix"
}
$Cursor = $ProgramDataRoot
foreach ($Component in $PrefixComponents) {
    $Cursor = Join-Path $Cursor $Component
    if (Test-Path -LiteralPath $Cursor) {
        $Existing = Get-Item -LiteralPath $Cursor -Force
        if (-not $Existing.PSIsContainer -or ($Existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Windows installation prefix contains a non-directory or reparse point: $Cursor"
        }
    }
}
$Venv = Join-Path $Prefix "venv"
$UvInstallDir = Join-Path $Prefix "bin"
$PythonInstallDir = Join-Path $Prefix "python"
$ConfigDir = Join-Path $Prefix "config"
$StateDir = Join-Path $Prefix "state"
$TrustDir = Join-Path $Prefix "trust"
$Config = Join-Path $ConfigDir "service.json"
$Keys = Join-Path $TrustDir "core-license-keys.json"
$ReleasePublicKey = Join-Path $TrustDir "axyron-release-ed25519.pub"
$IntegrityManifestSource = Join-Path $RepoRoot "release\windows\integrity-manifest.json"
$IntegrityManifest = Join-Path $Prefix "share\axyron-core\integrity-manifest.json"
$IntegrityPublicKey = Join-Path $TrustDir "integrity-public.pem"

New-Item -ItemType Directory -Force -Path $ConfigDir, $TrustDir, $UvInstallDir, $PythonInstallDir, $StateDir | Out-Null
# uv is a verified standalone binary; provision pinned CPython locally so no
# system Python installation is required on the target machine.
$env:UV_INSTALL_DIR = $UvInstallDir
$env:UV_PYTHON_INSTALL_DIR = $PythonInstallDir
$env:UV_NO_MODIFY_PATH = "1"
$env:UV_PROJECT_ENVIRONMENT = $Venv
$UvBootstrap = Join-Path (Join-Path $RepoRoot "scripts") (Join-Path "install" "install_uv_verified.ps1")
& $UvBootstrap
if ($LASTEXITCODE -ne 0) { throw "Verified uv bootstrap failed." }
$Uv = Join-Path $UvInstallDir "uv.exe"
if (-not (Test-Path $Uv)) { throw "uv installer did not create the expected executable: $Uv" }
& $Uv --version
if ($LASTEXITCODE -ne 0) { throw "uv version check failed." }
& $Uv python install 3.12.16 --managed-python
if ($LASTEXITCODE -ne 0) { throw "Managed CPython 3.12.16 installation failed." }
& $Uv venv --python 3.12.16 --managed-python $Venv
if ($LASTEXITCODE -ne 0) { throw "Managed CPython virtual environment creation failed." }
& $Uv sync --locked --project $RepoRoot --python (Join-Path $Venv "Scripts\python.exe") --no-dev --no-editable
if ($LASTEXITCODE -ne 0) { throw "uv dependency installation failed." }

# Optional first-client bootstrap from an independently authenticated source.
if ($env:AXYRON_CORE_LICENSE_KEYRING_SOURCE) {
    $Python = Join-Path $Venv "Scripts\python.exe"
    & $Python (Join-Path $RepoRoot "scripts\install\provision_license_keyring.py") --source $env:AXYRON_CORE_LICENSE_KEYRING_SOURCE --destination $Keys
    if ($LASTEXITCODE -ne 0) { throw "Trusted CORE license keyring provisioning failed." }
}


# Fetch and pin only the release-verification PUBLIC key from AXYRON Platform.
# Installation stops if Platform cannot provide the authenticated trust anchor.
$Python = Join-Path (Join-Path $Venv "Scripts") "python.exe"
$ReleaseKeyProvisioner = Join-Path (Join-Path $RepoRoot "scripts") "install\provision_release_public_key.py"
& $Python $ReleaseKeyProvisioner $ReleasePublicKey
if ($LASTEXITCODE -ne 0) { throw "AXYRON Platform release public-key provisioning failed." }

# Integrity is enabled only when the release manifest is paired with a
# separately authenticated public key delivered by the release operator.
$IntegrityEnabled = Test-Path -LiteralPath $IntegrityManifestSource
$IntegrityKeySource = $env:AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE
if ($IntegrityEnabled -and -not $IntegrityKeySource) {
    throw "Signed Windows integrity manifest exists but AXYRON_CORE_INTEGRITY_PUBLIC_KEY_SOURCE was not supplied through the authenticated release channel."
}
if (-not $IntegrityEnabled -and $IntegrityKeySource) {
    throw "Integrity public key was supplied without its matching signed release manifest."
}
if ($IntegrityEnabled) {
    $IntegrityManifestProvisioner = Join-Path $RepoRoot "scripts\install\provision_integrity_manifest.py"
    & $Python $IntegrityManifestProvisioner $IntegrityManifestSource $IntegrityManifest
    if ($LASTEXITCODE -ne 0) { throw "Signed Integrity Guardian manifest staging failed." }
    $IntegrityProvisioner = Join-Path $RepoRoot "scripts\install\provision_integrity_public_key.py"
    & $Python $IntegrityProvisioner $IntegrityKeySource $IntegrityPublicKey
    if ($LASTEXITCODE -ne 0) { throw "Independent Integrity Guardian trust-anchor provisioning failed." }
    $SitePackages = Join-Path $Venv "Lib\site-packages"
    foreach ($RequiredPackage in @("core", "security", "integrations")) {
        if (-not (Test-Path -LiteralPath (Join-Path $SitePackages $RequiredPackage) -PathType Container)) {
            throw "Installed package tree is missing required integrity path: $RequiredPackage"
        }
    }
}

# Reject reparse points and non-regular existing config before reading it.
if (Test-Path -LiteralPath $Config) {
    $ConfigItem = Get-Item -LiteralPath $Config -Force
    if (($ConfigItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $ConfigItem.PSIsContainer) {
        throw "Refusing a reparse point or non-file service config: $Config"
    }
    try {
        $ConfigData = Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Existing CORE service config is invalid JSON: $($_.Exception.Message)"
    }
    if ($null -eq $ConfigData -or $ConfigData -is [string] -or $ConfigData -is [array] -or $ConfigData -is [ValueType]) {
        throw "Existing CORE service config must be a JSON object."
    }
} else {
    $ConfigData = [pscustomobject]@{ host = "127.0.0.1"; port = 8765 }
}
$ConfigData | Add-Member -NotePropertyName license_required -NotePropertyValue $true -Force
$ConfigData | Add-Member -NotePropertyName license_public_keys_path -NotePropertyValue $Keys -Force
if ($IntegrityEnabled) {
    $ConfigData | Add-Member -NotePropertyName integrity_manifest_path -NotePropertyValue $IntegrityManifest -Force
    $ConfigData | Add-Member -NotePropertyName integrity_public_key_path -NotePropertyValue $IntegrityPublicKey -Force
    $ConfigData | Add-Member -NotePropertyName integrity_installation_root -NotePropertyValue $SitePackages -Force
}
# Write UTF-8 without BOM to a unique same-directory file, flush it, then replace.
$ConfigJson = ConvertTo-Json -InputObject $ConfigData -Depth 10
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$ConfigTemp = Join-Path $ConfigDir (".service.json-" + [Guid]::NewGuid().ToString("N") + ".tmp")
try {
    $Bytes = $Utf8NoBom.GetBytes($ConfigJson + [Environment]::NewLine)
    $Stream = New-Object System.IO.FileStream($ConfigTemp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
        $Stream.Write($Bytes, 0, $Bytes.Length)
        $Stream.Flush($true)
    } finally {
        $Stream.Dispose()
    }
    if (Test-Path -LiteralPath $Config) {
        [System.IO.File]::Replace($ConfigTemp, $Config, $null)
    } else {
        [System.IO.File]::Move($ConfigTemp, $Config)
    }
} finally {
    if (Test-Path -LiteralPath $ConfigTemp) {
        Remove-Item -LiteralPath $ConfigTemp -Force
    }
}

# Restrict configuration and trust anchors to this Windows account and SYSTEM.
$Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
& icacls $Prefix /inheritance:r /grant:r "${Identity}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not secure CORE installation directory ACLs." }
& icacls $StateDir /grant:r "${Identity}:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Could not secure CORE shared state directory ACLs." }
$env:AXYRON_CORE_STATE_DIR = $StateDir
[Environment]::SetEnvironmentVariable("AXYRON_CORE_STATE_DIR", $StateDir, "Machine")

# Register a real SCM-managed service host. It remains Manual until the
# operator provisions/activates a valid license; it never starts an unlicensed core.
$ServiceHost = Join-Path (Join-Path $Venv "Scripts") "python.exe"
if (-not (Test-Path -LiteralPath $ServiceHost)) { throw "Managed Python executable is missing: $ServiceHost" }
$ServiceCommand = '"' + $ServiceHost + '" -m core.service.windows_service --config "' + $Config + '"'
$ExistingService = & sc.exe query AxyronCore 2>$null
if ($LASTEXITCODE -eq 0) {
    throw "AxyronCore service already exists; refusing to overwrite its SCM configuration."
}
& sc.exe create AxyronCore binPath= $ServiceCommand obj= "NT AUTHORITY\LocalService" start= demand DisplayName= "AXYRON Cyber Core"
if ($LASTEXITCODE -ne 0) { throw "Could not register the AxyronCore Windows service." }
& sc.exe description AxyronCore "AXYRON local cybersecurity core service"
if ($LASTEXITCODE -ne 0) { throw "Could not set the AxyronCore service description." }
& sc.exe failure AxyronCore reset= 86400 actions= restart/5000/restart/15000
if ($LASTEXITCODE -ne 0) { throw "Could not configure AxyronCore service recovery actions." }
& sc.exe failureflag AxyronCore 1
if ($LASTEXITCODE -ne 0) { throw "Could not enable AxyronCore service failure actions." }

Write-Output "CORE installed. Production service config: $Config"
Write-Output "Provision the trusted ATOMIC public key at $Keys, then activate this installation:"
Write-Output "  $Venv\Scripts\axyron-core.exe core-activate --license-public-keys `"$Keys`""
Write-Output "After activation, start the protected local service:"
Write-Output "  sc.exe start AxyronCore"
