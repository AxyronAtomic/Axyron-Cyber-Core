[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$StagedVenv,
    [Parameter(Mandatory = $true)][string]$ServiceConfigTemplate,
    [Parameter(Mandatory = $true)][string]$IntegrityManifest,
    [Parameter(Mandatory = $true)][string]$IntegrityPublicKey,
    [Parameter(Mandatory = $true)][string]$LicenseKeyring,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$OutputPayload
)
$ErrorActionPreference = "Stop"

function Assert-NoReparsePath([string]$Path, [string]$Description) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    $cursor = $root
    $parts = $full.Substring($root.Length).Split([char[]]@('\', '/'), [StringSplitOptions]::RemoveEmptyEntries)
    foreach ($part in $parts) {
        $cursor = Join-Path $cursor $part
        $item = Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "$Description path contains a symlink/junction/reparse point: $cursor"
        }
    }
    return $full
}
function Resolve-PlainDirectory([string]$Path, [string]$Description) {
    $resolved = Assert-NoReparsePath $Path $Description
    $item = Get-Item -LiteralPath $resolved -Force
    if (-not $item.PSIsContainer) { throw "$Description must be a directory." }
    return $resolved
}
function Resolve-PlainFile([string]$Path, [string]$Description) {
    $resolved = Assert-NoReparsePath $Path $Description
    $item = Get-Item -LiteralPath $resolved -Force
    if ($item.PSIsContainer) { throw "$Description must be a regular file." }
    return $resolved
}
function Assert-NoReparseTree([string]$Root) {
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($current)) {
            $item = Get-Item -LiteralPath $entry -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Payload source contains a symlink/junction/reparse point: $entry"
            }
            if ($item.PSIsContainer) { $pending.Push($entry) }
        }
    }
}
function Copy-PlainTree([string]$Source, [string]$Destination) {
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($Source)) {
        $item = Get-Item -LiteralPath $entry -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Payload source changed and now contains a reparse point: $entry"
        }
        $target = Join-Path $Destination $item.Name
        if ($item.PSIsContainer) {
            Copy-PlainTree $entry $target
        } else {
            [IO.File]::Copy($entry, $target, $false)
        }
    }
}
if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw "Version must be major.minor.build for Windows Installer."
}
$VenvSource = Resolve-PlainDirectory $StagedVenv "Staged virtual environment"
$ConfigSource = Resolve-PlainFile $ServiceConfigTemplate "Service configuration template"
$ManifestSource = Resolve-PlainFile $IntegrityManifest "Signed Integrity Guardian manifest"
$IntegrityKeySource = Resolve-PlainFile $IntegrityPublicKey "Integrity Guardian public key"
$LicenseKeySource = Resolve-PlainFile $LicenseKeyring "CORE public license keyring"
Assert-NoReparseTree $VenvSource

$PythonSource = Join-Path $VenvSource "Scripts\python.exe"
$SitePackagesSource = Join-Path $VenvSource "Lib\site-packages"
if (-not (Test-Path -LiteralPath $PythonSource -PathType Leaf)) {
    throw "Staged venv does not contain Scripts\python.exe."
}
foreach ($package in @("core", "security", "integrations")) {
    if (-not (Test-Path -LiteralPath (Join-Path $SitePackagesSource $package) -PathType Container)) {
        throw "Staged site-packages is missing Guardian-covered package: $package"
    }
}
$ManifestData = Get-Content -Raw -LiteralPath $ManifestSource | ConvertFrom-Json -ErrorAction Stop
if ($ManifestData.version -ne $Version -or
    -not $ManifestData.signature -or
    $null -eq $ManifestData.files -or
    @($ManifestData.files).Count -eq 0) {
    throw "Integrity manifest version/signature/file inventory does not match this release."
}
$PublicKeyBytes = [IO.File]::ReadAllBytes($IntegrityKeySource)
if ($PublicKeyBytes.Length -lt 32 -or $PublicKeyBytes.Length -gt 4096) {
    throw "Integrity Guardian public key size is invalid."
}
$LicenseKeyBytes = [IO.File]::ReadAllBytes($LicenseKeySource)
if ($LicenseKeyBytes.Length -lt 2 -or $LicenseKeyBytes.Length -gt 1048576) {
    throw "CORE license keyring size is invalid."
}
$ConfigData = Get-Content -Raw -LiteralPath $ConfigSource | ConvertFrom-Json -ErrorAction Stop
if ($null -eq $ConfigData -or $ConfigData -is [array] -or $ConfigData -is [string]) {
    throw "Service config template must be a JSON object."
}
$AllowedConfigKeys = @(
    "state_db", "identity_db", "audit_db", "capability_db", "tool_permission_db",
    "assessment_outbox_alert_path", "host", "port", "catalog", "license_required",
    "license_public_keys_path", "integrity_manifest_path", "integrity_public_key_path",
    "integrity_installation_root"
)
foreach ($property in $ConfigData.PSObject.Properties) {
    if ($property.Name -notin $AllowedConfigKeys) {
        throw "Service config template contains unsupported or secret-bearing key: $($property.Name)"
    }
}
$VerifyCode = @'
import sys
from pathlib import Path
from core.integrity.guardian import IntegrityManifest, verify_integrity
manifest_path, public_key_path, site_packages, expected_version = sys.argv[1:]
manifest = IntegrityManifest.read(manifest_path)
if manifest.version != expected_version:
    raise SystemExit("manifest version mismatch")
report = verify_integrity(
    manifest,
    installation_root=site_packages,
    trusted_public_key=Path(public_key_path).read_bytes(),
)
if not report.clean:
    raise SystemExit("manifest signature or staged package hashes failed verification")
'@
$Python = Join-Path $VenvSource "Scripts\python.exe"
& $Python -c $VerifyCode $ManifestSource $IntegrityKeySource $SitePackagesSource $Version
if ($LASTEXITCODE -ne 0) {
    throw "Integrity Guardian could not authenticate the manifest against the exact staged site-packages tree."
}
$ProgramData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$InstallRoot = Join-Path $ProgramData "Axyron-Core"
$ExpectedRoot = Join-Path $InstallRoot "venv\Lib\site-packages"
# The service resolves every default database beneath AXYRON_CORE_STATE_DIR.
# Do not allow a release template to redirect writable state outside the MSI state ACL.
foreach ($pathKey in @("state_db", "identity_db", "audit_db", "capability_db", "tool_permission_db", "assessment_outbox_alert_path")) {
    $ConfigData.PSObject.Properties.Remove($pathKey)
}
$ConfigData | Add-Member -NotePropertyName host -NotePropertyValue "127.0.0.1" -Force
if (-not $ConfigData.PSObject.Properties["port"]) {
    $ConfigData | Add-Member -NotePropertyName port -NotePropertyValue 8765
}
if (-not $ConfigData.PSObject.Properties["catalog"]) {
    $ConfigData | Add-Member -NotePropertyName catalog -NotePropertyValue $false
}
$ConfigData | Add-Member -NotePropertyName license_required -NotePropertyValue $true -Force
$ConfigData | Add-Member -NotePropertyName license_public_keys_path -NotePropertyValue (Join-Path $InstallRoot "trust\core-license-keys.json") -Force
$ConfigData | Add-Member -NotePropertyName integrity_manifest_path -NotePropertyValue (Join-Path $InstallRoot "share\axyron-core\integrity-manifest.json") -Force
$ConfigData | Add-Member -NotePropertyName integrity_public_key_path -NotePropertyValue (Join-Path $InstallRoot "trust\integrity-public.pem") -Force
$ConfigData | Add-Member -NotePropertyName integrity_installation_root -NotePropertyValue $ExpectedRoot -Force

$Output = [IO.Path]::GetFullPath($OutputPayload)
if (Test-Path -LiteralPath $Output) {
    throw "Output payload already exists; refusing to merge or overwrite: $Output"
}
$Parent = Split-Path -Parent $Output
New-Item -ItemType Directory -Force -Path $Parent | Out-Null
$Temp = Join-Path $Parent (".axyron-payload-" + [Guid]::NewGuid().ToString("N"))
try {
    New-Item -ItemType Directory -Path $Temp | Out-Null
    Copy-PlainTree $VenvSource (Join-Path $Temp "venv")
    foreach ($directory in @("config", "share\axyron-core", "trust", "state")) {
        New-Item -ItemType Directory -Force -Path (Join-Path $Temp $directory) | Out-Null
    }
    $Utf8 = New-Object System.Text.UTF8Encoding($false)
    $ConfigJson = ConvertTo-Json -InputObject $ConfigData -Depth 20
    [IO.File]::WriteAllText((Join-Path $Temp "config\service.json"), $ConfigJson + [Environment]::NewLine, $Utf8)
    [IO.File]::Copy($ManifestSource, (Join-Path $Temp "share\axyron-core\integrity-manifest.json"), $false)
    [IO.File]::Copy($IntegrityKeySource, (Join-Path $Temp "trust\integrity-public.pem"), $false)
    [IO.File]::Copy($LicenseKeySource, (Join-Path $Temp "trust\core-license-keys.json"), $false)
    $ManifestHash = (Get-FileHash -LiteralPath (Join-Path $Temp "share\axyron-core\integrity-manifest.json") -Algorithm SHA256).Hash.ToLowerInvariant()
    $IntegrityKeyHash = (Get-FileHash -LiteralPath (Join-Path $Temp "trust\integrity-public.pem") -Algorithm SHA256).Hash.ToLowerInvariant()
    $LicenseKeyHash = (Get-FileHash -LiteralPath (Join-Path $Temp "trust\core-license-keys.json") -Algorithm SHA256).Hash.ToLowerInvariant()
    $PayloadRecord = [ordered]@{
        schema = 1
        version = $Version
        architecture = "x64"
        manifest_sha256 = $ManifestHash
        integrity_public_key_sha256 = $IntegrityKeyHash
        license_keyring_sha256 = $LicenseKeyHash
    }
    $PayloadRecordJson = ConvertTo-Json -InputObject $PayloadRecord -Depth 4
    [IO.File]::WriteAllText((Join-Path $Temp "release-payload.json"), $PayloadRecordJson + [Environment]::NewLine, $Utf8)
    if (-not (Test-Path -LiteralPath (Join-Path $Temp "venv\Lib\site-packages\core\service\windows_service.py") -PathType Leaf)) {
        throw "Payload does not include the native Windows SCM host module."
    }
    [IO.Directory]::Move($Temp, $Output)
} catch {
    if (Test-Path -LiteralPath $Temp) { Remove-Item -LiteralPath $Temp -Recurse -Force }
    throw
}
Write-Output "Prepared protected Windows payload for $Version at $Output"
Write-Output "No private signing keys, customer license state, or mutable runtime databases were copied."
