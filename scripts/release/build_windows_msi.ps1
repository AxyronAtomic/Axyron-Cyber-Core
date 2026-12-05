[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$PayloadRoot,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$OutputDirectory = (Join-Path $PSScriptRoot "..\..\dist\windows"),
    [string]$Wix = "wix.exe",
    [string]$SignTool = "signtool.exe",
    [string]$TimestampUrl = "http://timestamp.digicert.com"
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
            throw "$Description path contains a reparse point: $cursor"
        }
    }
    return $full
}
function Require-File([string]$Path, [string]$Description) {
    $full = Assert-NoReparsePath $Path $Description
    $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
    if ($item.PSIsContainer) { throw "$Description must be a regular file: $full" }
}
function Assert-NoReparseTree([string]$Root) {
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $current = $pending.Pop()
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($current)) {
            $item = Get-Item -LiteralPath $entry -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "MSI payload contains a symlink/junction/reparse point: $entry"
            }
            if ($item.PSIsContainer) { $pending.Push($entry) }
        }
    }
}

if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw "MSI version must contain exactly three numeric Windows Installer fields: major.minor.build."
}
$parts = $Version.Split('.')
if ([int]$parts[0] -gt 255 -or [int]$parts[1] -gt 255 -or [int]$parts[2] -gt 65535) {
    throw "MSI version exceeds Windows Installer version-field limits."
}
if (-not $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT) {
    throw "AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT is required; unsigned production MSI output is forbidden."
}

$Payload = Assert-NoReparsePath $PayloadRoot "Payload root"
if (-not (Get-Item -LiteralPath $Payload -Force).PSIsContainer) { throw "Payload root must be a directory." }
Assert-NoReparseTree $Payload
$Python = Join-Path $Payload "venv\Scripts\python.exe"
$ManagedPython = Join-Path $Payload "python"
$VenvConfig = Join-Path $Payload "venv\pyvenv.cfg"
$Config = Join-Path $Payload "config\service.json"
$Manifest = Join-Path $Payload "share\axyron-core\integrity-manifest.json"
$IntegrityKey = Join-Path $Payload "trust\integrity-public.pem"
$LicenseKeyring = Join-Path $Payload "trust\core-license-keys.json"
$PayloadRecordPath = Join-Path $Payload "release-payload.json"
Require-File $PayloadRecordPath "Release payload provenance record"
Require-File $Python "Managed Python service host"
Require-File $VenvConfig "Managed Python venv configuration"
if (-not (Test-Path -LiteralPath $ManagedPython -PathType Container)) {
    throw "MSI payload is missing its bundled managed CPython runtime directory."
}
$ManagedPython = Assert-NoReparsePath $ManagedPython "Bundled managed CPython runtime"
Assert-NoReparsePath $VenvConfig "Managed Python venv configuration" | Out-Null
Require-File $Config "Service configuration"
Require-File $Manifest "Signed Integrity Guardian manifest"
Require-File $IntegrityKey "Integrity Guardian public key"
Require-File $LicenseKeyring "Trusted CORE license keyring"

$PayloadRecord = Get-Content -Raw -LiteralPath $PayloadRecordPath | ConvertFrom-Json -ErrorAction Stop
if ($PayloadRecord.schema -ne 1 -or $PayloadRecord.version -ne $Version -or $PayloadRecord.architecture -ne "x64") {
    throw "Release payload provenance record does not match this MSI version/architecture."
}
foreach ($check in @(
    @{ Path = $Manifest; Field = "manifest_sha256" },
    @{ Path = $IntegrityKey; Field = "integrity_public_key_sha256" },
    @{ Path = $LicenseKeyring; Field = "license_keyring_sha256" }
)) {
    $actual = (Get-FileHash -LiteralPath $check.Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $PayloadRecord.($check.Field)) {
        throw "Payload artifact hash differs from the release payload record: $($check.Field)"
    }
}

$ConfigData = Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json -ErrorAction Stop
$AllowedConfigKeys = @(
    "host", "port", "catalog", "license_required", "license_public_keys_path",
    "integrity_manifest_path", "integrity_public_key_path", "integrity_installation_root"
)
foreach ($property in $ConfigData.PSObject.Properties) {
    if ($property.Name -notin $AllowedConfigKeys) {
        throw "MSI service config contains an unsupported or secret-bearing key: $($property.Name)"
    }
}
if ($ConfigData.host -ne "127.0.0.1" -or
    ($ConfigData.port -isnot [int] -and $ConfigData.port -isnot [long]) -or
    $ConfigData.port -lt 1 -or $ConfigData.port -gt 65535 -or
    ($ConfigData.catalog -isnot [bool]) -or
    ($ConfigData.license_required -isnot [bool]) -or
    -not $ConfigData.license_required -or
    -not $ConfigData.license_public_keys_path -or
    -not $ConfigData.integrity_manifest_path -or
    -not $ConfigData.integrity_public_key_path -or
    -not $ConfigData.integrity_installation_root) {
    throw "Payload service.json must require a license and configure all Integrity Guardian paths."
}
$CommonAppData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
$ExpectedPrefix = Join-Path $CommonAppData "Axyron-Core"
$ExpectedRoot = Join-Path $ExpectedPrefix "venv\Lib\site-packages"
$ExpectedManagedPython = Join-Path $ExpectedPrefix "python"
$VenvConfigText = [IO.File]::ReadAllText($VenvConfig)
$HomeMatch = [regex]::Match($VenvConfigText, '(?m)^home\s*=\s*(.+)$ExpectedManifest = Join-Path $ExpectedPrefix "share\axyron-core\integrity-manifest.json"
$ExpectedIntegrityKey = Join-Path $ExpectedPrefix "trust\integrity-public.pem"
$ExpectedLicenseKeyring = Join-Path $ExpectedPrefix "trust\core-license-keys.json"
if ([IO.Path]::GetFullPath($ConfigData.integrity_installation_root) -ne [IO.Path]::GetFullPath($ExpectedRoot) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_manifest_path) -ne [IO.Path]::GetFullPath($ExpectedManifest) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_public_key_path) -ne [IO.Path]::GetFullPath($ExpectedIntegrityKey) -or
    [IO.Path]::GetFullPath($ConfigData.license_public_keys_path) -ne [IO.Path]::GetFullPath($ExpectedLicenseKeyring)) {
    throw "Payload config paths must resolve to the fixed per-machine MSI installation layout."
}
$SitePackages = Join-Path $Payload "venv\Lib\site-packages"
foreach ($Package in @("core", "security", "integrations")) {
    if (-not (Test-Path -LiteralPath (Join-Path $SitePackages $Package) -PathType Container)) {
        throw "Payload is missing application package covered by Integrity Guardian: $Package"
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
    raise SystemExit("manifest signature or payload file hashes failed verification")
'@
& $Python -c $VerifyCode $Manifest $IntegrityKey $SitePackages $Version
if ($LASTEXITCODE -ne 0) {
    throw "Integrity Guardian rejected the payload before MSI compilation."
}
$WixExe = (Get-Command $Wix -ErrorAction Stop).Source
$SignToolExe = (Get-Command $SignTool -ErrorAction Stop).Source
$Wxs = Join-Path $PSScriptRoot "windows-product.wxs"
Require-File $Wxs "WiX product definition"
$Output = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$Msi = Join-Path $Output "axyron-core-$Version-x64.msi"
if (Test-Path -LiteralPath $Msi) { Remove-Item -LiteralPath $Msi -Force }

& $WixExe build $Wxs -ext WixToolset.Util.wixext -arch x64 "-dPayloadDir=$Payload" "-dProductVersion=$Version" -o $Msi
if ($LASTEXITCODE -ne 0) { throw "WiX MSI compilation failed." }
Require-File $Msi "Unsigned MSI output"

& $SignToolExe sign /fd SHA256 /td SHA256 /tr $TimestampUrl /sha1 $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT /s My /sm $Msi
if ($LASTEXITCODE -ne 0) { throw "Authenticode signing of the MSI failed." }
& $SignToolExe verify /pa /all /v $Msi
if ($LASTEXITCODE -ne 0) { throw "Authenticode verification of the MSI failed." }
$Signature = Get-AuthenticodeSignature -LiteralPath $Msi
$ExpectedThumbprint = ($env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT -replace '\s', '').ToUpperInvariant()
if ($Signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
    -not $Signature.SignerCertificate -or
    $Signature.SignerCertificate.Thumbprint.ToUpperInvariant() -ne $ExpectedThumbprint) {
    throw "The MSI Authenticode signature is invalid or does not match the configured publisher certificate."
}

Write-Output "Built and Authenticode-verified Windows MSI: $Msi"
Write-Output "The release pipeline must still generate SHA256SUMS and a detached Cosign signature for this exact MSI."
)
if (-not $HomeMatch.Success) {
    throw "MSI venv configuration has no managed base Python home."
}
$ConfiguredBaseHome = [IO.Path]::GetFullPath($HomeMatch.Groups[1].Value.Trim())
$ExpectedManagedPrefix = [IO.Path]::GetFullPath($ExpectedManagedPython).TrimEnd([char]92, [char]47) + [IO.Path]::DirectorySeparatorChar
if (-not $ConfiguredBaseHome.StartsWith($ExpectedManagedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "MSI venv still references a Python runtime outside the fixed installation root."
}
$RelativeBaseHome = [IO.Path]::GetRelativePath($ExpectedManagedPython, $ConfiguredBaseHome)
if ([IO.Path]::IsPathRooted($RelativeBaseHome) -or $RelativeBaseHome -eq ".." -or
    $RelativeBaseHome.StartsWith(".." + [IO.Path]::DirectorySeparatorChar)) {
    throw "MSI venv base Python home escapes the bundled runtime directory."
}
$PayloadBaseHome = Join-Path $ManagedPython $RelativeBaseHome
if (-not (Test-Path -LiteralPath $PayloadBaseHome -PathType Container)) {
    throw "MSI payload does not contain the Python runtime referenced by pyvenv.cfg."
}
$PayloadBaseExecutable = Join-Path $PayloadBaseHome "python.exe"
if (-not (Test-Path -LiteralPath $PayloadBaseExecutable -PathType Leaf)) {
    $PayloadBaseExecutable = Join-Path $PayloadBaseHome "python3.12.exe"
}
if (-not (Test-Path -LiteralPath $PayloadBaseExecutable -PathType Leaf)) {
    throw "MSI payload base Python executable is missing."
}
$ExpectedManifest = Join-Path $ExpectedPrefix "share\axyron-core\integrity-manifest.json"
$ExpectedIntegrityKey = Join-Path $ExpectedPrefix "trust\integrity-public.pem"
$ExpectedLicenseKeyring = Join-Path $ExpectedPrefix "trust\core-license-keys.json"
if ([IO.Path]::GetFullPath($ConfigData.integrity_installation_root) -ne [IO.Path]::GetFullPath($ExpectedRoot) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_manifest_path) -ne [IO.Path]::GetFullPath($ExpectedManifest) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_public_key_path) -ne [IO.Path]::GetFullPath($ExpectedIntegrityKey) -or
    [IO.Path]::GetFullPath($ConfigData.license_public_keys_path) -ne [IO.Path]::GetFullPath($ExpectedLicenseKeyring)) {
    throw "Payload config paths must resolve to the fixed per-machine MSI installation layout."
}
$SitePackages = Join-Path $Payload "venv\Lib\site-packages"
foreach ($Package in @("core", "security", "integrations")) {
    if (-not (Test-Path -LiteralPath (Join-Path $SitePackages $Package) -PathType Container)) {
        throw "Payload is missing application package covered by Integrity Guardian: $Package"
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
    raise SystemExit("manifest signature or payload file hashes failed verification")
'@
& $Python -c $VerifyCode $Manifest $IntegrityKey $SitePackages $Version
if ($LASTEXITCODE -ne 0) {
    throw "Integrity Guardian rejected the payload before MSI compilation."
}
$WixExe = (Get-Command $Wix -ErrorAction Stop).Source
$SignToolExe = (Get-Command $SignTool -ErrorAction Stop).Source
$Wxs = Join-Path $PSScriptRoot "windows-product.wxs"
Require-File $Wxs "WiX product definition"
$Output = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$Msi = Join-Path $Output "axyron-core-$Version-x64.msi"
if (Test-Path -LiteralPath $Msi) { Remove-Item -LiteralPath $Msi -Force }

& $WixExe build $Wxs -ext WixToolset.Util.wixext -arch x64 "-dPayloadDir=$Payload" "-dProductVersion=$Version" -o $Msi
if ($LASTEXITCODE -ne 0) { throw "WiX MSI compilation failed." }
Require-File $Msi "Unsigned MSI output"

& $SignToolExe sign /fd SHA256 /td SHA256 /tr $TimestampUrl /sha1 $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT /s My /sm $Msi
if ($LASTEXITCODE -ne 0) { throw "Authenticode signing of the MSI failed." }
& $SignToolExe verify /pa /all /v $Msi
if ($LASTEXITCODE -ne 0) { throw "Authenticode verification of the MSI failed." }
$Signature = Get-AuthenticodeSignature -LiteralPath $Msi
$ExpectedThumbprint = ($env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT -replace '\s', '').ToUpperInvariant()
if ($Signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
    -not $Signature.SignerCertificate -or
    $Signature.SignerCertificate.Thumbprint.ToUpperInvariant() -ne $ExpectedThumbprint) {
    throw "The MSI Authenticode signature is invalid or does not match the configured publisher certificate."
}

Write-Output "Built and Authenticode-verified Windows MSI: $Msi"
Write-Output "The release pipeline must still generate SHA256SUMS and a detached Cosign signature for this exact MSI."
