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

function Require-File([string]$Path, [string]$Description) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is missing: $Path"
    }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Description must not be a reparse point: $Path"
    }
}

if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)
$parts = $Version.Split('.')
if ([int]$parts[0] -gt 255 -or [int]$parts[1] -gt 255 -or [int]$parts[2] -gt 65535) {
    throw "MSI version exceeds Windows Installer version-field limits."
}
if (-not $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT) {
    throw "AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT is required; unsigned production MSI output is forbidden."
}

$Payload = (Resolve-Path -LiteralPath $PayloadRoot).Path
$Python = Join-Path $Payload "venv\Scripts\python.exe"
$Config = Join-Path $Payload "config\service.json"
$Manifest = Join-Path $Payload "share\axyron-core\integrity-manifest.json"
$IntegrityKey = Join-Path $Payload "trust\integrity-public.pem"
$LicenseKeyring = Join-Path $Payload "trust\core-license-keys.json"
Require-File $Python "Managed Python service host"
Require-File $Config "Service configuration"
Require-File $Manifest "Signed Integrity Guardian manifest"
Require-File $IntegrityKey "Independently authenticated Integrity Guardian public key"
Require-File $LicenseKeyring "Trusted CORE license keyring"

$ConfigData = Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json -ErrorAction Stop
if (-not $ConfigData.license_required -or
    -not $ConfigData.license_public_keys_path -or
    -not $ConfigData.integrity_manifest_path -or
    -not $ConfigData.integrity_public_key_path -or
    -not $ConfigData.integrity_installation_root) {
    throw "Payload service.json must require a license and configure all Integrity Guardian paths."
}
$ExpectedPrefix = Join-Path $env:ProgramData "Axyron-Core"
$ExpectedRoot = Join-Path $ExpectedPrefix "venv\Lib\site-packages"
$ExpectedManifest = Join-Path $ExpectedPrefix "share\axyron-core\integrity-manifest.json"
$ExpectedIntegrityKey = Join-Path $ExpectedPrefix "trust\integrity-public.pem"
$ExpectedLicenseKeyring = Join-Path $ExpectedPrefix "trust\core-license-keys.json"
if ([IO.Path]::GetFullPath($ConfigData.integrity_installation_root) -ne [IO.Path]::GetFullPath($ExpectedRoot) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_manifest_path) -ne [IO.Path]::GetFullPath($ExpectedManifest) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_public_key_path) -ne [IO.Path]::GetFullPath($ExpectedIntegrityKey) -or
    [IO.Path]::GetFullPath($ConfigData.license_public_keys_path) -ne [IO.Path]::GetFullPath($ExpectedLicenseKeyring)) {
    throw "Payload config paths must resolve to the fixed per-machine MSI installation layout."
}
if (-not (Test-Path -LiteralPath (Join-Path $Payload "venv\Lib\site-packages\core") -PathType Container) -or
    -not (Test-Path -LiteralPath (Join-Path $Payload "venv\Lib\site-packages\security") -PathType Container) -or
    -not (Test-Path -LiteralPath (Join-Path $Payload "venv\Lib\site-packages\integrations") -PathType Container)) {
    throw "Payload is missing one or more application packages covered by Integrity Guardian."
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
) {
    throw "MSI version must contain exactly three numeric Windows Installer fields: major.minor.build."
}
$parts = $Version.Split('.')
if ([int]$parts[0] -gt 255 -or [int]$parts[1] -gt 255 -or [int]$parts[2] -gt 65535) {
    throw "MSI version exceeds Windows Installer version-field limits."
}
if (-not $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT) {
    throw "AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT is required; unsigned production MSI output is forbidden."
}

$Payload = (Resolve-Path -LiteralPath $PayloadRoot).Path
$Python = Join-Path $Payload "venv\Scripts\python.exe"
$Config = Join-Path $Payload "config\service.json"
$Manifest = Join-Path $Payload "share\axyron-core\integrity-manifest.json"
$IntegrityKey = Join-Path $Payload "trust\integrity-public.pem"
$LicenseKeyring = Join-Path $Payload "trust\core-license-keys.json"
Require-File $Python "Managed Python service host"
Require-File $Config "Service configuration"
Require-File $Manifest "Signed Integrity Guardian manifest"
Require-File $IntegrityKey "Independently authenticated Integrity Guardian public key"
Require-File $LicenseKeyring "Trusted CORE license keyring"

$ConfigData = Get-Content -Raw -LiteralPath $Config | ConvertFrom-Json -ErrorAction Stop
if (-not $ConfigData.license_required -or
    -not $ConfigData.license_public_keys_path -or
    -not $ConfigData.integrity_manifest_path -or
    -not $ConfigData.integrity_public_key_path -or
    -not $ConfigData.integrity_installation_root) {
    throw "Payload service.json must require a license and configure all Integrity Guardian paths."
}
$ExpectedPrefix = Join-Path $env:ProgramData "Axyron-Core"
$ExpectedRoot = Join-Path $ExpectedPrefix "venv\Lib\site-packages"
$ExpectedManifest = Join-Path $ExpectedPrefix "share\axyron-core\integrity-manifest.json"
$ExpectedIntegrityKey = Join-Path $ExpectedPrefix "trust\integrity-public.pem"
$ExpectedLicenseKeyring = Join-Path $ExpectedPrefix "trust\core-license-keys.json"
if ([IO.Path]::GetFullPath($ConfigData.integrity_installation_root) -ne [IO.Path]::GetFullPath($ExpectedRoot) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_manifest_path) -ne [IO.Path]::GetFullPath($ExpectedManifest) -or
    [IO.Path]::GetFullPath($ConfigData.integrity_public_key_path) -ne [IO.Path]::GetFullPath($ExpectedIntegrityKey) -or
    [IO.Path]::GetFullPath($ConfigData.license_public_keys_path) -ne [IO.Path]::GetFullPath($ExpectedLicenseKeyring)) {
    throw "Payload config paths must resolve to the fixed per-machine MSI installation layout."
}
if (-not (Test-Path -LiteralPath (Join-Path $Payload "venv\Lib\site-packages\core") -PathType Container) -or
    -not (Test-Path -LiteralPath (Join-Path $Payload "venv\Lib\site-packages\security") -PathType Container) -or
    -not (Test-Path -LiteralPath (Join-Path $Payload "venv\Lib\site-packages\integrations") -PathType Container)) {
    throw "Payload is missing one or more application packages covered by Integrity Guardian."
}
$WixExe = (Get-Command $Wix -ErrorAction Stop).Source
$SignToolExe = (Get-Command $SignTool -ErrorAction Stop).Source
$Wxs = Join-Path $PSScriptRoot "windows-product.wxs"
Require-File $Wxs "WiX product definition"
$Output = [IO.Path]::GetFullPath($OutputDirectory)
New-Item -ItemType Directory -Force -Path $Output | Out-Null
$Msi = Join-Path $Output "axyron-core-$Version-x64.msi"
if (Test-Path -LiteralPath $Msi) { Remove-Item -LiteralPath $Msi -Force }

& $WixExe build $Wxs -arch x64 "-dPayloadDir=$Payload" "-dProductVersion=$Version" -o $Msi
if ($LASTEXITCODE -ne 0) { throw "WiX MSI compilation failed." }
Require-File $Msi "Unsigned MSI output"

& $SignToolExe sign /fd SHA256 /td SHA256 /tr $TimestampUrl /sha1 $env:AXYRON_WINDOWS_SIGN_CERT_THUMBPRINT /s My /sm $Msi
if ($LASTEXITCODE -ne 0) { throw "Authenticode signing of the MSI failed." }
& $SignToolExe verify /pa /all /v $Msi
if ($LASTEXITCODE -ne 0) { throw "Authenticode verification of the MSI failed." }

Write-Output "Built and Authenticode-verified Windows MSI: $Msi"
Write-Output "The release pipeline must still generate SHA256SUMS and a detached Cosign signature for this exact MSI."
