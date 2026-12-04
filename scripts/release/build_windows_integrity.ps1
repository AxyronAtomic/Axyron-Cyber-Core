# Build a Windows Integrity Guardian manifest from the exact staged site-packages tree.
# Run only in the trusted release environment; never put the private key on a client.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Python,
    [Parameter(Mandatory = $true)][string]$SitePackages,
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Manifest = (Join-Path $PSScriptRoot "..\..\release\windows\integrity-manifest.json"),
    [string]$PublicKey = (Join-Path $PSScriptRoot "..\..\release-private\windows-integrity-public.pem")
)
$ErrorActionPreference = "Stop"
if (-not $env:AXYRON_RELEASE_MANIFEST_PRIVATE_KEY) {
    throw "AXYRON_RELEASE_MANIFEST_PRIVATE_KEY is required in the trusted release environment."
}
$PythonPath = (Resolve-Path -LiteralPath $Python).Path
$RootPath = (Resolve-Path -LiteralPath $SitePackages).Path
foreach ($Required in @("core", "security", "integrations")) {
    $Candidate = Join-Path $RootPath $Required
    if (-not (Test-Path -LiteralPath $Candidate -PathType Container)) {
        throw "Staged Windows site-packages is missing required package directory: $Required"
    }
}
$ManifestPath = [IO.Path]::GetFullPath($Manifest)
$PublicKeyPath = [IO.Path]::GetFullPath($PublicKey)
if ($ManifestPath -eq $PublicKeyPath) { throw "Manifest and public-key outputs must be different files." }
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $ManifestPath), (Split-Path -Parent $PublicKeyPath) | Out-Null
$Generator = Join-Path $PSScriptRoot "build_integrity_manifest.py"
& $PythonPath $Generator --root $RootPath --manifest $ManifestPath --public-key $PublicKeyPath --version $Version --include core --include security --include integrations
if ($LASTEXITCODE -ne 0) { throw "Windows Integrity Guardian manifest generation failed." }
Write-Output "Signed Windows integrity manifest: $ManifestPath"
Write-Output "Deliver public key separately through an authenticated release channel: $PublicKeyPath"
