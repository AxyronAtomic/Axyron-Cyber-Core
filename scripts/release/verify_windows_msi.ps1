[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$MsiPath,
    [Parameter(Mandatory = $true)][string]$ExpectedSignerThumbprint,
    [string]$SignTool = "signtool.exe"
)
$ErrorActionPreference = "Stop"
$Msi = (Resolve-Path -LiteralPath $MsiPath).Path
$Item = Get-Item -LiteralPath $Msi -Force
if ($Item.PSIsContainer -or ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "MSI must be a regular non-reparse file."
}
$Signature = Get-AuthenticodeSignature -LiteralPath $Msi
$Expected = ($ExpectedSignerThumbprint -replace '\s', '').ToUpperInvariant()
if ($Signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or
    -not $Signature.SignerCertificate -or
    $Signature.SignerCertificate.Thumbprint.ToUpperInvariant() -ne $Expected) {
    throw "MSI Authenticode status or publisher thumbprint does not match the expected signer."
}
$SignToolExe = (Get-Command $SignTool -ErrorAction Stop).Source
& $SignToolExe verify /pa /all /v $Msi
if ($LASTEXITCODE -ne 0) { throw "SignTool rejected the MSI Authenticode signature." }

$Installer = New-Object -ComObject WindowsInstaller.Installer
$Database = $Installer.OpenDatabase($Msi, 0)
$View = $Database.OpenView("SELECT [Value] FROM [Property] WHERE [Property]='ProductVersion'")
$View.Execute()
$Record = $View.Fetch()
if ($null -eq $Record -or [string]::IsNullOrWhiteSpace($Record.StringData(1))) {
    throw "MSI database has no ProductVersion property."
}
$Version = $Record.StringData(1)
if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$') {
    throw "MSI ProductVersion is not a valid three-field Windows Installer version."
}
Write-Output "MSI Authenticode signature, publisher thumbprint, and ProductVersion verified: $Version"
