$ErrorActionPreference = "Stop"
$Prefix = if ($env:PREFIX) { $env:PREFIX } else { "$env:LOCALAPPDATA\Axyron-Core" }
$Venv = Join-Path $Prefix "venv"
python -m venv $Venv
& "$Venv\Scripts\pip.exe" install --upgrade pip
& "$Venv\Scripts\pip.exe" install .
Write-Output "Installed. Run: $Venv\Scripts\axyron-core.exe bootstrap-admin --principal-id <id>"
