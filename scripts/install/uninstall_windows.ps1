[CmdletBinding()]
param(
    [string]$Prefix = $(if ($env:PREFIX) { $env:PREFIX } else { "$env:ProgramData\Axyron-Core" })
)
$ErrorActionPreference = "Stop"

function Assert-PlainDirectory([string]$Root) {
    $item = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing unsafe installation directory: $Root"
    }
}

# Delete only entries inside an explicitly owned program directory. Reparse
# points are unlinked as entries and are never traversed or followed.
function Remove-ManagedTreeNoFollow([string]$Root) {
    Assert-PlainDirectory $Root
    $pending = New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $current = $pending.Peek()
        $entries = @([IO.Directory]::EnumerateFileSystemEntries($current))
        if ($entries.Count -eq 0) {
            $pending.Pop() | Out-Null
            if ($current -ne $Root) { [IO.Directory]::Delete($current, $false) }
            continue
        }
        foreach ($entry in $entries) {
            $item = Get-Item -LiteralPath $entry -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                if ($item.PSIsContainer) {
                    Remove-Item -LiteralPath $entry -Force
                } else {
                    [IO.File]::Delete($entry)
                }
            } elseif ($item.PSIsContainer) {
                $pending.Push($entry)
            } else {
                [IO.File]::Delete($entry)
            }
        }
    }
    [IO.Directory]::Delete($Root, $false)
}

$InstallRoot = [IO.Path]::GetFullPath($Prefix).TrimEnd('\')
$ProgramDataRoot = [IO.Path]::GetFullPath($env:ProgramData).TrimEnd('\')
$AllowedPrefix = $ProgramDataRoot + '\'
if (-not $InstallRoot.StartsWith($AllowedPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw "Windows uninstall is restricted to installation directories below ProgramData: $ProgramDataRoot"
}
$RelativePrefix = $InstallRoot.Substring($AllowedPrefix.Length)
$Components = @($RelativePrefix -split '[\\/]')
if ($Components.Count -eq 0 -or $Components -contains '' -or $Components -contains '.' -or $Components -contains '..') {
    throw "Windows installation prefix contains an unsafe path component: $InstallRoot"
}
Assert-PlainDirectory $ProgramDataRoot
$Cursor = $ProgramDataRoot
foreach ($Component in $Components) {
    $Cursor = Join-Path $Cursor $Component
    if (Test-Path -LiteralPath $Cursor) {
        Assert-PlainDirectory $Cursor
    }
}
if (-not (Test-Path -LiteralPath $InstallRoot -PathType Container)) {
    Write-Output "AXYRON Cyber Core program files are already absent; no data was changed."
    return
}
Assert-PlainDirectory $InstallRoot

$Service = Get-CimInstance Win32_Service -Filter "Name='AxyronCore'" -ErrorAction SilentlyContinue
if ($Service) {
    $ExpectedPython = [IO.Path]::GetFullPath((Join-Path $InstallRoot "venv\Scripts\python.exe"))
    $Command = [string]$Service.PathName
    if ($Command -notmatch '^\s*"([^"]+)"') {
        throw "Refusing to remove a service whose executable path cannot be safely identified."
    }
    $ServiceExecutable = [IO.Path]::GetFullPath($Matches[1])
    if (-not [string]::Equals($ServiceExecutable, $ExpectedPython, [StringComparison]::OrdinalIgnoreCase)) {
        throw "AxyronCore service executable is outside the managed installation; refusing removal."
    }
    if ($Service.State -eq "Running") {
        & sc.exe stop AxyronCore | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Could not stop AxyronCore; program files were preserved." }
        $deadline = [DateTime]::UtcNow.AddSeconds(30)
        do {
            Start-Sleep -Milliseconds 500
            $Service = Get-CimInstance Win32_Service -Filter "Name='AxyronCore'" -ErrorAction SilentlyContinue
        } while ($Service -and $Service.State -ne "Stopped" -and [DateTime]::UtcNow -lt $deadline)
        if ($Service -and $Service.State -ne "Stopped") {
            throw "AxyronCore did not stop; program files were preserved."
        }
    }
    & sc.exe delete AxyronCore | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Could not unregister AxyronCore; program files were preserved." }
    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 500
        $Service = Get-CimInstance Win32_Service -Filter "Name='AxyronCore'" -ErrorAction SilentlyContinue
    } while ($Service -and [DateTime]::UtcNow -lt $deadline)
    if ($Service) { throw "AxyronCore service deletion is pending; program files were preserved." }
}

# Preserve state, service configuration, trust anchors and customer data.
# Remove only managed executable/runtime directories after service removal.
foreach ($Directory in @("venv", "bin", "python", "share")) {
    $Target = Join-Path $InstallRoot $Directory
    if (Test-Path -LiteralPath $Target) {
        Remove-ManagedTreeNoFollow $Target
    }
}
Write-Output "AXYRON Cyber Core service and managed program runtimes removed."
Write-Output "Preserved customer state, configuration and trust data at: $InstallRoot"
