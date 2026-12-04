$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($env:UV_INSTALL_DIR)) {
    throw "UV_INSTALL_DIR must point to the private installation bin directory."
}
$InstallDir = [IO.Path]::GetFullPath($env:UV_INSTALL_DIR)
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$Asset = "uv-x86_64-pc-windows-msvc.zip"
$ExpectedSha256 = "a2a8820d5eea32f08ef467ef3b7f66883a9b076d5737a2fc2fbb5f458d1bb50f"
$Url = "https://github.com/astral-sh/uv/releases/download/0.13.6/$Asset"
$TempRoot = Join-Path ([IO.Path]::GetTempPath()) ("axyron-uv-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TempRoot | Out-Null
try {
    $Archive = Join-Path $TempRoot $Asset
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Archive
    $ActualSha256 = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha256 -ne $ExpectedSha256) {
        throw "uv archive SHA-256 mismatch; refusing installation."
    }

    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $Zip = [IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        foreach ($Leaf in @("uv.exe", "uvx.exe")) {
            # Release ZIP layouts may place the binaries at archive root or
            # under the target triple. Select by exact basename, rejecting
            # missing or ambiguous members rather than assuming one layout.
            $Matches = @($Zip.Entries | Where-Object {
                $_.Name -ceq $Leaf -and -not $_.FullName.EndsWith("/")
            })
            if ($Matches.Count -ne 1 -or $Matches[0].Length -le 0) {
                throw "Verified uv archive must contain exactly one non-empty $Leaf member."
            }
            $Entry = $Matches[0]
            $Destination = Join-Path $InstallDir $Leaf
            if (Test-Path -LiteralPath $Destination) {
                $Existing = Get-Item -LiteralPath $Destination -Force
                if ($Existing.PSIsContainer -or (($Existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
                    throw "Refusing non-regular uv destination: $Destination"
                }
            }
            $Temporary = Join-Path $InstallDir (".uv-" + [Guid]::NewGuid().ToString("N") + ".tmp")
            try {
                $InputStream = $Entry.Open()
                try {
                    $OutputStream = New-Object IO.FileStream($Temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    try {
                        $InputStream.CopyTo($OutputStream)
                        $OutputStream.Flush($true)
                    } finally {
                        $OutputStream.Dispose()
                    }
                } finally {
                    $InputStream.Dispose()
                }
                if (Test-Path -LiteralPath $Destination) {
                    [IO.File]::Replace($Temporary, $Destination, $null)
                } else {
                    [IO.File]::Move($Temporary, $Destination)
                }
            } finally {
                if (Test-Path -LiteralPath $Temporary) {
                    Remove-Item -LiteralPath $Temporary -Force
                }
            }
        }
    } finally {
        $Zip.Dispose()
    }
    & (Join-Path $InstallDir "uv.exe") --version
    if ($LASTEXITCODE -ne 0) { throw "Verified uv binary failed its version check." }
} finally {
    Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
}
