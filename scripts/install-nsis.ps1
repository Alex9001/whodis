[CmdletBinding()]
param(
    [ValidatePattern('^\d+(\.\d+)+$')]
    [string]$Version = "3.12",
    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$Sha256 = "56581f90db321581c5381193d796fffcf2d24b2f8fed2160a6c6a3baa67f2c4f"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } elseif ($env:TEMP) { $env:TEMP } else { [IO.Path]::GetTempPath() }
$installDir = Join-Path $tempRoot "nsis-$Version-$($Sha256.ToLowerInvariant())"
$makensis = Join-Path $installDir "makensis.exe"
$marker = Join-Path $installDir "compiler.sha256"
if ((Test-Path -LiteralPath $marker -PathType Leaf) -and
    (Test-Path -LiteralPath $makensis -PathType Leaf) -and
    ([string](Get-Content -LiteralPath $marker -Raw)).Trim() -eq (Get-FileHash -LiteralPath $makensis).Hash) {
    Write-Output $makensis
    return
}

$stagingDir = Join-Path $tempRoot "nsis-$([guid]::NewGuid())"
$archive = "$stagingDir.zip"
$url = "https://downloads.sourceforge.net/project/nsis/NSIS%203/$Version/nsis-$Version.zip"
try {
    & curl.exe --fail --location --silent --show-error --retry 3 --output $archive $url
    if ($LASTEXITCODE -ne 0) { throw "Failed to download NSIS $Version." }
    if ((Get-FileHash -LiteralPath $archive).Hash -ne $Sha256) {
        throw "NSIS archive checksum verification failed."
    }
    Expand-Archive -LiteralPath $archive -DestinationPath $stagingDir
    $compilerDir = Join-Path $stagingDir "nsis-$Version"
    if (!(Test-Path -LiteralPath (Join-Path $compilerDir "makensis.exe") -PathType Leaf)) {
        $compilerDir = $stagingDir
    }
    $stagedCompiler = Join-Path $compilerDir "makensis.exe"
    if (!(Test-Path -LiteralPath $stagedCompiler -PathType Leaf)) {
        throw "NSIS $Version archive does not contain makensis.exe."
    }
    Set-Content -LiteralPath (Join-Path $compilerDir "compiler.sha256") -Value (Get-FileHash -LiteralPath $stagedCompiler).Hash
    if (Test-Path -LiteralPath $installDir) {
        Remove-Item -LiteralPath $installDir -Recurse -Force
    }
    [IO.Directory]::Move($compilerDir, $installDir)
    Write-Output $makensis
} finally {
    Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
}
