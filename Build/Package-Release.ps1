#Requires -Version 5.1
# Build exactly the files attached to a Windows release. No publishing or elevation.
[CmdletBinding()]
param([string]$OutputFolder)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if (!$OutputFolder) { $OutputFolder = Join-Path $root 'dist' }
$folder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputFolder)
$exe = Join-Path $folder 'BloatBlaster-Windows-x64-Portable.exe'
$manifest = Join-Path $folder 'SHA256SUMS.txt'
& (Join-Path $PSScriptRoot 'Build-Portable.ps1') -OutputPath $exe
& (Join-Path $root 'Tests\Portable.Smoke.ps1') -Executable $exe
$digest = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText($manifest, "$digest  $([IO.Path]::GetFileName($exe))" + [Environment]::NewLine, [Text.Encoding]::ASCII)
Get-Item -LiteralPath $manifest
