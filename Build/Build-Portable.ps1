#Requires -Version 5.1
<#
.SYNOPSIS
    Compile an unsigned, single-file Windows launcher from this checkout. No downloads or setup.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Build\Build-Portable.ps1 -OutputPath ..\BloatBlaster.exe
#>
[CmdletBinding()]
param([string]$OutputPath = '.\BloatBlaster.exe')

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'GUI\Updates.ps1')
$version = Get-BBVersion
$outputFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([IO.Path]::GetExtension($outputFile) -ne '.exe') { throw 'OutputPath must name an .exe file.' }
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (![IO.File]::Exists($compiler)) { throw 'Use 64-bit Windows with the .NET Framework 4.x compiler.' }
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

# Include runtime sources and upstream assets only. Exclude history, test fixtures, saved
# settings, logs, backups, installers, local profiles and previous build outputs.
$files = foreach ($name in 'BloatBlaster.ps1','README.md') {
    Get-Item -LiteralPath (Join-Path $root $name)
}
$files += foreach ($name in 'quickstart.md','technician-guide.md','building.md','preview.png','driver-center.png') {
    Get-Item -LiteralPath (Join-Path $root "docs\$name")
}
$files += Get-ChildItem -LiteralPath (Join-Path $root 'GUI') -File |
    Where-Object { $_.Extension -in '.ps1','.cmd','.ico','.xaml','.png' }
foreach ($area in 'Lib','Vendors') {
    $files += Get-ChildItem -LiteralPath (Join-Path $root $area) -File -Filter '*.ps1'
}
$debloat = Join-Path $root 'Vendors\Win11Debloat'
foreach ($name in 'LICENSE','README.md','Run.bat','Win11Debloat.ps1',
        'Config\Apps.json','Config\DefaultSettings.json','Config\Features.json') {
    $files += Get-Item -LiteralPath (Join-Path $debloat $name)
}
foreach ($area in 'Assets','Regfiles','Schemas','Scripts') {
    $files += Get-ChildItem -LiteralPath (Join-Path $debloat $area) -File -Recurse |
        Where-Object { $_.Extension -in '.ps1','.xaml','.png','.bin','.reg','.txt' }
}

$stage = Join-Path ([IO.Path]::GetTempPath()) ('BB-Build-' + [guid]::NewGuid().ToString('N'))
$zipFile = Join-Path $stage 'BloatBlaster.zip'
$launcher = Join-Path $stage 'BloatBlaster.exe'
$metadata = Join-Path $stage 'Version.cs'
$icon = Join-Path $root 'GUI\BloatBlaster.ico'
$source = Join-Path $PSScriptRoot 'Portable.cs'
[void][IO.Directory]::CreateDirectory($stage)
try {
    $archive = [IO.Compression.ZipFile]::Open($zipFile, [IO.Compression.ZipArchiveMode]::Create)
    try {
        # Stable entry timestamps keep identical source trees in the same runtime folder.
        $timestamp = [DateTimeOffset]::new(2000,1,1,0,0,0,[TimeSpan]::Zero)
        foreach ($file in ($files | Sort-Object FullName)) {
            if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Linked file: $file" }
            $relative = $file.FullName.Substring($root.Length + 1).Replace('\','/')
            $entry = $archive.CreateEntry($relative)
            $entry.LastWriteTime = $timestamp
            $bytes = [IO.File]::ReadAllBytes($file.FullName)
            $stream = $entry.Open()
            try { $stream.Write($bytes,0,$bytes.Length) } finally { $stream.Dispose() }
        }
    } finally { $archive.Dispose() }
    [IO.File]::WriteAllText($metadata, ('[assembly: System.Reflection.AssemblyVersion("{0}.0")]' -f $version))
    $arguments = @(
        '/nologo', '/target:winexe', '/platform:anycpu', '/optimize+',
        '/reference:System.IO.Compression.dll', '/reference:System.IO.Compression.FileSystem.dll',
        '/reference:System.Windows.Forms.dll', "/resource:$zipFile,BloatBlaster.zip",
        "/win32icon:$icon", "/out:$launcher", $metadata, $source
    )
    & $compiler @arguments
    if ($LASTEXITCODE -ne 0) { throw "Portable build failed (compiler exit $LASTEXITCODE)." }
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputFile))
    [IO.File]::Copy($launcher, $outputFile, $true)
    Write-Host "Built BloatBlaster $version with $($files.Count) embedded files."
    Get-Item -LiteralPath $outputFile
} finally {
    foreach ($generated in $metadata,$launcher,$zipFile) { [IO.File]::Delete($generated) }
    [IO.Directory]::Delete($stage)
}
