#Requires -Version 5.1
# Build in a unique temporary folder, inspect the Windows resources and extract only.
# No admin prompt, network access, GUI launch or setup. Pass an existing EXE to verify it.
[CmdletBinding()]
param([string]$Executable)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'GUI\Updates.ps1')
$temporary = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
# Some sandboxed TEMP roots exceed 120 characters. Leave space for the longer .reg names.
$name = [IO.Path]::GetRandomFileName()
$testFolder = Join-Path $temporary $name
[void][IO.Directory]::CreateDirectory($testFolder)
try {
    if (!$Executable) {
        $Executable = Join-Path $testFolder 'BloatBlaster test.exe'
        $null = & (Join-Path $root 'Build\Build-Portable.ps1') -OutputPath $Executable
    }
    $file = Get-Item -LiteralPath $Executable
    $expectedVersion = "$(Get-BBVersion).0"
    if ($file.VersionInfo.FileVersion -ne $expectedVersion) { throw "Expected version $expectedVersion." }
    Add-Type -AssemblyName System.Drawing
    $icon = [Drawing.Icon]::ExtractAssociatedIcon($file.FullName)
    if (!$icon) { throw 'No executable icon.' }
    $icon.Dispose()

    $tree = Join-Path $testFolder "A's B"
    $options = @{
        FilePath = $file.FullName
        ArgumentList = '--extract-only "' + $tree + '"'
        RedirectStandardError = Join-Path $testFolder 'extract-errors.txt'
        Wait = $true
        PassThru = $true
        WindowStyle = 'Hidden'
    }
    $extraction = Start-Process @options
    if ($extraction.ExitCode -ne 0) {
        $detail = [IO.File]::ReadAllText($options.RedirectStandardError)
        throw "Extraction failed ($($extraction.ExitCode)) in $tree. $detail"
    }
    if ((Start-Process @options).ExitCode -ne 2) { throw 'Expected refusal to overwrite an existing folder.' }

    $required = @('BloatBlaster.ps1','README.md','GUI\BloatBlaster_GUI.ps1','GUI\Run-Setup.ps1',
        'GUI\Updates.ps1','GUI\BloatBlaster.ico','Lib\RunState.ps1','Vendors\VendorCleanup.ps1',
        'Vendors\Win11Debloat\Win11Debloat.ps1','Vendors\Win11Debloat\LICENSE',
        'Vendors\Win11Debloat\Assets\Start\start2.bin','Vendors\Win11Debloat\Assets\Images\menu.png',
        'Vendors\Win11Debloat\Scripts\Get.ps1','Vendors\Win11Debloat\Schemas\MainWindow.xaml',
        'Vendors\Win11Debloat\Config\Features.json','Vendors\Win11Debloat\Regfiles\Disable_Copilot.reg')
    $required += 'docs\quickstart.md','docs\technician-guide.md','docs\building.md','docs\preview.png','docs\driver-center.png'
    foreach ($area in 'GUI','Lib','Vendors') {
        $required += Get-ChildItem -LiteralPath (Join-Path $root $area) -File |
            Where-Object { $_.Extension -in '.ps1','.xaml' } |
            ForEach-Object { "$area\$($_.Name)" }
    }
    foreach ($relative in $required) {
        if (![IO.File]::Exists((Join-Path $tree $relative))) { throw "Missing $relative" }
    }
    $files = Get-ChildItem -LiteralPath $tree -Recurse -File -Force
    foreach ($entry in $files) {
        $relative = $entry.FullName.Substring($tree.Length + 1)
        if ($relative -match '(^|\\)(Tests|Versions|Build|agents|Logs|Backups|\.git|Profiles)\\|LastUsedSettings\.json$|\.(exe|msi)$') {
            throw "Unexpected runtime file: $relative"
        }
        $source = Get-FileHash -LiteralPath (Join-Path $root $relative) -Algorithm SHA256
        $copy = Get-FileHash -LiteralPath $entry.FullName -Algorithm SHA256
        if ($source.Hash -ne $copy.Hash) { throw "Packaged content differs: $relative" }
    }
    Write-Host "Verified portable executable and $($files.Count) extracted files."
} finally {
    $target = (Get-Item -LiteralPath $testFolder -Force).FullName
    if ($target -eq [IO.Path]::Combine($temporary,$name)) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
