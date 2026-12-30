#Requires -Version 5.1
# No admin rights required. Never run setup as a test.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 for the WPF test suite.' }
$files = @(Get-Item -LiteralPath (Join-Path $root 'BloatBlaster.ps1'))
foreach ($area in 'Build','Lib','GUI','Vendors','Tests') {
    $files += @(Get-ChildItem -LiteralPath (Join-Path $root $area) -File -Filter '*.ps1')
}
foreach ($file in $files) {
    $syntax=$null
    $null=[Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$null,[ref]$syntax)
    if ($syntax.Count) { throw "$($file.Name) failed parsing: $syntax" }
}
Write-Host "Parsed $($files.Count) scripts."
foreach ($suite in 'Tweaks.Tests.ps1','Workflow.Tests.ps1','Gui.Smoke.ps1','Catalog.Smoke.ps1','Progress.Tests.ps1','Scope.Tests.ps1','Portable.Smoke.ps1') {
    & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -STA -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot $suite)
    if ($LASTEXITCODE -ne 0) { throw "$suite failed." }
}
Import-Module Pester -ErrorAction Stop
$paths = @('Updates.Tests.ps1','Delivery.Tests.ps1','Policy.Tests.ps1','Vendor.Tests.ps1','Controller.Tests.ps1') | ForEach-Object { Join-Path $PSScriptRoot $_ }
if ((Get-Module Pester).Version.Major -ge 5) { $result = Invoke-Pester -Path $paths -PassThru }
else { $result = Invoke-Pester -Script $paths -PassThru }
if ($result.FailedCount -or -not $result.PassedCount) { throw 'Pester tests failed.' }
Write-Host 'All BloatBlaster tests passed.'
