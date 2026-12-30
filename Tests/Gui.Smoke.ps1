#Requires -Version 5.1
# Run with powershell.exe -NoProfile -STA -File .\Tests\Gui.Smoke.ps1
# The launcher uses this same file as an inert test script. No GUI is shown and no setup runs.
[CmdletBinding()]
param(
    [switch]$Unattended, [switch]$PlanOnly, [string]$SessionId, [string]$LogFolder,
    [string[]]$SkipStep, [string[]]$AppsToRemove, [string[]]$OptionalAppIds, [int]$MaxUpdateCycles
)
$ErrorActionPreference = 'Stop'
if ($Unattended) {
    if ($PlanOnly -and $LogFolder -eq "C:\Technician's Tools\[Logs]" -and $SessionId -and
        'Agents' -in $SkipStep -and $AppsToRemove.Count -eq 0 -and $OptionalAppIds[0] -eq '7zip.7zip' -and
        $MaxUpdateCycles -eq 5) { exit 0 }
    exit 3
}

function Assert-GuiCheck([bool]$Condition, [string]$Reason) {
    if (-not $Condition) { throw $Reason }
}

$root = Split-Path -Parent $PSScriptRoot
$path = Join-Path $root 'GUI\BloatBlaster_GUI.ps1'
$launcher = Join-Path $root 'GUI\Run-Setup.ps1'
$tokens = $null
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
Assert-GuiCheck ($errors.Count -eq 0) "GUI parser errors: $errors"
foreach ($name in 'Get-StepEnabled','New-SetupOptions','Read-SetupResult','Show-DeviceInfo','Read-BloatBlasterScript') {
    $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    . ([scriptblock]::Create($node.Extent.Text))
}
foreach ($name in 'StepDefs','SkippableSteps') {
    $node = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq ('$' + $name) }, $true)
    . ([scriptblock]::Create($node.Extent.Text))
}
Assert-GuiCheck ($StepDefs[0].Key -eq 'RestorePoint' -and $StepDefs[-1].Key -eq 'Bios') 'Wrong step order'
Assert-GuiCheck ($ast.Extent.Text -notmatch 'taskkill|KillTree') 'GUI must allow updates to finish'
$data = Read-BloatBlasterScript (Join-Path $root 'BloatBlaster.ps1')
Assert-GuiCheck ($data.SupportsGui -and $data.Optional.Count -gt 0) 'Setup script does not match GUI'

$xamlNode = $ast.Find({
    param($n)
    $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.StartsWith('<Window ')
}, $true)
[xml]$xaml = $xamlNode.Value
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
try {
    $ui = @{}
    foreach ($node in $xaml.SelectNodes('//*[@*[local-name()="Name"]]')) {
        $key = $node.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')
        $ui[$key] = $window.FindName($key)
    }
    foreach ($name in 'PreviewBtn','RunBtn','RetryBtn','ResumeBtn','StopBtn','OpenReport','DeviceFacts') {
        Assert-GuiCheck ($null -ne $ui[$name]) "Missing $name control"
    }
    Show-DeviceInfo ([pscustomobject]@{ Manufacturer = 'Test'; Model = 'Device'; PendingReboot = 'Yes' })
    Assert-GuiCheck ($ui.DeviceFacts.Items.Count -eq 8) 'Dashboard facts missing'
    [void]$ui.UpdateCycles.Items.Add([int]5)
    $ui.UpdateCycles.SelectedIndex = 0
    $ui.LogBox.Text = "C:\Technician's Tools\[Logs]"
    $ui.AgentsBox.Text = '  '
    $optItems = @([pscustomobject]@{ IsChecked = $true; Id = '7zip.7zip' })
    $bloatItems = @()
    $w11Items = @()
    $id = [guid]::NewGuid().ToString('D')
    $state = @{ SessionId = $id; PlanHash = 'previous' }
    $preview = New-SetupOptions Preview $id
    Assert-GuiCheck ($preview.PlanOnly -and -not $preview.PlanHash) 'Preview included a previous plan'
    Assert-GuiCheck ('Agents' -in $preview.SkipStep -and -not $preview.AgentsFolder) 'Blank agents path must skip installation'
    $setup = New-SetupOptions Setup $id
    Assert-GuiCheck ($setup.PlanHash -eq 'previous' -and -not $setup.PlanOnly) 'Preview fingerprint lost'
    foreach ($mode in 'Resume','RetryFailed') {
        $opts = New-SetupOptions $mode $id
        Assert-GuiCheck ($opts.Count -eq 3 -and $opts.$mode -and $opts.Unattended -and $opts.SessionId -eq $id) 'Saved run received UI choices'
    }
    Read-SetupResult 'not-json'
    Read-SetupResult '{"SessionId":"different","Status":"Completed"}'
    Assert-GuiCheck ($null -eq $state.Result) 'Accepted invalid or stale completion record'
    $record = @{ SessionId = $id; Status = 'Preview'; PlanHash = 'new' } | ConvertTo-Json -Compress
    Read-SetupResult $record
    Assert-GuiCheck ($state.Result.PlanHash -eq 'new') 'Missing preview fingerprint'
    Read-SetupResult $record
    Assert-GuiCheck ($state.DuplicateResult -eq $true) 'Duplicate result was ignored'
    $request = @{ Path = $PSCommandPath; Options = $preview } | ConvertTo-Json -Depth 5 -Compress
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($request))
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $launcher -Payload $payload
    Assert-GuiCheck ($LASTEXITCODE -eq 0) 'Launcher changed the serialized selections'
    # Lay out the detached content at desktop and compact sizes without showing a window.
    $grid = $window.Content
    $window.Content = $null
    foreach ($width in 1220,980,800) {
        $grid.Measure([Windows.Size]::new($width,600))
        $grid.Arrange([Windows.Rect]::new(0,0,$width,600))
        $grid.UpdateLayout()
        foreach ($key in 'PreviewBtn','RunBtn','ResumeBtn','RetryBtn','StopBtn','OpenReport','RefreshDevice') {
            $control = $ui[$key]
            $p = $control.TranslatePoint([Windows.Point]::new(0,0), $grid)
            Assert-GuiCheck ($control.ActualWidth -gt 0 -and $p.X -ge 0 -and $p.X + $control.ActualWidth -le $width -and
                $p.Y -ge 0 -and $p.Y + $control.ActualHeight -le 600) "$key does not fit at width $width"
        }
    }
}
finally { $window.Close() }
Write-Output 'GUI smoke checks passed.'
