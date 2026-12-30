#Requires -Version 5.1
# Run with powershell.exe -NoProfile -STA -File .\Tests\Gui.Smoke.ps1
# The launcher uses this same file as an inert test script. No GUI is shown and no setup runs.
[CmdletBinding()]
param(
    [switch]$Unattended, [switch]$PlanOnly, [string]$SessionId, [string]$LogFolder,
    [string]$OfficeFolder, [string]$OfficeConfigFile,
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
$env:BLOATBLASTER_GUI_NOSHOW = '1'
. $path -NoElevate
try {
    Assert-GuiCheck ($StepDefs[0].Key -eq 'RestorePoint' -and $StepDefs[-1].Key -eq 'Bios') 'Wrong step order'
    Assert-GuiCheck ($ast.Extent.Text -notmatch 'taskkill|KillTree') 'GUI must allow updates to finish'
    Assert-GuiCheck ($state.Script.SupportsGui -and $optItems.Count -gt 0) 'Setup script does not match GUI'
    foreach ($name in 'PreviewBtn','RunBtn','RetryBtn','ResumeBtn','StopBtn','OpenReport','HomeActivation','ThemeChoice') {
        Assert-GuiCheck ($null -ne $ui[$name]) "Missing $name control"
    }
    Show-DeviceInfo ([pscustomobject]@{
        Manufacturer = 'Dell'; Model = 'Latitude 7450'; PendingReboot = 'No'
        ComputerName = 'SERVICE-014'; SerialNumber = 'DEMO123'; Processor = 'Intel Core Ultra 7 165U'
        WindowsEdition = 'Windows 11 Pro'; WindowsVersion = '24H2'; WindowsBuild = '26100'
        Activation = 'Activated'; SecureBoot = 'Enabled'; TPM = '2.0 Enabled'; BitLocker = 'Protection on'
        Memory = '32 GB'; Storage = '321 GB free of 476 GB'; BatteryHealth = '96% of design capacity'
        PowerLine = 'Connected'; Internet = 'Connected'; CollectedAt = [DateTimeOffset]::Now.ToString('o')
        BiosVersion = '1.13.0'; BiosDate = '2025-03-12'; ToolInfo = 'Dell Command Update 5.4.0 (verified)'
        Sac = 'Evaluation'; McAfee = @(); Defender = 'Enabled'; Firewall = 'Domain True, Private True, Public True'
        WarrantyUrl = 'https://www.dell.com/support/contractservices/en-us/'
    })
    Assert-GuiCheck ($ui.HomeActivation.Text -eq 'Activated' -and $ui.HomeBios.Text -eq '1.13.0') 'Dashboard facts missing'
    $ui.ThemeChoice.SelectedIndex = 2
    Assert-GuiCheck ($state.Theme -eq 'Dark' -and $window.Resources['Surface'].Color.R -lt 50) 'Dark theme not applied'
    $ui.ThemeChoice.SelectedIndex = 1
    Assert-GuiCheck ($window.Resources['Surface'].Color.R -eq 255) 'Light theme not restored'
    $ui.OptVendorDrivers.IsChecked = $true
    $id = [guid]::NewGuid().ToString('D')
    Assert-GuiCheck ((New-SetupOptions Preview $id).UpdateScope -eq 'Drivers') 'Selected firmware without authorization'
    $ui.OptVendorDrivers.IsChecked = $false
    $ui.OptVendorFirmware.IsChecked = $true
    Assert-GuiCheck ((New-SetupOptions Setup $id).UpdateScope -eq 'Firmware') 'Firmware choice lost'
    $ui.OptVendorFirmware.IsChecked = $false
    $copilot = $bloatItems | Where-Object Name -eq 'Microsoft.Copilot'
    Assert-GuiCheck ($tweakBoxes.Count -eq 27 -and !(Get-BBCheckedTweaks)) 'Tweak defaults must be opt-in'
    Assert-GuiCheck (!$tweakBoxes.DisableBitlockerAutoEncryption.IsChecked -and !$tweakBoxes.ClearStartAllUsers.IsChecked) 'Unexpected sensitive choice'
    Assert-GuiCheck (!($bloatItems | Where-Object Name -eq 'Microsoft.BingSearch').IsChecked) 'Bing Search must be optional'
    $tweakBoxes.DisableCopilot.IsChecked = $true
    $copilot.IsChecked = $false
    Update-StepSelection
    Assert-GuiCheck (!$tweakBoxes.DisableCopilot.IsChecked -and !$tweakBoxes.DisableCopilot.IsEnabled) 'Keep was ignored'
    $tweakBoxes.ShowKnownFileExt.IsChecked = $true
    Assert-GuiCheck ((New-SetupOptions Preview $id).WindowsTweaks -contains 'ShowKnownFileExt') 'Native option not passed to preview'
    $tweakBoxes.ShowKnownFileExt.IsChecked = $false
    Add-LogLine 'WARNING: Check status'
    Add-LogLine 'ERROR: Another message'
    Add-LogLine 'Normal'
    $ui.LevelFilter.SelectedIndex = 1
    Assert-GuiCheck ($ui.Console.Items.Count -eq 1 -and $ui.Console.Items[0].Level -eq 'Warning') 'Warning filter failed'
    $ui.LevelFilter.SelectedIndex = 3
    $ui.LogSearch.Text = 'Another'
    Assert-GuiCheck ($ui.Console.Items.Count -eq 1 -and $ui.Console.Items[0].Level -eq 'Error') 'Combined search failed'
    $ui.LevelFilter.SelectedIndex = 0
    $ui.LogSearch.Clear()
    $ui.UpdateCycles.SelectedItem = [int]5
    $ui.LogBox.Text = "C:\Technician's Tools\[Logs]"
    $ui.AgentsBox.Text = '  '
    $optItems = @([pscustomobject]@{ IsChecked = $true; Id = '7zip.7zip' })
    $bloatItems = @()
    $id = [guid]::NewGuid().ToString('D')
    $state.SessionId = $id
    $state.PlanHash = 'previous'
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
    # Exercise the shell-to-deployment event bridge with a synthetic session.
    $count = $logItems.Count
    Start-BBProgress -Steps $stepItems -LogFolder '' -SessionId $id
    $eventJson = @{ SessionId=$id; Kind='Step'; Key='Apps'; Status='Running'; Started=[DateTime]::Now.ToString('o') } | ConvertTo-Json -Compress
    Add-LogLine "BBPROGRESS $eventJson"
    Assert-GuiCheck ($logItems.Count -eq $count -and $script:BBTrack.Rows.Apps.State -eq 'Running') 'Structured progress was lost'
    Complete-BBProgress -Result $null -Run $null
    Assert-GuiCheck (!$script:BBTrack.Ui.Restart.IsEnabled) 'Unconfirmed run allowed restart'

    # Historical JSON cannot redirect the open action to a different path.
    $temp = Join-Path ([IO.Path]::GetTempPath()) ("BBHistory_" + $id)
    $reportDir = Join-Path $temp 'Reports'
    $stem = Join-Path $reportDir "BloatBlaster_$id"
    [void][IO.Directory]::CreateDirectory($reportDir)
    try {
        $entry = @{ RunId=$id; Status='Completed'; Updated=[DateTimeOffset]::Now.ToString('o')
            ReportPath='C:\untrusted.exe'; Device=@{ComputerName='SERVICE-014'; SerialNumber='DEMO123';Model='Demo'} }
        [IO.File]::WriteAllText("$stem.json", ($entry | ConvertTo-Json -Depth 5))
        [IO.File]::WriteAllText("$stem.html", '<p>Test</p>')
        [IO.File]::WriteAllText("$stem-invalid.json", 'bad data')
        $ui.LogBox.Text = $temp
        Show-BBPage Reports
        Assert-GuiCheck ($ui.History.Items.Count -eq 1 -and $ui.History.SelectedItem.Path -eq "$stem.html") 'Report history pairing failed'
        $ui.ReportSearch.Text = 'DEMO123'
        Assert-GuiCheck ($ui.History.Items.Count -eq 1 -and $ui.HistoryOpen.IsEnabled) 'Search by serial failed'
        $ui.ReportFilter.SelectedIndex = 2
        Assert-GuiCheck ($ui.History.Items.Count -eq 0 -and !$ui.HistoryOpen.IsEnabled) 'Outcome filter failed'
        $ui.ReportFilter.SelectedIndex = 0
        $ui.ReportSearch.Clear()
        $ui.LogBox.Text = ''
    } finally {
        foreach ($suffix in '.json','.html','-invalid.json') { [IO.File]::Delete($stem + $suffix) }
        [IO.Directory]::Delete($reportDir)
        [IO.Directory]::Delete($temp)
    }
    $grid = $window.Content
    $grid.Resources = $window.Resources
    $grid.Background = $window.Resources['Base']
    $window.Content = $null
    foreach ($width in 1220,980,800) {
        if ($width -lt 1000) { Set-BBSidebar 68 } else { Set-BBSidebar 218 }
        foreach ($page in $state.Pages) {
            Show-BBPage $page
            $grid.Measure([Windows.Size]::new($width,600))
            $grid.Arrange([Windows.Rect]::new(0,0,$width,600))
            $grid.UpdateLayout()
            Assert-GuiCheck ($ui["Page$page"].Visibility -eq 'Visible') "Page $page missing"
            foreach ($key in 'PreviewBtn','RunBtn','RefreshDevice','CopyDiag') {
                $control = $ui[$key]
                $p = $control.TranslatePoint([Windows.Point]::new(0,0), $grid)
                Assert-GuiCheck ($control.ActualWidth -gt 0 -and $p.X -ge 0 -and $p.X + $control.ActualWidth -le $width -and
                    $p.Y -ge 0 -and $p.Y + $control.ActualHeight -le 600) "$key does not fit on $page at width $width"
            }
        }
    }
}
finally { $window.Close() }
Write-Output 'GUI smoke checks passed.'
