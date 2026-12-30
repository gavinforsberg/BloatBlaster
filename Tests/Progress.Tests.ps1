#Requires -Version 5.1
# Exercise real WPF controls and the message protocol offline. No setup is run.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$gui = Join-Path $root 'GUI'
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase
. (Join-Path $gui 'Progress.ps1')
. (Join-Path $root 'Lib\Workflow.ps1')
$script:checks = 0
function Assert-Progress([bool]$Condition,[string]$Reason) {
    if (-not $Condition) { throw "Progress check failed: $Reason" }
    $script:checks++
}

$session = [guid]::NewGuid().ToString('D')
$script:ProgressSession = $session
$script:ActiveStep = [pscustomobject]@{
    Key='Apps'; Name='Application installs and upgrades'; Details=@(); Warnings=@()
    Status='Running'; Started='2026-11-01T12:01:00+00:00'; Finished=''
}
$script:Run = [pscustomobject]@{
    RunId=[guid]::NewGuid().ToString('D'); SessionId=$session; Steps=@($script:ActiveStep)
    Status='Completed'; Device=@{Activation='Activated'; PendingReboot='No'; BitLocker='Protection on'}
    LogPath='sample.log'; ReportPath='sample.html'; PendingUpdate=''; CheckProtection=$false
    Metrics=[pscustomobject]@{InstalledIds=@(); RemovedNames=@(); FreedBytes=2GB; StepSeconds=3723}
}

# Import just the two WinGet functions. Both inventory and install are local stubs.
& {
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'BloatBlaster.ps1'),[ref]$null,[ref]$null)
    foreach ($name in 'Install-WingetPackage','Install-Application') {
        $definition = $ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name}, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    function Write-Section {}
    function Set-Failure { param($Message) $script:failure = $Message }
    function Test-WingetInstalled {
        param($PackageId,[switch]$Record,$Name)
        ($PackageId -eq 'Existing' -or ($Record -and $PackageId -eq 'Added'))
    }
    function Invoke-WinGet { $script:LASTEXITCODE=0 }
    $script:WinGetPath='test'
    $apps = @(@{Name='Current';Id='Existing'},@{Name='Sample';Id='Added'},@{Name='Unknown';Id='Failed'})
    $output = @(Install-Application -Required $apps -Optional @() 6>&1 | ForEach-Object { "$_" })
    Assert-Progress (($script:Run.Metrics.InstalledIds -join ',') -eq 'Added') 'count only new, verified installs'
    Assert-Progress ($script:failure -like '*Unknown*') 'unverified install still fails the step'
    Assert-Progress (@($output | Where-Object { $_ -match '^BBPROGRESS .*"Kind":"Item"' }).Count -eq 7) 'per-app install and verification notifications'
}

$slot = [Windows.Controls.ContentControl]::new()
Initialize-BBProgress -HostControl $slot -Root $gui
$p = $script:BBTrack
$view = $p.Ui
Assert-Progress ($view.Empty.Visibility -eq 'Visible') 'empty initial page'
$scratch = Join-Path ([IO.Path]::GetTempPath()) "BB-Timing-$session"
$reports = Join-Path $scratch 'Reports'
[void][IO.Directory]::CreateDirectory($reports)
$created = @()
try {
    foreach ($minutes in 2,3,39) {
        $file = Join-Path $reports "BloatBlaster_$minutes.json"
        $created += $file
        $history = @{ Steps=@(@{Key='Apps';Status='Completed';Started='2026-11-01T11:00:00Z'
            Finished=('2026-11-01T11:{0:00}:00Z' -f $minutes)}) }
        [IO.File]::WriteAllText($file,($history | ConvertTo-Json -Depth 4))
    }
    $invalid = Join-Path $reports 'BloatBlaster_invalid.json'
    $created += $invalid
    [IO.File]::WriteAllText($invalid,'broken')
    Start-BBProgress -Steps $Run.Steps -LogFolder $scratch -SessionId $session
    [void]$p.Reader.Task.AsyncWaitHandle.WaitOne(10000)
    Update-BBProgressClock
    Assert-Progress ($p.History.Apps -eq 180 -and $view.Estimate.Text -match '3 min') 'historical ETA uses the median and ignores broken files'
} finally {
    foreach ($file in $created) { [IO.File]::Delete($file) }
    [IO.Directory]::Delete($reports)
    [IO.Directory]::Delete($scratch)
}

function Send-ProgressMessage {
    param($Kind,$Text,$Index,$Total)
    $line = [string](Write-BBProgress -Kind $Kind -Text $Text -Index $Index -Total $Total 6>&1)
    Assert-Progress ($line.StartsWith('BBPROGRESS ')) 'structured progress prefix'
    Update-BBProgressEvent $line.Substring(11)
}
Update-BBProgressEvent 'not JSON'
Update-BBProgressEvent '{"Kind":"Step","SessionId":"old","Status":"Running","Key":"Apps"}'
Assert-Progress ($p.Rows.Apps.State -eq 'Pending') 'malformed and stale events ignored'
Send-ProgressMessage Step
Send-ProgressMessage Item 'Checking Sample' 2 3
Send-ProgressMessage Detail 'Sample data'
Assert-Progress ($view.Current.Text -match '2 of 3.*Sample' -and $p.Rows.Apps.Timer.Text -ne '--:--') 'current application and live timer'
$p.Rows.Apps.Disclosure.IsChecked = $true
function Test-ProgressLayout {
    $slot.Measure([Windows.Size]::new(650,410))
    $slot.Arrange([Windows.Rect]::new(0,0,650,410))
    $slot.UpdateLayout()
    Assert-Progress ($view.StepsScroll.ActualHeight -ge 70 -and $p.Rows.Apps.Label.ActualWidth -gt 200) 'compact layout has usable step list'
}
Test-ProgressLayout
Assert-Progress ($p.Rows.Apps.Details.ActualHeight -gt 0) 'expandable details'
$ActiveStep.Status='Completed'
$ActiveStep.Finished='2026-11-01T12:03:30+00:00'
Send-ProgressMessage Step 'Finished'
Assert-Progress ($view.Overall.Value -eq 100 -and $p.Rows.Apps.Timer.Text -eq '02:30') 'completed step duration'
$line = [string](Write-BBResult -Id $session -Status Completed -Message 'Complete' -Run $Run 6>&1)
$result = ConvertFrom-Json -InputObject $line.Substring(9)
Complete-BBProgress -Result $result -Run $Run
Test-ProgressLayout
Assert-Progress ($view.Outcome.Text -eq 'Ready for customer delivery' -and $view.Restart.IsEnabled) 'verified delivery'
Assert-Progress ($view.Installed.Text -eq '1' -and $view.Recovered.Text -match 'GB' -and $view.Duration.Text -eq '1:02:03') 'verified metrics'
foreach ($field in 'Activation','BitLocker','PendingReboot') {
    $prior = $Run.Device[$field]
    $Run.Device[$field]='Unknown'
    Assert-Progress (@(Get-BBDeliveryIssues $Run $result @('Apps')).Count -gt 0) "unknown $field blocks readiness"
    $Run.Device[$field]=$prior
}
$Run.PendingUpdate='Drivers'
Start-BBProgress -Steps $Run.Steps -SessionId $session
Complete-BBProgress -Result $result -Run $Run
Assert-Progress ($view.Outcome.Text -ne 'Ready for customer delivery' -and -not $view.Restart.IsEnabled) 'unresolved servicing blocks restart'
$Run.PendingUpdate=''
Start-BBProgress -Steps $Run.Steps -SessionId $session
$result.RunId='other'
Complete-BBProgress -Result $result -Run $Run
Assert-Progress ($view.Outcome.Text -ne 'Ready for customer delivery' -and $view.Actions.Visibility -eq 'Collapsed') 'stale checkpoint cannot authorize handoff'
Start-BBProgress -Steps $Run.Steps -SessionId $session -Preview
Complete-BBProgress -Result @{SessionId=$session;Status='Preview'} -Run $Run
Assert-Progress ($view.Outcome.Text -eq 'Preview only' -and $view.Metrics.Visibility -eq 'Collapsed') 'no delivery metrics during preview'
"Progress checks passed: $script:checks"
