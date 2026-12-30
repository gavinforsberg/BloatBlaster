#Requires -Version 5.1
# Run directly. No elevation, actual updates, user settings, installed apps or firmware involved.
$ErrorActionPreference = 'Stop'
$script:SetupRoot = Split-Path -Parent $PSScriptRoot
foreach ($file in 'Preview','Workflow','RunState') { . (Join-Path $script:SetupRoot "Lib\$file.ps1") }
$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:SetupRoot 'BloatBlaster.ps1'),[ref]$null,[ref]$null)
foreach ($name in 'Set-Failure','Invoke-BiosUpdate','New-TaskbarLayoutXml','Set-PrivacySetting','Write-Section') {
    $definition = $ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name}, $true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
$script:Checks = 0
function Assert-Check([bool]$Test,[string]$Context) {
    if (-not $Test) { throw "FAILED: $Context" }
    $script:Checks++
}
function Assert-Rejected([scriptblock]$Action,[string]$Context) {
    $rejected = $false
    try { $null = & $Action } catch { $rejected = $true }
    Assert-Check $rejected $Context
}

$one = Get-BBStartupRules | Where-Object { $_.Name -eq 'OneDrive' }
Assert-Check (-not (Test-BBStartupMatch $one 'Report' '"C:\My Apps\Report.exe" --output C:\OneDrive\reports')) 'OneDrive inside an argument'
Assert-Check (Test-BBStartupMatch $one 'OneDrive' '"C:\My Apps\OneDrive.exe" /background') 'OneDrive executable'
foreach ($case in @(@(22631,5548,$false),@(22631,5549,$true),@(26100,4483,$false),@(26100,4484,$true),@(26200,1,$true))) {
    $supports = Test-BBPinGeneration @{CurrentBuildNumber=$case[0];UBR=$case[1]}
    $xml = New-TaskbarLayoutXml @(@{Attr='DesktopApplicationID="Test"'}) $supports
    $null = [xml]$xml
    Assert-Check (($xml -match 'PinGeneration') -eq $case[2]) "Build $($case[0]).$($case[1])"
}
& {
    function Set-AllUsersSetting {}
    function Test-Path { $true }
    function Get-ItemProperty { @{ AllowTelemetry = 0 } }
    function Set-RegistryValue { param($Path,$Name,$Value) $script:writes += $Name }
    $script:writes=@()
    Set-PrivacySetting -MachineRoot 'Fake:' -CurrentUserRoot 'Fake:' -GpoRoot 'Fake:' 6>$null
    Assert-Check ($script:writes.Count -gt 0 -and 'AllowTelemetry' -notin $script:writes) 'Do not raise diagnostics'
}

$cfg = [pscustomobject]@{SkipStep=@('DiskCleanup','Agents','Apps','Power','WinGet','Startup','Bloatware');doBios=$true;doDrivers=$true}
$steps = @(Get-BBSelectedSteps $cfg)
Assert-Check (($steps.Key -join ',') -eq 'RestorePoint,WindowsUpdate,Drivers,Bios') 'Step order'
$app = @{Name='Example.App';PackageFullName='Example.App_1_x64'}
$script:PackagePlan = @(Get-BBPackageItems @('Example.App') @($app) @())
Assert-BBPackagePlan @('Example.App') @($app) @()
$changed = @{Name='Example.App';PackageFullName='Example.App_2_x64'}
Assert-Rejected { Assert-BBPackagePlan @('Example.App') @($changed) @() } 'Reject newly installed package'
$protected = @(Get-BBPackageItems @('Example.App') @(@{Name='Example.App';NonRemovable=$true}) @(@{DisplayName='Example.App';PackageName='Example.App_1'}))
Assert-Check ($protected.Count -eq 1 -and $protected[0].Action -eq 'Keep protected package') 'Protected AppX'
$dealer = @{ Info=@{ Drivers='HPIA'; Name='HP'; ToolName='Test'; } }
$plan = @(Get-BBPlan $steps $cfg $dealer)
Assert-Check ($plan.Count -eq $steps.Count) 'Read-only actions'
$roundTrip = ConvertFrom-Json (ConvertTo-Json -InputObject $plan -Depth 8)
Assert-Check ((Get-BBHash $plan) -eq (Get-BBHash $roundTrip)) 'Stable inventory digest'
Assert-Check ((Get-BBHash $plan) -ne (Get-BBHash @($plan[0]))) 'Changes invalidate plan'
Assert-Check ((Get-BBScriptVersion).Length -eq 64) 'Workflow version'

# Check the complete read-only plan against an empty, simulated Windows image.
& {
    function Get-AppxPackage { param([switch]$AllUsers,$PackageTypeFilter) }
    function Get-AppxProvisionedPackage { param([switch]$Online) }
    function Get-StartMenuPromoRoot {}
    function Get-DiskCleanupFolder { 'C:\Example\Temp' }
    function Get-McAfeeSoftware { 'McAfee Sample' }
    function Get-Service {}
    function Get-ScheduledTask {}
    function Get-Item {}
    function Get-ChildItem {}
    function Test-Path { $false }
    function Remove-AppxPackage { throw 'Unexpected removal' }
    function Start-Process { throw 'Unexpected process' }
    $fake = [pscustomobject]@{
        doVendorBloat=$true; doVendorTool=$true; doDrivers=$true; doBios=$true; doMcAfee=$true
        doWin11Debloat=$true; doSac=$true; doStart=$true; doPrivacy=$true; doOffice=$true
        doTaskbar=$true; doTimeZone=$true; MaxUpdateCycles=5; SkipStep=@()
        AppsToRemove=@('Example.App'); debloatOptions=@('Example'); selectedOptional=@()
        AgentsFolder='C:\Example\Agents'; OfficeFolder='C:\Example'; OfficeConfigFile='example.xml'
        VendorScriptsFolder=(Join-Path $script:SetupRoot 'Vendors')
    }
    $RequiredApps = @(@{ Name='Example'; Id='Example.Win32' })
    $Win11DebloatCatalog = @(@{ Id='Example'; Name='Example tweak' })
    $mockDevice = @{Info=@{Script='Remove-Dell-Bloatware.ps1'; KeepToolSwitch='KeepDellCommandUpdate'; ToolName='Dell Command Update'}}
    $all = @(Get-BBSelectedSteps $fake)
    $items = @(Get-BBPlan $all $fake $mockDevice)
    $missing = @($all.Key | Where-Object { $_ -notin $items.Key })
    Assert-Check ($all.Count -eq 20 -and -not $missing.Count) "Every step has a preview. Missing: $missing"
    Assert-Check (@($items | Where-Object { $_.Key -eq 'Privacy' }).Count -eq 13) 'Preview actual policy rows'
    Assert-Check (@($items | Where-Object { $_.Action -eq 'Keep' -and $_.Target -eq 'Dell Command Update' }).Count -eq 1) 'Preview protected vendor tool'
}

# Dispatch mocked steps through the real scheduler and persistence boundaries.
function Get-BBBootId { 'boot1' }
function Save-BBRun { param($Run) Update-BBRunFlags $Run; $script:saves++ }
function Test-BBStopRequested { $script:stopNow }
function Invoke-BBStepAction {
    param($Key,$Run,$Device)
    $script:events += $Key
    if ($Key -eq $script:failStep) { throw 'Mock installer failure' }
    if ($Key -eq $script:rebootStep) { $script:RebootRequired=$true }
    if ($Key -eq $script:warnStep) { Write-Warning 'Review this mocked step' }
    if ($Key -eq $script:stopAfter) { $script:stopNow=$true }
    Add-BBDetail "Tested $Key"
}
$script:events=@()
$script:stopNow=$false
$script:rebootStep='WindowsUpdate'
$caseRun=New-BBRun $cfg $steps $plan
Invoke-BBWorkflow $caseRun $steps $dealer
Assert-Check ($caseRun.Status -eq 'RebootRequired' -and $caseRun.CanResume -and $caseRun.Steps[1].Status -eq 'RebootPending') 'Restart boundary'
Assert-Rejected { Get-BBWork -Run $caseRun -BootId boot1 } 'No resume on same boot'
$caseRun = ConvertFrom-Json (ConvertTo-Json $caseRun -Depth 10)
$script:rebootStep=''
$script:stopAfter='Drivers'
$next = @(Get-BBWork $caseRun -BootId boot2)
Invoke-BBWorkflow $caseRun $next $dealer
Assert-Check ($caseRun.Status -eq 'Stopped' -and $caseRun.CanResume) 'Safe stop'
Assert-Check (($script:events -join ',') -eq 'RestorePoint,WindowsUpdate,WindowsUpdate,Drivers') 'No replay of completed steps'
$script:stopNow=$false
$script:failStep='Bios'
$next = @(Get-BBWork $caseRun -BootId boot2)
Invoke-BBWorkflow $caseRun $next $dealer 3>$null
Assert-Check ($caseRun.CanRetry -and $caseRun.Status -eq 'Failed' -and -not $caseRun.CanResume) 'Failed result'
$next = @(Get-BBWork $caseRun -Retry -BootId boot2)
Assert-Check ($next.Count -eq 1 -and $next[0].Key -eq 'Bios') 'Only failed steps retried'
$script:failStep=''
Invoke-BBWorkflow $caseRun $next $dealer
Assert-Check ($caseRun.Status -eq 'Completed' -and $caseRun.Steps[-1].Attempts -eq 2 -and $caseRun.Steps[-1].Details.Count -eq 1) 'Successful retry'
$caseRun.Steps[-1].Status = 'Running'
$next = @(Get-BBWork $caseRun -BootId boot3)
Assert-Check ($caseRun.UpdateReview -and $next.Count -eq 0 -and $caseRun.Steps[-1].Status -eq 'Review') 'Never replay interrupted firmware'
$caseRun = New-BBRun $cfg @(Get-BBSelectedSteps $cfg) $plan
$script:failStep='RestorePoint'
Invoke-BBWorkflow $caseRun $caseRun.Steps $dealer 3>$null
Assert-Check ($caseRun.CanRetry -and $caseRun.Steps[1].Status -eq 'Pending') 'Block writes on checkpoint failure'
Assert-Rejected { Invoke-BBWorkflow $caseRun @(Get-BBWork $caseRun -BootId boot1) $dealer } 'Cannot bypass a failed requested checkpoint'
$script:failStep=''
$script:warnStep='RestorePoint'
Invoke-BBWorkflow $caseRun @(Get-BBWork $caseRun -Retry -BootId boot1) $dealer 3>$null
Assert-Check ($caseRun.Steps[0].Status -eq 'Warning' -and $caseRun.Steps[0].Warnings.Count -eq 1) 'Warnings survive the checkpoint'

# Firmware checks are mocked at each hardware boundary, including the updater itself.
& {
    function Find-HPImageAssistant { $script:fakeTool }
    function Get-Process {}
    function Test-BBAcPower { $script:hasPower }
    function Suspend-BitLockerOnce { $script:firmware += 'suspend'; if ($script:errorSuspend) { throw 'test suspension error' }; $true }
    function Invoke-HPImageAssistant { $script:firmware += 'update'; $script:BiosNoChange = -not $script:staged }
    function Resume-BitLocker { $script:firmware += 'resume' }
    $script:firmware=@()
    $script:fakeTool=''
    $script:hasPower=$true
    Invoke-BiosUpdate $dealer 3>$null 6>$null
    $script:fakeTool='FakeTool'
    $script:hasPower=$false
    Invoke-BiosUpdate $dealer 3>$null 6>$null
    Assert-Check (-not $script:firmware.Count) 'Missing tool and missing power stop before suspension'
    $script:hasPower=$true
    $script:errorSuspend=$true
    Assert-Rejected { Invoke-BiosUpdate $dealer 6>$null } 'Suspension error'
    Assert-Check (($script:firmware -join ',') -eq 'suspend') 'No updater after failed suspension'
    $script:errorSuspend=$false
    $script:firmware=@()
    Invoke-BiosUpdate $dealer 6>$null
    Assert-Check (($script:firmware -join ',') -eq 'suspend,update,resume') 'No update restores protection'
    $script:staged=$true
    $script:firmware=@()
    Invoke-BiosUpdate $dealer 3>$null 6>$null
    Assert-Check (($script:firmware -join ',') -eq 'suspend,update') 'No premature resume'
}
"Workflow checks passed: $script:Checks"
