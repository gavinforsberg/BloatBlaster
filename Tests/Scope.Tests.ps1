#Requires -Version 5.1
# Standalone Windows PowerShell tests. Load function definitions only, never setup.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'Lib\Preview.ps1')
. (Join-Path $root 'Lib\Workflow.ps1')
$tree = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'BloatBlaster.ps1'),[ref]$null,[ref]$null)
foreach ($name in 'Invoke-DriverUpdate','Invoke-BiosUpdate','Invoke-HPImageAssistant',
                  'Invoke-DellCommandUpdate','Invoke-LenovoSystemUpdate') {
    $fn = $tree.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    }, $true)
    if (!$fn) { throw "Missing $name" }
    . ([scriptblock]::Create($fn.Extent.Text))
}

$fixture = @{ Checks=0; Calls=@(); Ac=$true; Policy='prior value'; Suspends=0; Failure='' }
$LogFolder = 'C:\Mock\Logs'
function Assert-Scope([bool]$Condition, [string]$Description) {
    if (!$Condition) { throw "Scope test failed: $Description" }
    $fixture.Checks++
}

# Simulate every hardware, registry, process and filesystem boundary. Capture the final
# tool arguments (on Lenovo this means the temporary AdminCommandLine policy).
function Confirm-BBInventory {}
function Write-Section {}
function Set-Failure { param($Message) $fixture.Failure = $Message }
function Get-BBPendingReboot { 'No' }
function Test-BBAcPower { $fixture.Ac }
function Find-HPImageAssistant { 'HPIA' }
function Find-DellCommandUpdate { 'DCU' }
function Find-LenovoSystemUpdate { 'LSU' }
function Get-Process {}
function Join-Path { param($Path,$ChildPath) "$Path\$ChildPath" }
function Test-Path { $true }
function New-Item { throw 'Unexpected directory creation.' }
function Get-ItemProperty { @{ AdminCommandLine=$fixture.Policy } }
function Set-ItemProperty {
    param($LiteralPath,$Name,$Value)
    if ($Name -ne 'AdminCommandLine') { throw "Unexpected policy $Name" }
    $fixture.Policy = $Value
}
function Remove-ItemProperty { throw 'Unexpected policy deletion.' }
function Suspend-BitLockerOnce { $fixture.Suspends++; $false }
function Resume-BitLocker { throw 'Unexpected BitLocker operation.' }
function Start-Process { throw 'Unexpected process launch.' }
function Start-UpdateTool {
    param($Exe,$Arguments)
    if ($Exe -eq 'LSU') {
        if ($Arguments -ne '/CM') { throw 'Expected Lenovo command mode.' }
        $Arguments = $fixture.Policy
    }
    $fixture.Calls += @{ Tool=$Exe; Command=$Arguments }
}
function Invoke-Win11Debloat { param($Folder,$Options) $fixture.Calls += ($Options -join ',') }

function Test-VendorCommand($Device, $Settings, $Key, $Expected) {
    $fixture.Calls = @()
    $fixture.Failure = ''
    Invoke-BBStepAction $Key @{Settings=$Settings} $Device 3>$null 6>$null
    $tool = $Device.Info.Drivers
    $case = "$tool $Key $($Settings.UpdateScope)"
    Assert-Scope (!$fixture.Failure -and $fixture.Calls.Count -eq 1 -and $fixture.Calls[0].Tool -eq $tool) "$case dispatch"
    $command = $fixture.Calls[0].Command
    # Whole argument match. A substring check for type 3 would also match types 3,4.
    $pattern = '(?:^|\s)' + [regex]::Escape($Expected) + '(?:\s|$)'
    Assert-Scope ($command -cmatch $pattern) "$case expected $Expected, got $command"
    if ($tool -eq 'LSU') {
        Assert-Scope ($fixture.Policy -eq 'prior value') "$case policy restoration"
        Assert-Scope (($command -match '-noreboot') -eq ($Key -eq 'Drivers')) "$case reboot behavior"
    }
}

$scopes = @(
    @{ Scope='Drivers'; Label='drivers only'; HPIA='/Category:Drivers'; DCU='-updateType=driver'; LSU='-packagetypes 2' }
    @{ Scope='Firmware'; Label='firmware only'; HPIA='/Category:Firmware'; DCU='-updateType=firmware'; LSU='-packagetypes 4' }
    @{ Scope='DriversAndFirmware'; Label='drivers and firmware'; HPIA='/Category:Drivers,Firmware'; DCU='-updateType=driver,firmware'; LSU='-packagetypes 2,4' }
)
$biosOnly = @{ HPIA='/Category:BIOS'; DCU='-updateType=bios'; LSU='-packagetypes 3' }
foreach ($tool in 'HPIA','DCU','LSU') {
    $device = @{Info=@{ Name=$tool; ToolName=$tool; Drivers=$tool }}
    Test-VendorCommand $device @{doDrivers=$false; UpdateScope='DriversAndFirmware'} Bios $biosOnly[$tool]
    foreach ($choice in $scopes) {
        $settings = @{doDrivers=$true; UpdateScope=$choice.Scope}
        $preview = Get-BBPlanItems 'Drivers' $settings $device
        Assert-Scope ($preview.Target -eq "$tool $($choice.Label). No BIOS.") "$tool $($choice.Scope) preview"
        Test-VendorCommand $device $settings Drivers $choice[$tool]
        $bios = $biosOnly[$tool]
        if ($tool -eq 'LSU' -and $choice.Scope -ne 'Drivers') { $bios = '-packagetypes 3,4' }
        Test-VendorCommand $device $settings Bios $bios
    }
    # Old settings omitted UpdateScope and should preserve the original combined pass.
    Test-VendorCommand $device @{doDrivers=$true} Drivers $scopes[2][$tool]
    $fixture.Ac = $false
    Test-VendorCommand $device @{doDrivers=$true; UpdateScope='Drivers'} Drivers $scopes[0][$tool]
    foreach ($scope in 'Firmware','DriversAndFirmware','Bios') {
        $fixture.Failure = ''
        $fixture.Calls = @()
        $fixture.Suspends = 0
        $key = if ($scope -eq 'Bios') { 'Bios' } else { 'Drivers' }
        Invoke-BBStepAction $key @{Settings=@{UpdateScope=$scope}} $device 3>$null 6>$null
        Assert-Scope ($fixture.Failure -match 'AC power' -and !$fixture.Calls.Count -and !$fixture.Suspends) "$tool $scope requires AC before any changes"
    }
    $fixture.Ac = $true
}

# Simulate older saved choices in which DisableCopilot could conflict with Keep.
$settings = @{ AppsToRemove=@(); SkipStep=@(); debloatOptions=@('DisableCopilot','DisableTelemetry') }
$fixture.Calls = @()
Invoke-BBStepAction Win11Debloat @{Settings=$settings} $null
Assert-Scope (($fixture.Calls -join ',') -eq 'DisableTelemetry') 'Keep Copilot while applying unrelated tweaks'
$settings.AppsToRemove = @('Microsoft.Copilot')
$settings.debloatOptions = @('DisableCopilot')
$settings.SkipStep = @('Bloatware')
$fixture.Calls = @()
Invoke-BBStepAction Win11Debloat @{Settings=$settings} $null
Assert-Scope (!$fixture.Calls.Count) 'Skipping removals also excludes the Copilot tweak'
$settings.SkipStep = @()
Invoke-BBStepAction Win11Debloat @{Settings=$settings} $null
Assert-Scope (($fixture.Calls -join ',') -eq 'DisableCopilot') 'Allow explicitly selected Copilot removal'
Write-Host "Vendor scope and Copilot checks passed: $($fixture.Checks)"
