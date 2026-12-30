#Requires -Version 5.1
<#
.SYNOPSIS
Remove known Dell applications. Deploy VendorCleanup.ps1 beside this script.
.DESCRIPTION
Run elevated in 64-bit Windows PowerShell. -PlanOnly returns an inventory without
making changes. -RemoveUserData opts into removal of listed application settings
across profiles only after all selected applications are verified absent.
Exit 0 for success, 3010 if a restart is needed, 1 for failure or manual review.
#>
[CmdletBinding()]
param(
    [switch]$KeepDellCommandUpdate,
    [switch]$KeepDellOptimizer,
    [switch]$KeepDellPeripheralManager,
    [switch]$RemoveUserData,
    [switch]$PlanOnly,
    [string]$LogPath = "$env:ProgramData\Dell_Bloatware_Removal.log",
    [ValidateRange(30, 900)][int]$UninstallTimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'VendorCleanup.ps1')

$catalog = @{
    Brand = 'Dell'
    Publishers = @('Dell', 'Dell Inc.', 'Dell Inc', 'Dell Technologies', 'Dell Technologies Inc.')
    Apps = @(
        'Dell SupportAssist', 'Dell SupportAssist Remediation', 'Dell SupportAssist OS Recovery Plugin for Dell Update',
        'Dell SupportAssist Update Plugin', 'Dell Digital Delivery', 'Dell Digital Delivery Services',
        'Dell Customer Connect', 'Dell Product Registration', 'Dell Help & Support', 'Dell Mobile Connect',
        'Dell Cinema', 'Dell CinemaColor', 'Dell CinemaStream', 'Dell CinemaSound', 'Dell Power Manager',
        'My Dell', 'MyDell'
    )
    Packages = @(
        'DellInc.DellDigitalDelivery', 'DellInc.DellSupportAssist', 'DellInc.DellCustomerConnect',
        'DellInc.MyDell', 'DellInc.DellCinema', 'DellInc.DellCinemaColor', 'DellInc.DellMobileConnect',
        'DellInc.DellPowerManager'
    )
    Data = @('Dell\SupportAssist', 'Dell\Dell Digital Delivery')
}

if (-not $KeepDellCommandUpdate) {
    $catalog.Apps += 'Dell Command | Update', 'Dell Command Update', 'Dell Command | Update for Windows Universal',
                     'Dell Update', 'Dell Update for Windows Universal'
    $catalog.Packages += 'DellInc.DellCommandUpdate', 'DellInc.DellUpdate'
    $catalog.Data += 'Dell\Dell Update'
}
if (-not $KeepDellOptimizer) {
    $catalog.Apps += 'Dell Optimizer', 'Dell Optimizer Core'
    $catalog.Packages += 'DellInc.DellOptimizer'
    $catalog.Data += 'Dell\Dell Optimizer'
}
if (-not $KeepDellPeripheralManager) {
    $catalog.Apps += 'Dell Peripheral Manager', 'Dell Display Manager', 'Dell Display Manager 2'
}

$options = @{
    Catalog = $catalog
    RemoveUserData = $RemoveUserData
}
if ($PlanOnly) {
    Get-VendorCleanupPlan @options | Select-Object Kind, Target, Action
    return
}
exit (Invoke-VendorCleanup @options -LogPath $LogPath -TimeoutSeconds $UninstallTimeoutSeconds)
