#Requires -Version 5.1
<#
.SYNOPSIS
Remove known Lenovo applications. Deploy VendorCleanup.ps1 beside this script.
.DESCRIPTION
Run elevated in 64-bit Windows PowerShell. -PlanOnly returns an inventory without
making changes. -RemoveUserData opts into removal of listed application settings
across profiles only after all selected applications are verified absent.
Exit 0 for success, 3010 if a restart is needed, 1 for failure or manual review.
#>
[CmdletBinding()]
param(
    [switch]$KeepVantage,
    [switch]$KeepLenovoUtility,
    [switch]$RemoveUserData,
    [switch]$PlanOnly,
    [string]$LogPath = "$env:ProgramData\Lenovo_Bloatware_Removal.log",
    [ValidateRange(30, 900)][int]$UninstallTimeoutSeconds = 180
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'VendorCleanup.ps1')

$catalog = @{
    Brand = 'Lenovo'
    Publishers = @('Lenovo', 'Lenovo Group Limited', 'Lenovo (United States) Inc.', 'Lenovo (United States) Inc',
                   'Lenovo (Beijing) Limited', 'Lenovo PC HK Limited')
    Apps = @(
        'Lenovo Welcome', 'Lenovo Now', 'Lenovo Smart Appearance', 'Lenovo Voice', 'Lenovo App Explorer',
        'Lenovo Service Bridge', 'Lenovo Solution Center', 'Lenovo Registration', 'Lenovo Customer Feedback',
        'Lenovo Experience Improvement', 'Lenovo Welcome Center', 'Lenovo Migration Assistant',
        'Lenovo User Guide', 'Lenovo Quick Clean', 'Lenovo Smart Meeting', 'Lenovo View',
        'Lenovo Display Refresh', 'Lenovo Smart Privacy', 'Lenovo Legion Space', 'Legion Space',
        'Lenovo AI Now', 'Lenovo Smart Connect'
    )
    Packages = @(
        'E046963F.LenovoWelcome', 'E046963F.LenovoNow', 'E046963F.LenovoSmartAppearance',
        'E046963F.LenovoVoice', 'E046963F.LenovoDisplayRefresh', 'E046963F.LegionSpace',
        'E046963F.LenovoAINow', 'E046963F.LenovoSmartConnect', 'Lenovo.SmartAppearance',
        'Lenovo.LenovoWelcome', 'Lenovo.LenovoNow', 'Lenovo.Voice'
    )
    Data = @('Lenovo\Lenovo Smart Appearance', 'Lenovo\Legion Space', 'Lenovo\LegionSpace',
             'Lenovo\Lenovo AI Now', 'Lenovo\LenovoAINow', 'Lenovo\Smart Connect', 'Lenovo\SmartConnect')
}

if (-not $KeepVantage) {
    $catalog.Apps += 'Lenovo Vantage', 'Lenovo Commercial Vantage', 'Lenovo Companion', 'Lenovo Settings'
    $catalog.Packages += 'E046963F.LenovoCompanion', 'E046963F.LenovoSettings', 'E046963F.LenovoVantage'
    $catalog.Data += 'Lenovo\Lenovo Vantage'
}
if (-not $KeepLenovoUtility) {
    $catalog.Apps += 'Lenovo Utility'
    $catalog.Packages += 'E046963F.LenovoUtility'
    $catalog.Data += 'Lenovo\Lenovo Utility'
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
