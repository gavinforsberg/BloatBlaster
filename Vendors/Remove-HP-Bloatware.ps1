#Requires -Version 5.1
<#
.SYNOPSIS
Remove known HP applications. Deploy VendorCleanup.ps1 beside this script.
.DESCRIPTION
Run elevated in 64-bit Windows PowerShell. -PlanOnly returns an inventory without
making changes. -RemoveUserData opts into removal of listed application settings
across profiles only after all selected applications are verified absent.
Exit 0 for success, 3010 if a restart is needed, 1 for failure or manual review.
#>
[CmdletBinding()]
param(
    [switch]$KeepWolfSecurity,
    [switch]$KeepHPDocumentation,
    [switch]$RemoveUserData,
    [switch]$PlanOnly,
    [string]$LogPath = "$env:ProgramData\HP_Bloatware_Removal.log",
    [ValidateRange(30, 900)][int]$UninstallTimeoutSeconds = 300
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'VendorCleanup.ps1')

$catalog = @{
    Brand = 'HP'
    Publishers = @('HP', 'HP Inc.', 'HP Inc', 'Hewlett-Packard Company', 'Hewlett-Packard', 'HP Development Company, L.P.')
    Apps = @(
        'HP Presence', 'HP Presence Video', 'HP Connection Optimizer', 'HP Notifications',
        'HP Privacy Settings', 'HP QuickDrop', 'HP Support Assistant', 'HP Support Solutions',
        'HP Support Solutions Framework', 'HP JumpStarts', 'HP Audio Switch', 'HP Registration Service',
        'HP WorkWell', 'HP Easy Clean', 'myHP'
    )
    Packages = @(
        'AD2F1837.HPJumpStarts', 'AD2F1837.HPPowerManager', 'AD2F1837.HPPrivacySettings',
        'AD2F1837.HPSupportAssistant', 'AD2F1837.HPQuickDrop', 'AD2F1837.HPWorkWell', 'AD2F1837.myHP',
        'AD2F1837.HPDesktopSupportUtilities', 'AD2F1837.HPQuickTouch', 'AD2F1837.HPEasyClean',
        'AD2F1837.HPPresence'
    )
    Data = @('HP\myHP', 'HP\HP Support Assistant')
}

if (-not $KeepWolfSecurity) {
    $catalog.Apps += 'HP Wolf Security', 'HP Wolf Security Console', 'HP Wolf Security Application Support',
                     'HP Sure Sense', 'HP Sure Run', 'HP Sure Run Module', 'HP Client Security Manager'
}
if (-not $KeepHPDocumentation) {
    $catalog.Apps += 'HP Documentation'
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
