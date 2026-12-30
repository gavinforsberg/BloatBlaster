#Requires -Version 5.1
# Use the real plan, backup, retry and rollback logic with in-memory Windows state.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\Lib\Preview.ps1')
. (Join-Path $PSScriptRoot '..\Lib\Tweaks.ps1')
function Assert-Tweak($Condition,$Message) { if (!$Condition) { throw $Message } }
$fixture = @{Values=@{};Backup='';Writes=0;Details=@();Failures=@();Build=26200;Reject='';NoSave=$false}
function Get-BBTweakBuild { $fixture.Build }
function Initialize-BBPinLayout { $fixture.Layout = $true }
function Read-BBTweakValue($Entry) {
    $key = "$($Entry.Path)\$($Entry.Name)"
    if ($fixture.Values.ContainsKey($key)) { return $fixture.Values[$key] }
    if ($Entry.Kind -eq 'Store') { return @{Kind='Store';Value=0} }
    if ($Entry.Name -eq 'Start') { return @{Kind='DWord';Value=2} }
    @{Kind='Absent';Value=$null}
}
function Write-BBTweakValue($Entry,$State) {
    Assert-Tweak $fixture.Backup 'Write before backup'
    if ($Entry.Name -eq $fixture.Reject) { return }
    $fixture.Writes++
    $fixture.Values["$($Entry.Path)\$($Entry.Name)"] = $State
}
function Write-BBPrivateFile($Name,$Data) {
    Assert-Tweak ($Name -eq 'tweaks.json') 'Incorrect backup'
    if ($fixture.NoSave) { throw 'Disk full' }
    $fixture.Backup = ConvertTo-Json -InputObject $Data -Depth 10 -Compress
}
function Get-BBTweakBackup { if ($fixture.Backup) { ConvertFrom-Json -InputObject $fixture.Backup } }
function Add-BBDetail($Text) { $fixture.Details += $Text }
function Set-Failure($Text) { $fixture.Failures += $Text }
$catalog = @(Get-BBTweakCatalog)
$expected = 'ClearStartAllUsers,DisableAISvcAutoStart,DisableBing,DisableBitlockerAutoEncryption,DisableClickToDo,DisableCopilot,DisableDeliveryOptimization,DisableDesktopSpotlight,DisableDeviceAutoAppDownload,DisableEdgeAI,DisableEdgeAds,DisableLockscreenTips,DisableNotepadAI,DisablePaintAI,DisableRecall,DisableSettings365Ads,DisableSettingsHome,DisableStartPhoneLink,DisableStartRecommended,DisableStoreSearchSuggestions,DisableSuggestions,DisableTelemetry,DisableWidgets,EnableEndTask,HideChat,ShowKnownFileExt,TaskbarAlignLeft'
Assert-Tweak ($catalog.Count -eq 27 -and !(Compare-Object ($expected -split ',') $catalog.Id)) 'Catalog migration incomplete'
$cfg = @{TweakIds=$catalog.Id;AppsToRemove=@('Microsoft.Copilot');SkipStep=@()}
$cfg.doPrivacy = $cfg.doStart = $true
$reduced = @(Resolve-BBTweakSelection $cfg)
Assert-Tweak ($reduced.Count -eq 25 -and 'DisableDeliveryOptimization' -notin $reduced -and 'DisableStartPhoneLink' -notin $reduced) 'Duplicate policies'
Assert-Tweak (!(Get-BBTweakPlan $cfg | Where-Object Target -match 'AllowTelemetry|Start_TrackProgs|RestrictImplicit')) 'Privacy overlap'
$cfg.doPrivacy = $cfg.doStart = $false
$bad = $false
try { Resolve-BBTweakSelection @{TweakIds=@('Unknown')} } catch { $bad = $true }
Assert-Tweak $bad 'Unknown ID accepted'
$settingsKey = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\SettingsPageVisibility'
$diagnostic = 'HKLM\Software\Policies\Microsoft\Windows\DataCollection\AllowTelemetry'
$fixture.Values[$settingsKey] = @{Kind='String';Value='hide:about'}
$fixture.Values[$diagnostic] = @{Kind='DWord';Value=0}
$run = @{RunId='sample';Settings=$cfg;Items=@(Get-BBTweakPlan $cfg)}
Assert-Tweak (!$fixture.Backup -and !$fixture.Writes -and !$fixture.Layout) 'Preview mutated state'
Assert-Tweak (@($run.Items | Where-Object Action -eq 'Skip').Count -eq 1) 'Wrong compatibility detection'
Invoke-BBTweaks $run
Assert-Tweak (!$fixture.Failures.Count -and $fixture.Details.Count -eq 27 -and $fixture.Layout) "Missing outcome or write failed - $($fixture.Failures)"
Assert-Tweak ($fixture.Values[$settingsKey].Value -eq 'hide:about;home') 'Unrelated Settings policy lost'
Assert-Tweak (!$fixture.Values[$diagnostic].Value) 'Weakened existing diagnostics policy'
$writes = $fixture.Writes
Assert-Tweak ($writes -eq (Get-BBTweakBackup).Changes.Count -and $writes -gt 50) 'Backup incomplete'
Invoke-BBTweaks $run
Assert-Tweak ($fixture.Writes -eq $writes) 'Repeat apply changed values'
$null = Restore-BBTweaks -Preview
Assert-Tweak ($fixture.Writes -eq $writes) 'Preview wrote a value'
$null = Restore-BBTweaks
Assert-Tweak ($fixture.Values[$settingsKey].Value -eq 'hide:about' -and !(Get-BBTweakBackup).Changes.Count) 'Restore incomplete'
$fixture.Build = 22621
$cfg.TweakIds = @('HideChat','ShowKnownFileExt')
$run.Items = @(Get-BBTweakPlan $cfg)
$fixture.NoSave = $true
$writes = $fixture.Writes
Invoke-BBTweaks $run
Assert-Tweak ($fixture.Writes -eq $writes -and $fixture.Failures.Count -eq 2) 'Failed backup allowed a write'
$fixture.NoSave = $false
$fixture.Reject = 'HideFileExt'
Invoke-BBTweaks $run
Assert-Tweak ($fixture.Failures[-1] -like '*Verification failed*') 'Missing readback check'
$fixture.Reject = ''
Invoke-BBTweaks $run
Assert-Tweak ((Get-BBTweakBackup).Changes.Count -eq 3) 'Retry lost earlier changes'
$key = 'HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\HideFileExt'
$fixture.Values[$key] = @{Kind='DWord';Value=42}
$blocked = $false
try { $null = Restore-BBTweaks } catch { $blocked = $true }
Assert-Tweak ($blocked -and $fixture.Values[$key].Value -eq 42 -and (Get-BBTweakBackup).Changes.Count -eq 1) 'Undo overwrote a later change'
Invoke-BBTweaks $run
Assert-Tweak ($fixture.Failures[-1] -like '*changed since preview*') 'Stale plan executed'
Write-Host "Verified all 27 native choices, conflicts, backup, retry, verification and guarded undo."
