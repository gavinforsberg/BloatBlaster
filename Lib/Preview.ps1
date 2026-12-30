# Plan construction is read-only. Vendor scripts are invoked only in their inventory mode.
function New-BBItem {
    param([string]$Key,[string]$Action,[string]$Target,[string]$Identity='')
    [pscustomobject]@{Key=$Key;Action=$Action;Target=$Target;Identity=$Identity}
}

function Get-BBHash {
    param([object[]]$Items)
    $hash = [Security.Cryptography.SHA256]::Create()
    try {
        $json = ConvertTo-Json -InputObject @($Items) -Compress -Depth 12
        [BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($json))).Replace('-','')
    } finally { $hash.Dispose() }
}

function Get-BBPackageItems {
    param([string[]]$Targets, $Installed, $Provisioned)
    foreach ($name in @($Targets | Sort-Object -Unique)) {
        if (-not $name) { continue }
        if ($name -match 'McAfee' -or $name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]+$') {
            New-BBItem Bloatware 'Excluded' $name
            continue
        }
        $apps = @($Installed | Where-Object { $_.Name -eq $name })
        $packages = @($Provisioned | Where-Object { $_.DisplayName -eq $name })
        if ($apps | Where-Object { $_.IsFramework -or $_.NonRemovable }) {
            New-BBItem Bloatware 'Keep protected package' $name
            continue
        }
        foreach ($p in $apps) { New-BBItem Bloatware 'Remove for all users' $name $p.PackageFullName }
        foreach ($p in $packages) { New-BBItem Bloatware 'Remove provisioning' $name $p.PackageName }
        if (-not ($apps.Count + $packages.Count)) { New-BBItem Bloatware 'Absent' $name }
    }
}

function Assert-BBPackagePlan {
    param([string[]]$Targets, $Installed, $Provisioned)
    $new = @(Get-BBPackageItems $Targets $Installed $Provisioned | Where-Object { $_.Identity })
    foreach ($row in $new) {
        if (-not ($script:PackagePlan | Where-Object { $_.Action -eq $row.Action -and $_.Identity -eq $row.Identity })) {
            throw "The installed package $($row.Target) changed. Preview a new run before removing it."
        }
    }
}

function Get-BBStartupRules {
    @(
        @{Name='Teams'; Exe='^(ms-teams|teams)\.exe$'; Shortcuts=@('Microsoft Teams','Teams')}
        @{Name='Microsoft Edge'; Exe='^msedge\.exe$'; Shortcuts=@('Microsoft Edge')}
        @{Name='OneDrive'; Exe='^OneDrive\.exe$'; Shortcuts=@('OneDrive','Microsoft OneDrive')}
        @{Name='Webex'; Exe='^(webex|CiscoCollabHost|webexmta)\.exe$'; Shortcuts=@('Webex','Cisco Webex')}
        @{Name='Copilot'; Exe='^(copilot|Microsoft\.Copilot)\.exe$'; Shortcuts=@('Copilot','Microsoft Copilot')}
    )
}

function Test-BBStartupMatch {
    param($Target,[string]$Name,[string]$CommandLine)
    if ($CommandLine -notmatch '^\s*(?:"([^"]+\.exe)"|([^\s"]+\.exe))(?:\s|$)') { return $false }
    $file = [IO.Path]::GetFileName(($Matches[1]+$Matches[2]))
    if ($file -match $Target.Exe) { return $true }
    $Target.Name -eq 'Teams' -and $Name -eq 'com.squirrel.Teams.Teams' -and $file -eq 'Update.exe'
}

function Get-BBPromoFiles {
    param([string[]]$Roots,[string[]]$Patterns)
    foreach ($root in $Roots) {
        if (-not [IO.Directory]::Exists($root)) { continue }
        foreach ($file in (Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue)) {
            if ($file.Extension -notin '.lnk','.url','.website' -or $file.BaseName -match '^(Get )?Dropbox\b') { continue }
            if ($Patterns | Where-Object { $file.BaseName -match $_ }) { $file }
        }
    }
}

function Get-BBStartupPolicies {
    @(
        @{ Path = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\MSTeams_8wekyb3d8bbwe\TeamsTfwStartupTask'; Name = 'State'; Value = 1 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot';          Name = 'TurnOffWindowsCopilot'; Value = 1 }
        @{ Path = 'HKCU:\Software\Policies\Microsoft\Windows\WindowsCopilot';          Name = 'TurnOffWindowsCopilot'; Value = 1 }
        @{ Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'ShowCopilotButton';     Value = 0 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge';                            Name = 'CopilotPageContext';    Value = 0 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge';                            Name = 'HubsSidebarEnabled';    Value = 0 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge';                            Name = 'BackgroundModeEnabled'; Value = 0 }
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge';                            Name = 'StartupBoostEnabled';   Value = 0 }
    )
}

function Get-BBStartPolicies {
    @(
        @{ Label = 'Recent files in Start, File Explorer and Jump Lists'; Key = 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Start_TrackDocs'; Value = 0 }
        @{ Label = "'Show mobile device in Start'";                       Key = 'Software\Microsoft\Windows\CurrentVersion\Start\Companions\Microsoft.YourPhone_8wekyb3d8bbwe'; Name = 'IsEnabled'; Value = 0 }
    )
}

function Get-BBPrivacyPolicies {
    $pol = 'Software\Policies\Microsoft'
    $cvp = 'Software\Microsoft\Windows\CurrentVersion\Policies'
    $cdm = 'Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager'
    @(
        @{ Group = 'Recommendations & offers'; Label = 'Personalized offers';                    Scope = 'User';    Key = "$pol\Windows\CloudContent";  Name = 'DisableTailoredExperiencesWithDiagnosticData'; Value = 1 }
        @{ Group = 'Recommendations & offers'; Label = 'Let websites access my language list';   Scope = 'User';    Key = 'Control Panel\International\User Profile'; Name = 'HttpAcceptLanguageOptOut'; Value = 1 }
        @{ Group = 'Recommendations & offers'; Label = 'Improve Start and search results';       Scope = 'User';    Key = 'Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced'; Name = 'Start_TrackProgs'; Value = 0 }
        @{ Group = 'Recommendations & offers'; Label = 'Recommendations and offers in Settings'; Scope = 'Machine'; Key = "$cvp\Explorer";               Name = 'AllowOnlineTips'; Value = 0 }
        @{ Group = 'Recommendations & offers'; Label = 'Recommendations and offers in Settings'; Scope = 'User';    Key = $cdm; Name = 'SubscribedContent-338393Enabled'; Value = 0 }
        @{ Group = 'Recommendations & offers'; Label = 'Recommendations and offers in Settings'; Scope = 'User';    Key = $cdm; Name = 'SubscribedContent-353694Enabled'; Value = 0 }
        @{ Group = 'Recommendations & offers'; Label = 'Recommendations and offers in Settings'; Scope = 'User';    Key = $cdm; Name = 'SubscribedContent-353696Enabled'; Value = 0 }
        @{ Group = 'Recommendations & offers'; Label = 'Advertising ID';                         Scope = 'Machine'; Key = "$pol\Windows\AdvertisingInfo"; Name = 'DisabledByGroupPolicy'; Value = 1 }
        @{ Group = 'Inking & typing personalization'; Label = 'Custom inking and typing dictionary'; Scope = 'Machine'; Key = "$pol\InputPersonalization"; Name = 'RestrictImplicitInkCollection'; Value = 1 }
        @{ Group = 'Inking & typing personalization'; Label = 'Custom inking and typing dictionary'; Scope = 'Machine'; Key = "$pol\InputPersonalization"; Name = 'RestrictImplicitTextCollection'; Value = 1 }
        # 1 = required diagnostic data only
        @{ Group = 'Diagnostics & feedback'; Label = 'Send optional diagnostic data';            Scope = 'Machine'; Key = "$pol\Windows\DataCollection"; Name = 'AllowTelemetry'; Value = 1 }
        @{ Group = 'Diagnostics & feedback'; Label = 'Improve inking and typing';                Scope = 'Machine'; Key = "$cvp\TextInput";              Name = 'AllowLinguisticDataCollection'; Value = 0 }
        # 0 = HTTP only: downloads from Microsoft, no peers on the network or internet
        @{ Group = 'Delivery Optimization'; Label = 'Allow downloads from other devices';        Scope = 'Machine'; Key = "$pol\Windows\DeliveryOptimization"; Name = 'DODownloadMode'; Value = 0 }
    )
}

function Get-BBPlanItems {
    param([string]$Key, $Settings, $Device)
    switch ($Key) {
        'RestorePoint' { New-BBItem $Key 'Create and verify' 'Pre-setup restore point on the Windows drive. Keep the current storage quota.' }
        'WinGet' { New-BBItem $Key 'Verify and repair' 'App Installer, WinGet client module, dependencies and community source' }
        'WindowsUpdate' { New-BBItem $Key 'Scan at execution' "Software updates, up to $($Settings.MaxUpdateCycles) cycles. Resume after reboot." }
        'Bloatware' {
            $apps = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main,Bundle,Framework -ErrorAction Stop)
            $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
            Get-BBPackageItems $Settings.AppsToRemove $apps $provisioned
            foreach ($file in (Get-BBPromoFiles (Get-StartMenuPromoRoot) $StartMenuPromos)) {
                New-BBItem $Key 'Remove promotional shortcut' $file.FullName
            }
            New-BBItem $Key 'Check OEM offers' 'Remove only verified Dropbox promotions and promotional shortcuts. Keep Dropbox sync data.'
        }
        'McAfee' {
            foreach ($app in (Get-McAfeeSoftware)) { New-BBItem $Key 'Attempt supported removal' $app }
            foreach ($svc in (Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -match 'McAfee|WebAdvisor|SiteAdvisor' })) {
                New-BBItem $Key 'Inspect service' $svc.Name
            }
            foreach ($task in (Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -match 'McAfee|WebAdvisor|SiteAdvisor' })) {
                New-BBItem $Key 'Inspect task' "$($task.TaskPath)$($task.TaskName)"
            }
            New-BBItem $Key 'Check all profiles at execution' 'McAfee Store packages, shared data, browser extensions and policies in Edge, Chrome and Firefox. The suite may need manual removal.'
            if ($Settings.mcafeeClose) { New-BBItem $Key 'Close browsers' 'Unsaved work can be lost.' }
        }
        'VendorBloat' {
            $path = Join-Path $Settings.VendorScriptsFolder $Device.Info.Script
            $definition = Get-Command -Name $path -CommandType ExternalScript -ErrorAction Stop
            if (-not $definition.Parameters.ContainsKey('PlanOnly')) { throw 'This vendor script does not support read-only preview.' }
            $arguments = @{PlanOnly=$true}
            if ($Settings.doVendorTool -and $Device.Info.KeepToolSwitch) {
                $arguments[$Device.Info.KeepToolSwitch]=$true
                New-BBItem $Key 'Keep' $Device.Info.ToolName
            }
            foreach ($row in (& $path @arguments)) { New-BBItem $Key "$($row.Action) [$($row.Kind)]" $row.Target }
            New-BBItem $Key 'Preserve' 'User data. No independent deletions of services, program folders or scheduled tasks.'
        }
        'SmartAppControl' { New-BBItem $Key 'Disable' 'Smart App Control. Restoring it may require resetting Windows.' }
        'Apps' {
            foreach ($a in @($RequiredApps) + @($Settings.selectedOptional)) {
                if ($a) { New-BBItem $Key 'Install if missing' "$($a.Name) ($($a.Id))" }
            }
            New-BBItem $Key 'Upgrade' 'All eligible installed WinGet applications, including those outside the selected list'
        }
        'Drivers' {
            $scope = switch ($Settings.UpdateScope) { Drivers { 'drivers only' } Firmware { 'firmware only' } default { 'drivers and firmware' } }
            New-BBItem $Key 'Scan at execution' "$($Device.Info.ToolName) $scope. No BIOS."
        }
        'Power' { New-BBItem $Key 'Set' 'High performance when available, AC sleep and display off disabled, 30 minutes on battery, lid and power buttons, Fast Startup off' }
        'Startup' {
            foreach ($src in 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run') {
                $k=Get-Item -LiteralPath $src -ErrorAction SilentlyContinue
                if (-not $k) { continue }
                foreach ($n in $k.GetValueNames()) {
                    foreach ($rule in (Get-BBStartupRules)) {
                        if (Test-BBStartupMatch $rule $n $k.GetValue($n)) { New-BBItem $Key 'Disable launch' "$src\$n" }
                    }
                }
            }
            foreach ($folder in [Environment]::GetFolderPath('Startup'),[Environment]::GetFolderPath('CommonStartup')) {
                if (-not $folder) { continue }
                foreach ($link in (Get-ChildItem -LiteralPath $folder -Filter '*.lnk' -File -ErrorAction SilentlyContinue)) {
                    if ($link.BaseName -in (Get-BBStartupRules).Shortcuts) { New-BBItem $Key 'Disable shortcut' $link.FullName }
                }
            }
            foreach ($s in (Get-BBStartupPolicies)) {
                New-BBItem $Key 'Set' "$($s.Path)\$($s.Name) = $($s.Value)"
            }
        }
        'Win11Debloat' {
            foreach ($id in $Settings.debloatOptions) {
                $label = ($Win11DebloatCatalog | Where-Object { $_.Id -eq $id }).Name
                New-BBItem $Key 'Apply tweak' "$id - $label"
            }
        }
        'StartMenu' {
            foreach ($s in (Get-BBStartPolicies)) {
                New-BBItem $Key "All accounts - $($s.Label)" "$($s.Key)\$($s.Name) = $($s.Value)"
            }
        }
        'Privacy' {
            foreach ($s in (Get-BBPrivacyPolicies)) {
                $scope = if ($s.Scope -eq 'Machine') { 'Computer' } else { 'All accounts' }
                $value = if ($s.Name -eq 'AllowTelemetry') { '1 unless already 0' } else { $s.Value }
                New-BBItem $Key "$scope - $($s.Label)" "$($s.Key)\$($s.Name) = $value"
            }
        }
        'Taskbar' { New-BBItem $Key 'Replace default pins on sign-in' 'Current and new accounts. Explorer, Firefox when present, Windows PowerShell.' }
        'TimeZone' { New-BBItem $Key 'Change' 'Central Standard Time and Windows Time service' }
        'DiskCleanup' {
            foreach ($folder in (Get-DiskCleanupFolder)) { New-BBItem $Key 'Clear contents' $folder }
            New-BBItem $Key 'Empty' 'Recycle Bin and Delivery Optimization cache. Run DISM component cleanup.'
        }
        'Agents' {
            $folder = $Settings.AgentsFolder
            $files = @()
            if ($folder -and (Test-Path -LiteralPath $folder -PathType Container)) {
                $files = @(Get-ChildItem -LiteralPath $folder -Filter *.msi -File -ErrorAction Stop)
            }
            if (-not $files.Count) { New-BBItem $Key 'No MSI found' $folder }
            foreach ($msi in $files) {
                $sig = Get-AuthenticodeSignature -LiteralPath $msi.FullName
                $hash = (Get-FileHash -LiteralPath $msi.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
                New-BBItem $Key "Install if missing ($($sig.Status) $($sig.SignerCertificate.Subject))" $msi.FullName $hash
            }
        }
        'Office' {
            foreach ($name in 'setup.exe',$Settings.OfficeConfigFile) {
                $file = Join-Path $Settings.OfficeFolder $name
                if (Test-Path -LiteralPath $file -PathType Leaf) {
                    New-BBItem $Key 'Use for Microsoft 365' $file (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
                } else { New-BBItem $Key 'Missing' $file }
            }
        }
        'Bios' { New-BBItem $Key 'Scan at execution' "$($Device.Info.ToolName). Requires AC and BitLocker checks. May force a restart." }
        default { throw "Unrecognized step $Key" }
    }
}

function Get-BBPlan {
    param($Steps,$Settings,$Device)
    foreach ($step in $Steps) {
        Get-BBPlanItems $step.Key $Settings $Device | Sort-Object Action,Target,Identity
    }
}

function Show-BBPlan {
    param($Steps,$Items)
    Write-Host 'READ-ONLY PREVIEW. Nothing will be installed, removed or configured.' -ForegroundColor Cyan
    Write-Host 'Package lists reflect this scan. Online updates, vendor installers and browser cleanup determine their final changes at execution.'
    foreach ($step in $Steps) {
        Write-Section $step.Name
        foreach ($item in $Items) {
            if ($item.Key -eq $step.Key) { Write-Host "  $($item.Action) - $($item.Target)" }
        }
    }
}
