. (Join-Path $PSScriptRoot 'TweakCatalog.ps1')

function Resolve-BBTweakSelection($Settings) {
    $known = @(Get-BBTweakCatalog)
    foreach ($id in @($Settings.TweakIds | Select-Object -Unique)) {
        if (!$id -or $id -notin $known.Id) { throw "Unknown Windows tweak '$id'." }
        if ($id -eq 'DisableCopilot' -and ('Bloatware' -in $Settings.SkipStep -or 'Microsoft.Copilot' -notin $Settings.AppsToRemove)) { continue }
        if ($Settings.doStart -and $id -eq 'DisableStartPhoneLink') { continue }
        if ($Settings.doPrivacy -and $id -eq 'DisableDeliveryOptimization') { continue }
        ($known | Where-Object Id -eq $id).Id
    }
}

# Limit the Store option to the existing cache for this account. Never create,
# truncate or delete a database, change its owner or grant broader access.
function Get-BBStoreRestriction([switch]$Write,[bool]$Block) {
    $path = [Environment]::GetFolderPath('LocalApplicationData')
    foreach ($part in 'Packages','Microsoft.WindowsStore_8wekyb3d8bbwe','LocalState','store.db') {
        $path = Join-Path $path $part
        if (![IO.Directory]::Exists($path) -and ![IO.File]::Exists($path)) { throw 'Store cache unavailable.' }
        if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked Store paths are unsupported.' }
    }
    $rights = [Security.AccessControl.FileSystemRights]::ReadPermissions
    if ($Write) { $rights = $rights -bor [Security.AccessControl.FileSystemRights]::ChangePermissions }
    $file = [IO.FileStream]::new($path,[IO.FileMode]::Open,$rights,[IO.FileShare]::ReadWrite,4096,[IO.FileOptions]::None)
    try {
        $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $security = $file.GetAccessControl()
        if ($security.GetOwner([Security.Principal.SecurityIdentifier]) -ne $sid) { throw 'Unexpected Store cache owner.' }
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,'ReadData','Deny')
        $denies = @($security.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) |
            Where-Object { $_.AccessControlType -eq 'Deny' -and $_.IdentityReference -eq $sid })
        if ($denies.Count -gt 1 -or ($denies.Count -and ($denies[0].IsInherited -or $denies[0].FileSystemRights -ne $rule.FileSystemRights))) {
            throw 'Existing Store access restrictions preserved.'
        }
        if ($Write) {
            if ($Block) { $security.AddAccessRule($rule) } else { $security.RemoveAccessRuleSpecific($rule) }
            $file.SetAccessControl($security)
        } else { [pscustomobject]@{Kind='Store';Value=[int]$denies.Count} }
    } finally { $file.Dispose() }
}

function Read-BBTweakValue($Entry) {
    if ($Entry.Kind -eq 'Store') { return Get-BBStoreRestriction }
    $base = if ($Entry.Path.StartsWith('HKCU\')) { [Microsoft.Win32.Registry]::CurrentUser } else { [Microsoft.Win32.Registry]::LocalMachine }
    $key = $base.OpenSubKey($Entry.Path.Substring(5))
    try {
        if (!$key -or $Entry.Name -notin $key.GetValueNames()) { return [pscustomobject]@{Kind='Absent';Value=$null} }
        $kind = $key.GetValueKind($Entry.Name).ToString()
        if ($kind -notin 'DWord','String','ExpandString') { throw "Unexpected registry type $kind. Value preserved." }
        [pscustomobject]@{Kind=$kind;Value=$key.GetValue($Entry.Name,$null,'DoNotExpandEnvironmentNames')}
    } finally { if ($key) { $key.Dispose() } }
}

function Write-BBTweakValue($Entry,$State) {
    if ($Entry.Kind -eq 'Store') { Get-BBStoreRestriction -Write -Block ([bool]$State.Value); return }
    $base = if ($Entry.Path.StartsWith('HKCU\')) { [Microsoft.Win32.Registry]::CurrentUser } else { [Microsoft.Win32.Registry]::LocalMachine }
    $key = if ($Entry.Name -eq 'Start') { $base.OpenSubKey($Entry.Path.Substring(5),$true) } else { $base.CreateSubKey($Entry.Path.Substring(5)) }
    if (!$key) { throw 'The service key is unavailable.' }
    try {
        if ($State.Kind -eq 'Absent') { $key.DeleteValue($Entry.Name,$false) }
        else { $key.SetValue($Entry.Name,$State.Value,[Microsoft.Win32.RegistryValueKind]$State.Kind) }
    } finally { $key.Dispose() }
}

function Test-BBSameValue($A,$B) {
    ($A.Kind -eq $B.Kind -and [string]$A.Value -ceq [string]$B.Value)
}

function Get-BBTweakBuild {
    [int][Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion','CurrentBuildNumber',0)
}

function Get-BBTweakState($Tweak,$Settings,[int]$Build=(Get-BBTweakBuild)) {
    $reason = ''
    $rows = @()
    if ($Build -lt $Tweak.Min -or ($Tweak.Max -and $Build -gt $Tweak.Max)) { $reason = "Unsupported on build $Build" }
    elseif ($Tweak.Id -eq 'ClearStartAllUsers' -and $Build -eq 26100 -and
        [int][Microsoft.Win32.Registry]::GetValue('HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion','UBR',0) -lt 4770) {
        $reason = 'Start layout requires KB5062660 or later'
    }
    if (!$reason) {
        try {
            foreach ($entry in $Tweak.Values) {
                if ($Settings.doPrivacy -and $entry.Name -in 'AllowTelemetry','Start_TrackProgs','RestrictImplicitInkCollection','RestrictImplicitTextCollection',
                    'SubscribedContent-338393Enabled','SubscribedContent-353694Enabled','SubscribedContent-353696Enabled') { continue }
                $before = Read-BBTweakValue $entry
                $after = [pscustomobject]@{Kind=$entry.Kind;Value=$entry.Value}
                if ($entry.Name -eq 'Start') {
                    if ($before.Kind -ne 'DWord' -or $before.Value -notin 2,3,4) { throw 'Windows AI service unavailable' }
                    if ($before.Value -eq 4) { $after.Value = 4 }
                }
                if ($entry.Name -eq 'AllowTelemetry' -and $before.Kind -eq 'DWord' -and $before.Value -eq 0) { $after.Value = 0 }
                if ($entry.Name -eq 'SettingsPageVisibility' -and $before.Value) {
                    if ($before.Value -notmatch '^hide:') { throw 'Existing Settings visibility policy preserved' }
                    $after.Value = if (($before.Value.Substring(5) -split ';') -contains 'home') { $before.Value }
                        else { $before.Value.TrimEnd(';') + ';home' }
                }
                $rows += [pscustomobject]@{Entry=$entry;Before=$before;After=$after;Changed=!(Test-BBSameValue $before $after)}
            }
        } catch { $reason = $_.Exception.Message; $rows = @() }
    }
    $count = @($rows | Where-Object Changed).Count
    $label = if ($reason) { $reason } elseif (!$count) { 'Already set' } elseif ($count -eq $rows.Count) { 'Available' } else { 'Partly set' }
    [pscustomobject]@{Label=$label;Reason=$reason;Rows=$rows;Count=$count}
}

function Get-BBTweakPlan($Settings) {
    $ids = @(Resolve-BBTweakSelection $Settings)
    foreach ($t in Get-BBTweakCatalog) {
        if ($t.Id -notin $ids) { continue }
        $state = Get-BBTweakState $t $Settings
        if ($state.Reason) { New-BBItem Tweaks 'Skip' "$($t.Name) - $($state.Reason)" $t.Id; continue }
        foreach ($row in $state.Rows) {
            $action = if ($row.Changed) { 'Set' } else { 'Already set' }
            $key = "$($row.Entry.Path)\$($row.Entry.Name)"
            New-BBItem Tweaks $action (Format-BBTweakTarget $t $row) "$($t.Id)|$key"
        }
    }
}

function Get-BBTweakBackup {
    $folder = Get-BBStateFolder
    if (!$folder) { return }
    $path = Join-Path $folder 'tweaks.json'
    if (![IO.File]::Exists($path)) { return }
    Assert-BBStatePath $path
    $data = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($path)) -ErrorAction Stop
    if ($data.Schema -ne 1 -or !$data.RunId) { throw 'Unsupported Windows tweaks backup.' }
    $data
}

function Initialize-BBPinLayout([string]$Path) {
    $folder = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    if ($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected layout directory.' }
    $json = '{"applyOnce":true,"pinnedList":[]}'
    if (![IO.File]::Exists($Path)) {
        $stream = [IO.File]::Open($Path,'CreateNew','Write','None')
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($json)
            $stream.Write($bytes,0,$bytes.Length)
        } finally { $stream.Dispose() }
    }
    if (([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint) -or [IO.File]::ReadAllText($Path) -cne $json) {
        throw 'Unexpected Start layout file. Existing file preserved.'
    }
}

function Invoke-BBTweaks($Run) {
    $settings = $Run.Settings
    $ids = @(Resolve-BBTweakSelection $settings)
    $backup = Get-BBTweakBackup
    if (!$backup -or $backup.RunId -ne $Run.RunId) {
        $backup = [pscustomobject]@{Schema=1;RunId=$Run.RunId;Created=[DateTime]::Now.ToString('s');Changes=@()}
    }
    foreach ($t in Get-BBTweakCatalog) {
        if ($t.Id -notin $ids) { continue }
        try {
            $state = Get-BBTweakState $t $settings
            if ($state.Reason) { Add-BBDetail "Skipped $($t.Name) - $($state.Reason)"; continue }
            if (!$state.Count) { Add-BBDetail "Already set - $($t.Name)"; continue }
            $pending = @()
            foreach ($row in $state.Rows) {
                if (!$row.Changed) { continue }
                $key = "$($row.Entry.Path)\$($row.Entry.Name)"
                $identity = "$($t.Id)|$key"
                $plan = @($Run.Items | Where-Object { $_.Key -eq 'Tweaks' -and $_.Identity -eq $identity })
                if ($plan.Count -ne 1 -or $plan[0].Action -ne 'Set' -or $plan[0].Target -cne (Format-BBTweakTarget $t $row)) {
                    throw "$key changed since preview. Scan again."
                }
                if (!($backup.Changes | Where-Object Identity -eq $identity)) {
                    $backup.Changes += [pscustomobject]@{Id=$t.Id;Identity=$identity;Before=$row.Before;After=$row.After}
                }
                $pending += $row
            }
            Write-BBPrivateFile 'tweaks.json' $backup
            if ($t.Id -eq 'ClearStartAllUsers') { Initialize-BBPinLayout $t.Values[0].Value }
            foreach ($row in $pending) {
                if (!(Test-BBSameValue (Read-BBTweakValue $row.Entry) $row.Before)) { throw 'Value changed during setup. Scan again.' }
                Write-BBTweakValue $row.Entry $row.After
                if (!(Test-BBSameValue (Read-BBTweakValue $row.Entry) $row.After)) { throw "Verification failed for $($row.Entry.Name)." }
            }
            Add-BBDetail "Verified $($pending.Count) change(s) - $($t.Name). $($t.Warning)"
        } catch {
            Add-BBDetail "Failed - $($t.Name) - $($_.Exception.Message)"
            Set-Failure "$($t.Id) - $($_.Exception.Message)"
        }
    }
}

# Never use a path or command supplied by a backup. Match each row against
# the built-in catalog and leave later policy or user changes alone.
function Restore-BBTweaks([string]$RunId,[switch]$Preview) {
    $backup = Get-BBTweakBackup
    if (!$backup -or !$backup.Changes.Count) { throw 'No Windows tweaks to restore for this account.' }
    if ($RunId -and $backup.RunId -ne $RunId) { throw 'The backup changed. Review it again.' }
    $catalog = @(Get-BBTweakCatalog)
    $errors = 0
    $changes = @($backup.Changes)
    [array]::Reverse($changes)
    foreach ($item in $changes) {
        try {
            $t = $catalog | Where-Object Id -eq $item.Id
            $entry = @($t.Values | Where-Object { "$($t.Id)|$($_.Path)\$($_.Name)" -ceq $item.Identity })
            if ($entry.Count -ne 1) { throw 'Unknown backup entry' }
            $value = Read-BBTweakValue $entry[0]
            if (Test-BBSameValue $value $item.Before) { $result = 'Already restored' }
            elseif (!(Test-BBSameValue $value $item.After)) { throw 'Changed since setup. Preserved' }
            elseif ($Preview) { $result = 'Would restore' }
            else {
                Write-BBTweakValue $entry[0] $item.Before
                if (!(Test-BBSameValue (Read-BBTweakValue $entry[0]) $item.Before)) { throw 'Restore verification failed' }
                $result = 'Restored'
            }
            if (!$Preview) {
                $backup.Changes = @($backup.Changes | Where-Object Identity -ne $item.Identity)
                Write-BBPrivateFile 'tweaks.json' $backup
            }
            "$result - $($item.Identity)"
        } catch { $errors++; "Skipped $($item.Identity) - $($_.Exception.Message)" }
    }
    if ($errors -and !$Preview) { throw "$errors value(s) could not be restored. Review the remaining backup." }
}

function Format-BBTweakTarget($Tweak,$Row) {
    $old = if ($Row.Before.Kind -eq 'Absent') { 'unset' } else { "$($Row.Before.Kind) $($Row.Before.Value)" }
    "$($Tweak.Name) | $($Row.Entry.Path)\$($Row.Entry.Name) | $old -> $($Row.After.Value) $($Tweak.Warning)"
}
