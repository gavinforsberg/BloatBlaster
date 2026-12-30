# Windows PowerShell 5.1. Dot-sourcing this file does not create any state.
function Get-BBStateFolder {
    param([switch]$Create)
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $folder = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) "BloatBlaster-State-$sid"
    if (-not [IO.Directory]::Exists($folder)) {
        if (-not $Create) { return }
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($id in 'S-1-5-18','S-1-5-32-544') {
            $principal = [Security.Principal.SecurityIdentifier]::new($id)
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $principal, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        }
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        [void][IO.Directory]::CreateDirectory($folder, $acl)
    }
    Assert-BBStatePath $folder
    $folder
}

function Assert-BBStatePath {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Setup state cannot use a linked path.' }
    $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $trusted = 'S-1-5-18','S-1-5-32-544'
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted) {
        throw 'Setup state requires an administrator-owned path.'
    }
    foreach ($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted) {
            throw 'Setup state requires a private administrator-only folder.'
        }
    }
}

function Get-BBLastRun {
    $folder = Get-BBStateFolder
    if (-not $folder) { return }
    $path = Join-Path $folder 'latest.json'
    if (-not [IO.File]::Exists($path)) { return }
    Assert-BBStatePath $path
    $run = [IO.File]::ReadAllText($path) | ConvertFrom-Json -ErrorAction Stop
    if ($run.Schema -ne 1 -or $run.Machine -ne $env:COMPUTERNAME -or
        $run.UserSid -ne [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) {
        throw 'The saved run does not match this device, account or workflow format.'
    }
    $run
}

function Update-BBRunFlags {
    param($Run)
    $states = @($Run.Steps | ForEach-Object { $_.Status })
    $Run.CanRetry = ('Failed' -in $states)
    $Run.CanResume = ($Run.RebootRequired -or 'Pending' -in $states -or 'Running' -in $states -or 'RebootPending' -in $states)
    if ($Run.Steps | Where-Object { $_.Key -eq 'RestorePoint' -and $_.Status -eq 'Failed' }) {
        $Run.CanResume = $false
    }
}

function Save-BBRun {
    param($Run)
    Update-BBRunFlags $Run
    $Run.Updated = [DateTime]::Now.ToString('o')
    Write-BBPrivateFile 'latest.json' $Run
}

function Write-BBPrivateFile {
    param([string]$Name,$Data)
    $folder = Get-BBStateFolder -Create
    $path = Join-Path $folder $Name
    $temp = Join-Path $folder ([guid]::NewGuid().ToString('N') + '.tmp')
    $body = $Data | ConvertTo-Json -Depth 12 -Compress
    try {
        [IO.File]::WriteAllText($temp, $body, [Text.UTF8Encoding]::new($false))
        # Files created under an elevated token can be owned by the named user.
        $acl = Get-Acl -LiteralPath $temp -ErrorAction Stop
        $acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $temp -AclObject $acl -ErrorAction Stop
        Assert-BBStatePath $temp
        if ([IO.File]::Exists($path)) {
            Assert-BBStatePath $path
            [IO.File]::Replace($temp, $path, [System.Management.Automation.Language.NullString]::Value)
        } else { [IO.File]::Move($temp,$path) }
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

function Get-BBBootId {
    $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    if (-not $boot) { throw 'Cannot verify when Windows last started.' }
    $boot.ToUniversalTime().ToString('yyyyMMddHHmmss')
}

function Get-BBSelectedSteps {
    param($Settings)
    $catalog = [ordered]@{
        RestorePoint='System Restore point'
        WinGet='WinGet'
        WindowsUpdate='Windows Update'
        Bloatware='Targeted application removal'
        McAfee='McAfee removal'
        VendorBloat='Manufacturer bloatware'
        SmartAppControl='Smart App Control'
        Apps='Application installs and upgrades'
        Drivers='Driver and firmware updates'
        Power='Power settings'
        Startup='Startup apps'
        Tweaks='Windows tweaks'
        StartMenu='Start menu'
        Privacy='Privacy settings'
        Taskbar='Taskbar pins'
        TimeZone='Time zone'
        DiskCleanup='Disk Cleanup'
        Agents='Management agents'
        Office='Microsoft 365'
        Bios='BIOS update'
    }
    if ($Settings.UpdateScope -eq 'Drivers') { $catalog.Drivers = 'Driver updates' }
    if ($Settings.UpdateScope -eq 'Firmware') { $catalog.Drivers = 'Firmware updates' }
    $choices = @{
        McAfee=$Settings.doMcAfee; VendorBloat=$Settings.doVendorBloat
        SmartAppControl=$Settings.doSac; Drivers=$Settings.doDrivers
        Tweaks=([bool]$Settings.TweakIds.Count); StartMenu=$Settings.doStart
        Privacy=$Settings.doPrivacy; Taskbar=$Settings.doTaskbar; TimeZone=$Settings.doTimeZone
        Office=$Settings.doOffice; Bios=$Settings.doBios
    }
    foreach ($key in $catalog.Keys) {
        if ($key -in $Settings.SkipStep -or ($choices.ContainsKey($key) -and -not $choices[$key])) { continue }
        [pscustomobject]@{ Key=$key; Name=$catalog[$key]; Status='Pending'; Started=''; Finished=''
            Message=''; Details=@(); Warnings=@(); Attempts=0 }
    }
}

function Get-BBWork {
    param($Run, [switch]$Retry, [string]$BootId)
    if ($Run.RebootRequired -and $Run.BootId -eq $BootId) {
        throw 'Restart Windows before continuing this run.'
    }
    if ($Run.BootId -ne $BootId) {
        $Run.RebootRequired = $false
        $Run.BootId = $BootId
    }
    foreach ($step in $Run.Steps) {
        if ($step.Status -eq 'Running') {
            if ($step.Key -in 'Bios','Drivers') {
                $step.Status = 'Review'
                $step.Message = 'Interrupted update. Verify vendor history and BitLocker before continuing.'
                $Run.UpdateReview = $true
            } else {
                $step.Status = 'Pending'
                $step.Message = 'Interrupted before completion.'
            }
        }
        if ($Retry) {
            if ($step.Status -eq 'Failed') { $step }
        } elseif ($step.Status -in 'Pending','RebootPending') { $step }
    }
}

function Get-BBOutcome {
    param($Run, [bool]$Stopped)
    Update-BBRunFlags $Run
    if ($Stopped) { return 'Stopped' }
    if ($Run.RebootRequired) { return 'RebootRequired' }
    if ($Run.CanRetry) { return 'Failed' }
    if ($Run.CanResume -or @($Run.Steps | Where-Object { $_.Status -ne 'Completed' }).Count) { return 'Attention' }
    'Completed'
}
