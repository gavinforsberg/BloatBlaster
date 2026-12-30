# Same logic as Get-SmartAppControlState in the script: On, Evaluation, Off or NotAvailable
function Get-SmartAppControlState {
    try {
        switch ((Get-MpComputerStatus -ErrorAction Stop).SmartAppControlState) {
            'On'   { return 'On' }
            'Eval' { return 'Evaluation' }
            'Off'  { return 'Off' }
        }
    }
    catch { }
    $value = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    switch ($value) { 0 { 'Off' } 1 { 'On' } 2 { 'Evaluation' } default { 'NotAvailable' } }
}

# Same idea as Get-McAfeeSoftware in the script: installed McAfee apps and Store packages
function Get-McAfeeSoftware {
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($key in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                     'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
                     'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue |
            Get-ItemProperty -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and ($_.DisplayName -match '(?i)McAfee|\bTrue\s*Key\b' -or $_.Publisher -match '(?i)McAfee') } |
            ForEach-Object { $names.Add([string]$_.DisplayName) }
    }
    try {
        Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.Name -match '(?i)McAfee' } |
            ForEach-Object { $names.Add([string]$_.Name) }
    }
    catch { }
    @($names | Sort-Object -Unique)
}

# Called in a worker runspace. Failed probes must never be reported as healthy.
function Get-BBWorkstation {
    param($VendorCatalog)
    $device = Get-BBDeviceInfo
    $extra = @{
        Sac = Get-SmartAppControlState
        McAfee = @(Get-McAfeeSoftware)
        Defender = 'Unknown'; Firewall = 'Unknown'; Internet = 'Unknown'; PowerLine = 'Unknown'
        BiosVersion = 'Unknown'; BiosDate = 'Unknown'; ToolInfo = 'No supported manufacturer detected'
    }
    try {
        $bios = Get-CimInstance Win32_BIOS -ErrorAction Stop | Select-Object -First 1
        if ($bios.SMBIOSBIOSVersion) { $extra.BiosVersion = $bios.SMBIOSBIOSVersion.Trim() }
        if ($bios.ReleaseDate) { $extra.BiosDate = $bios.ReleaseDate.ToString('yyyy-MM-dd') }
    } catch { }
    try {
        $power = [Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus
        if ($power -eq 'Online') { $extra.PowerLine = 'Connected' }
        if ($power -eq 'Offline') { $extra.PowerLine = 'On battery' }
    } catch { }
    try {
        $profiles = @(Get-NetConnectionProfile -ErrorAction Stop)
        $extra.Internet = if ('Internet' -in $profiles.IPv4Connectivity -or 'Internet' -in $profiles.IPv6Connectivity) {
            'Connected'
        } else { 'No internet detected' }
    } catch { }
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($null -ne $mp.RealTimeProtectionEnabled) {
            $extra.Defender = if ($mp.RealTimeProtectionEnabled) { 'Enabled' } else { 'Disabled' }
        }
    } catch { }
    try {
        $fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        if ($fw.Count) { $extra.Firewall = ($fw | ForEach-Object { "$($_.Name) $($_.Enabled)" }) -join ', ' }
    } catch { }
    foreach ($entry in $VendorCatalog.Values) {
        if ($device.Manufacturer -notmatch $entry.Match) { continue }
        $extra.ToolInfo = "$($entry.ToolName) - no signed installation found"
        try {
            $exe = switch ($entry.Drivers) {
                'DCU' { Find-DellCommandUpdate }
                'LSU' { Find-LenovoSystemUpdate }
                'HPIA' { Find-HPImageAssistant }
            }
            if ($exe) { $extra.ToolInfo = "$($entry.ToolName) $([Diagnostics.FileVersionInfo]::GetVersionInfo($exe).FileVersion) (verified)" }
        } catch { $extra.ToolInfo = "$($entry.ToolName) - unable to verify" }
        break
    }
    $device | Add-Member -NotePropertyMembers $extra -PassThru
}

function Get-BBDriverOffers {
    $session = New-Object -ComObject Microsoft.Update.Session -ErrorAction Stop
    $session.ClientApplicationID = 'BloatBlaster inventory'
    $searcher = $session.CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Driver'")
    if ($result.ResultCode -ne 2) { throw 'Windows Update did not return a complete inventory.' }
    foreach ($update in $result.Updates) {
        $kind = switch -Regex ($update.Title) {
            '\b(BIOS|UEFI)\b' { 'BIOS'; break }
            '\bFirmware\b'    { 'Firmware'; break }
            default           { 'Driver' }
        }
        [pscustomobject]@{ Kind = $kind; Title = $update.Title }
    }
}

# Only pair a report with its own HTML sibling. Ignore paths embedded in the JSON.
function Get-BBReportHistory {
    param([string[]]$Folders)
    foreach ($folder in ($Folders | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not [IO.Directory]::Exists($folder)) { continue }
        foreach ($file in (Get-ChildItem -LiteralPath $folder -File -Filter 'BloatBlaster_*.json' -ErrorAction SilentlyContinue)) {
            if ($file.Length -gt 8MB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            try {
                $report = [IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json -ErrorAction Stop
                $id = ([guid]$report.RunId).ToString('D')
                if ($file.BaseName -ne "BloatBlaster_$id" -or -not $report.Device.ComputerName) { continue }
                $html = [IO.Path]::ChangeExtension($file.FullName, 'html')
                $when = ([DateTimeOffset]$report.Updated).ToLocalTime()
                [pscustomobject]@{
                    Date = $when.ToString('yyyy-MM-dd HH:mm')
                    Stamp = $when
                    Computer = $report.Device.ComputerName
                    Model = "$($report.Device.Model)  /  $($report.Device.SerialNumber)"
                    Status = $report.Status
                    Message = $report.Message
                    Path = if ([IO.File]::Exists($html)) { $html } else { '' }
                }
            } catch { continue }
        }
    }
}
