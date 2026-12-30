# Read-only inventory and portable setup reports. This file is dot-sourced by
# the console and GUI. Do not do work at import time or depend on a PS profile.

function Get-BBWarrantyUrl {
    param([string]$Manufacturer)
    # Vendor forms only. Never submit a serial number in the background.
    switch -Regex ($Manufacturer.Trim()) {
        '^(Dell|Alienware)\b'        { return 'https://www.dell.com/support/contractservices/en-us/' }
        '^(HP|Hewlett[ -]Packard)\b' { return 'https://support.hp.com/us-en/check-warranty' }
        '^Lenovo\b'                   { return 'https://pcsupport.lenovo.com/us/en/warranty-lookup' }
        default                       { return '' }
    }
}

function Get-BBPendingReboot {
    # Any positive signal is enough. If a probe fails we cannot give an all-clear.
    $unknown = $false
    foreach ($path in @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )) {
        try { if (Test-Path -LiteralPath $path -ErrorAction Stop) { return 'Yes' } }
        catch { $unknown = $true }
    }
    try {
        $session = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop
        if ($session.GetValue('PendingFileRenameOperations')) { return 'Yes' }
    }
    catch { $unknown = $true }
    if ($unknown) { return 'Unknown' }
    'No'
}

function Get-BBBatteryHealth {
    # Pair by hardware instance, not enumeration order. This also handles
    # machines with multiple packs of different capacities.
    try {
        $design = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryStaticData -Property InstanceName,DesignedCapacity -ErrorAction Stop)
        $current = @(Get-CimInstance -Namespace root\wmi -ClassName BatteryFullChargedCapacity -Property InstanceName,FullChargedCapacity -ErrorAction Stop)
        $total = 0.0
        $full = 0.0
        foreach ($pack in $design) {
            $match = @($current | Where-Object { $_.InstanceName -eq $pack.InstanceName })
            if ($match.Count -ne 1 -or $pack.DesignedCapacity -le 0 -or $match[0].FullChargedCapacity -le 0) { return 'Unknown' }
            $total += $pack.DesignedCapacity
            $full += $match[0].FullChargedCapacity
        }
        if ($total -gt 0) { return ('{0:0}% of design capacity' -f ($full * 100 / $total)) }
    }
    catch { } # Desktop systems may have no ACPI battery provider.
    try {
        $batteries = @(Get-CimInstance -ClassName Win32_Battery -Property DeviceID -ErrorAction Stop)
        if (!$batteries.Count) { return 'No battery detected' }
    }
    catch { }
    'Unknown'
}

function Get-BBDeviceInfo {
    # Keep providers independent so missing firmware support or a disallowed
    # namespace on one device does not prevent setup or hide other readings.
    $data = [ordered]@{
        ComputerName = $env:COMPUTERNAME
        Manufacturer = 'Unknown'
        Model = 'Unknown'
        SerialNumber = 'Unknown'
        WarrantyUrl = ''
        WindowsEdition = 'Unknown'
        WindowsVersion = 'Unknown'
        WindowsBuild = 'Unknown'
        Activation = 'Unknown'
        Processor = 'Unknown'
        Memory = 'Unknown'
        Storage = 'Unknown'
        BatteryHealth = 'Unknown'
        TPM = 'Unknown'
        SecureBoot = 'Unknown'
        PendingReboot = 'Unknown'
        BitLocker = 'Unknown'
        CollectedAt = [DateTimeOffset]::Now.ToString('o')
    }
    if (!$data.ComputerName) { $data.ComputerName = 'Unknown' }
    try {
        $pc = Get-CimInstance -ClassName Win32_ComputerSystem -Property Manufacturer,Model,TotalPhysicalMemory -ErrorAction Stop
        if ($pc.Manufacturer) { $data.Manufacturer = $pc.Manufacturer.Trim() }
        if ($pc.Model) { $data.Model = $pc.Model.Trim() }
        if ($pc.TotalPhysicalMemory -gt 0) { $data.Memory = '{0:0.#} GB' -f ($pc.TotalPhysicalMemory / 1GB) }
        $data.WarrantyUrl = Get-BBWarrantyUrl $data.Manufacturer
    } catch { }
    try {
        $bios = Get-CimInstance -ClassName Win32_BIOS -Property SerialNumber -ErrorAction Stop
        if ($bios.SerialNumber) { $data.SerialNumber = $bios.SerialNumber.Trim() }
    } catch { }
    try {
        $cpu = Get-CimInstance -ClassName Win32_Processor -Property Name -ErrorAction Stop | Select-Object -First 1
        if ($cpu.Name) { $data.Processor = $cpu.Name.Trim() }
    } catch { }
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -Property Caption,Version,BuildNumber -ErrorAction Stop
        if ($os.Caption) { $data.WindowsEdition = $os.Caption.Trim() }
        if ($os.Version) { $data.WindowsVersion = [string]$os.Version }
        if ($os.BuildNumber) { $data.WindowsBuild = [string]$os.BuildNumber }
    } catch { }
    try {
        $ver = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if ($ver.DisplayVersion) { $data.WindowsVersion = [string]$ver.DisplayVersion }
        if ($null -ne $ver.UBR -and $data.WindowsBuild -ne 'Unknown') { $data.WindowsBuild += ".$($ver.UBR)" }
    } catch { }
    try {
        $drive = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -Property FreeSpace,Size -ErrorAction Stop
        if ($drive.Size -gt 0 -and $null -ne $drive.FreeSpace) {
            $data.Storage = '{0} {1:0.#} GB free of {2:0.#} GB' -f $env:SystemDrive, ($drive.FreeSpace / 1GB), ($drive.Size / 1GB)
        }
    } catch { }
    try {
        # Restrict the projection to status. No keys or key fragments in the report.
        $filter = "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f' AND PartialProductKey IS NOT NULL AND LicenseIsAddon=FALSE"
        $licenses = @(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter $filter -Property LicenseStatus -ErrorAction Stop)
        if ($licenses.LicenseStatus -contains 1) { $data.Activation = 'Activated' }
        elseif ($licenses.Count) { $data.Activation = 'Not activated' }
    } catch { }
    $data.BatteryHealth = Get-BBBatteryHealth
    try {
        $chip = Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftTpm -ClassName Win32_Tpm -Property SpecVersion,IsEnabled_InitialValue -ErrorAction Stop
        if (!$chip) { $data.TPM = 'Not detected' }
        else {
            $state = if ($null -eq $chip.IsEnabled_InitialValue) { 'Unknown' } elseif ($chip.IsEnabled_InitialValue) { 'Enabled' } else { 'Disabled' }
            $version = ([string]$chip.SpecVersion -split ',')[0].Trim()
            $data.TPM = "$version $state".Trim()
        }
    } catch { }
    try {
        $secure = Confirm-SecureBootUEFI -ErrorAction Stop
        if ($secure -eq $true) { $data.SecureBoot = 'Enabled' }
        elseif ($secure -eq $false) { $data.SecureBoot = 'Disabled' }
    } catch [PlatformNotSupportedException] { $data.SecureBoot = 'Unsupported' }
    catch { }
    try {
        $volume = Get-CimInstance -Namespace root\CIMV2\Security\MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$env:SystemDrive'" -Property ProtectionStatus,ConversionStatus -ErrorAction Stop
        if ($volume -and $null -ne $volume.ProtectionStatus) {
            if ($volume.ProtectionStatus -eq 1) { $data.BitLocker = 'Protection on' }
            elseif ($volume.ProtectionStatus -eq 0) {
                $data.BitLocker = if ($volume.ConversionStatus -eq 1) { 'Protection suspended' } else { 'Protection off' }
            }
        }
    } catch { }
    $data.PendingReboot = Get-BBPendingReboot
    [pscustomobject]$data
}

function Get-BBInstalledVersion {
    param([string]$Id, [string]$Name)
    # Display names in Add/Remove Programs can differ from both the WinGet ID
    # and the catalog label. Anchor matches to exclude extensions and updaters.
    $pattern = switch ($Id) {
        'Google.Chrome'               { '^Google Chrome$' }
        'Mozilla.Firefox'             { '^Mozilla Firefox(?: \((?:x64|x86|arm64)(?: [^)]+)?\))?$' }
        'Adobe.Acrobat.Reader.64-bit' { '^Adobe (?:Acrobat )?Reader(?: DC)?(?: \(64-bit\))?$' }
        '7zip.7zip'                   { '^7-Zip(?: \d+(?:\.\d+)+)?(?: \([^)]+\))?$' }
        'Microsoft.VisualStudioCode'  { '^Microsoft Visual Studio Code(?: \(User\))?$' }
        'Zoom.Zoom'                   { '^Zoom(?: Workplace)?(?: \((?:64-bit|32-bit)\))?$' }
        'VideoLAN.VLC'                { '^VLC media player$' }
        'Git.Git'                     { '^Git(?: version \S+)?$' }
        'Python.Python.3.14'          { '^Python 3\.14(?:\.\d+)?(?: \((?:64-bit|32-bit|ARM64)\))?$' }
        'Dell.CommandUpdate'          { '^Dell (?:Command \| |Command )Update(?: for Windows Universal)?$' }
        'Lenovo.SystemUpdate'         { '^Lenovo System Update$' }
        default {
            if ([string]::IsNullOrWhiteSpace($Name)) { return '' }
            '^' + [regex]::Escape($Name.Trim()) + '$'
        }
    }

    foreach ($root in @('HKLM:\SOFTWARE', 'HKLM:\SOFTWARE\WOW6432Node', 'HKCU:\SOFTWARE')) {
        if ($Id -eq 'Adobe.Acrobat.Reader.64-bit' -and $root -like '*WOW6432Node') { continue }
        $path = "$root\Microsoft\Windows\CurrentVersion\Uninstall\*"
        $apps = Get-ItemProperty -Path $path -Name DisplayName,DisplayVersion -ErrorAction SilentlyContinue
        foreach ($app in $apps) {
            $display = ([string]$app.DisplayName).Trim()
            $version = ([string]$app.DisplayVersion).Trim()
            if (!$version) { continue }
            if ($display -match $pattern) { return $version }
            # Unified 64-bit Acrobat and Reader share the same display name.
            # Adobe documents SCAPackageLevel=1 for the Reader package.
            if ($Id -eq 'Adobe.Acrobat.Reader.64-bit' -and $display -match '^Adobe Acrobat(?: DC)? \(64-bit\)$') {
                $adobe = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Adobe\Adobe Acrobat\DC\Installer' -Name SCAPackageLevel -ErrorAction SilentlyContinue
                if ($adobe.SCAPackageLevel -eq 1) { return $version }
            }
        }
    }
    return ''
}

function Get-BBOfficeVersion {
    # Microsoft 365 Apps only. Project, Visio and perpetual Office products can
    # also install Click-to-Run. VersionToReport is not installed inventory.
    $key = 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Inventory\Office\16.0'
    $office = Get-ItemProperty -LiteralPath $key -Name OfficeProductReleaseIds,OfficePackageVersion -ErrorAction SilentlyContinue
    $products = @($office.OfficeProductReleaseIds) -join ','
    $version = ([string]$office.OfficePackageVersion).Trim()
    if ($products -match '\bO365(?:Business|ProPlus|HomePrem|SmallBusPrem)[A-Za-z0-9]*Retail\b' -and $version -match '^\d+\.\d+\.\d+\.\d+$') {
        return $version
    }
    return ''
}

function ConvertTo-BBDeliveryData {
    param([Parameter(Mandatory)]$Run)
    # Explicitly project both nested levels. Never include runner state, input
    # options, credentials or arbitrary device/step properties in either format.
    $device = [ordered]@{}
    foreach ($field in @('ComputerName','Manufacturer','Model','SerialNumber','WindowsEdition','WindowsVersion',
            'WindowsBuild','Activation','Processor','Memory','Storage','BatteryHealth','TPM','SecureBoot',
            'PendingReboot','BitLocker','CollectedAt')) {
        $value = [string]$Run.Device.$field
        $device[$field] = if ([string]::IsNullOrWhiteSpace($value)) { 'Unknown' } else { $value.Trim() }
    }
    # Do not trust links from a restored state file.
    $device.WarrantyUrl = Get-BBWarrantyUrl $device.Manufacturer
    $steps = @(foreach ($step in $Run.Steps) {
        if ($null -eq $step) { continue }
        [pscustomobject][ordered]@{
            Key = [string]$step.Key
            Name = [string]$step.Name
            Status = [string]$step.Status
            Message = [string]$step.Message
            Started = [string]$step.Started
            Finished = [string]$step.Finished
            Details = @($step.Details | Where-Object { $_ -is [string] -and ![string]::IsNullOrWhiteSpace($_) })
            Warnings = @($step.Warnings | Where-Object { $_ -is [string] -and ![string]::IsNullOrWhiteSpace($_) })
        }
    })
    [pscustomobject][ordered]@{
        RunId = ([guid]$Run.RunId).ToString('D')
        Technician = [string]$Run.Technician
        Started = [string]$Run.Started
        Updated = [string]$Run.Updated
        Status = [string]$Run.Status
        Message = [string]$Run.Message
        RebootRequired = [bool]$Run.RebootRequired
        LogPath = [string]$Run.LogPath
        Device = [pscustomobject]$device
        Steps = $steps
    }
}

function ConvertTo-BBReportText {
    param($Text)
    [Net.WebUtility]::HtmlEncode([string]$Text)
}

function Format-BBReportTime {
    param([string]$Text)
    if (!$Text) { return 'Unavailable' }
    try { [DateTimeOffset]::Parse($Text).ToString('MMM d, yyyy HH:mm zzz') }
    catch { 'Unavailable' }
}

function Get-BBReportBadge {
    param([string]$Status)
    $color = switch ($Status) {
        'Completed' { 'good' }
        'Failed'    { 'bad' }
        'Stopped'   { 'bad' }
        'Pending'   { 'neutral' }
        'Running'   { 'neutral' }
        default     { 'warn' }
    }
    $label = switch ($Status) {
        'RebootRequired' { 'Restart required' }
        'RebootPending'  { 'Restart pending' }
        'Attention'      { 'Needs attention' }
        ''               { 'Unknown' }
        default          { $Status }
    }
    '<span class="badge {0}">{1}</span>' -f $color, (ConvertTo-BBReportText $label)
}

function New-BBDeliveryHtml {
    param([Parameter(Mandatory)]$Report)
    $device = $Report.Device
    $name = ConvertTo-BBReportText $device.ComputerName
    $statusBadge = Get-BBReportBadge $Report.Status
    $completed = @($Report.Steps | Where-Object { $_.Status -eq 'Completed' }).Count
    $attention = @($Report.Steps | Where-Object { $_.Status -in 'Failed','Warning','Review' -or $_.Warnings.Count }).Count
    $notes = @(
        if ($Report.Message) { '<p>{0}</p>' -f (ConvertTo-BBReportText $Report.Message) }
        if ($Report.RebootRequired -or $Report.Status -eq 'RebootRequired' -or $device.PendingReboot -eq 'Yes') {
            '<p class="callout">Restart Windows, then verify the remaining setup steps.</p>'
        }
    ) -join ''
    $overview = [ordered]@{
        Hardware = [ordered]@{ Manufacturer='Manufacturer'; Model='Model'; SerialNumber='Serial number'; Processor='Processor'; Memory='Memory'; Storage='System drive'; BatteryHealth='Battery health' }
        Windows = [ordered]@{ WindowsEdition='Edition'; WindowsVersion='Version'; WindowsBuild='Build'; Activation='Activation'; BitLocker='BitLocker'; TPM='TPM'; SecureBoot='Secure Boot'; PendingReboot='Restart pending' }
    }
    $panels = foreach ($section in $overview.GetEnumerator()) {
        '<section class="panel"><h2>{0}</h2><dl>' -f $section.Key
        foreach ($field in $section.Value.GetEnumerator()) {
            '<div><dt>{0}</dt><dd>{1}</dd></div>' -f $field.Value, (ConvertTo-BBReportText $device.($field.Key))
        }
        '</dl>'
        if ($section.Key -eq 'Hardware' -and $device.WarrantyUrl) {
            '<a rel="noreferrer" href="{0}">Check manufacturer warranty &#8599;</a>' -f (ConvertTo-BBReportText $device.WarrantyUrl)
        }
        '</section>'
    }
    $items = foreach ($step in $Report.Steps) {
        $title = if ($step.Name) { $step.Name } elseif ($step.Key) { $step.Key } else { 'Setup step' }
        '<li class="step"><div class="row"><h3>{0}</h3>{1}</div>' -f (ConvertTo-BBReportText $title), (Get-BBReportBadge $step.Status)
        if ($step.Message) { '<p>{0}</p>' -f (ConvertTo-BBReportText $step.Message) }
        if ($step.Details.Count -or $step.Warnings.Count) {
            '<ul>'
            foreach ($warning in $step.Warnings) { '<li class="warning"><strong>Warning</strong> &middot; {0}</li>' -f (ConvertTo-BBReportText $warning) }
            foreach ($detail in $step.Details) { '<li>{0}</li>' -f (ConvertTo-BBReportText $detail) }
            '</ul>'
        }
        '</li>'
    }
    if (!$items) { $items = '<li class="step">No setup steps recorded.</li>' }
    $technician = if ($Report.Technician) { ' &middot; Prepared by {0}' -f (ConvertTo-BBReportText $Report.Technician) }
    $log = if ($Report.LogPath) { '<br>Log &middot; {0}' -f (ConvertTo-BBReportText $Report.LogPath) }
    @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>$name &middot; Setup report</title>
<style>
* { box-sizing:border-box }
body { margin:0; background:#eef3f6; color:#1a3144; font:15px/1.48 "Segoe UI",Arial,sans-serif; overflow-wrap:anywhere }
main { max-width:950px; margin:28px auto; padding:36px 42px; background:white; border-top:6px solid #00796e }
h1,h2,h3,p,dl,dd,ol { margin:0 }
header { padding-bottom:22px }
.kicker { color:#086e66; font-weight:700; text-transform:uppercase; font-size:12px; letter-spacing:1.7px }
h1 { font-size:2.25em; letter-spacing:-.03em; line-height:1.25; padding:8px 0 }
h2 { font-size:1.18em; margin-bottom:8px }
h3 { font-size:1.04em }
.row { display:flex; align-items:center; justify-content:space-between; gap:12px }
small,footer,dt,.step p { color:#526779 }
.badge { font-size:.82em; font-weight:600; border-radius:6px; padding:4px 10px; white-space:nowrap; border:1px solid }
.good { color:#056654; background:#e8f8f2; border-color:#a9d7ca }
.warn,.callout { color:#855314; background:#fff5df; border-color:#e5c48a }
.bad { color:#a32831; background:#fff2f1; border-color:#edb9bc }
.neutral { color:#40596e; background:#f0f5f9; border-color:#cbd7e3 }
header p { margin-top:10px }
.callout { border-left:4px solid #ba7f17; padding:8px 12px }
.overview { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:16px }
.panel { border:1px solid #ccdae3; border-radius:10px; padding:16px 18px }
dl div { display:grid; grid-template-columns:37% 1fr; border-top:1px solid #e5ecf1; padding:6px 0; font-size:.92em }
dd { font-weight:600 }
a { display:inline-block; color:#086e66; font-weight:600; font-size:.92em; margin-top:9px }
.summary { margin:24px 0 4px; border-bottom:2px solid #25445d }
.summary h2 { margin-bottom:5px }
ol { list-style:none; padding:0 }
.step { border-bottom:1px solid #dbe6ed; padding:12px 0 }
.step p,.step ul { margin-top:4px; font-size:.94em; white-space:pre-wrap }
.step ul { padding-left:20px; margin-bottom:0 }
.warning { color:#87510a }
footer { margin-top:20px; font-size:.83em }
@media screen and (max-width:700px) {
  main { margin:0; padding:22px 16px }
  .overview { grid-template-columns:1fr }
  .row { flex-wrap:wrap; gap:6px }
  h1 { font-size:1.7em }
}
@page { margin:14mm }
@media print {
  body { background:white; font-size:10pt }
  main { margin:0; padding:12px 0; max-width:none }
  .panel,.step,header,footer { break-inside:avoid }
  h2,.summary { break-after:avoid }
  .panel { padding:8px 10px }
  .step,dl div { padding:4px 0 }
  .summary { margin-top:14px }
}
</style>
</head>
<body>
<main>
<header>
<div class="kicker">BloatBlaster &nbsp; / &nbsp; Setup report</div>
<div class="row"><h1>$name</h1>$statusBadge</div>
<small>Started $(Format-BBReportTime $Report.Started) &middot; Updated $(Format-BBReportTime $Report.Updated)$technician</small>
$notes
</header>
<div class="overview">$($panels -join '')</div>
<section>
<div class="row summary"><h2>Setup steps</h2><small>$completed of $($Report.Steps.Count) completed &middot; $attention to review</small></div>
<ol>$($items -join '')</ol>
</section>
<footer>
Device checked $(Format-BBReportTime $device.CollectedAt)<br>
Run &middot; $(ConvertTo-BBReportText $Report.RunId)$log
</footer>
</main>
</body>
</html>
"@
}

function Write-BBDeliveryReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Run,
        [Parameter(Mandatory)][string]$Folder
    )
    $report = ConvertTo-BBDeliveryData -Run $Run
    $html = New-BBDeliveryHtml -Report $report
    $json = ConvertTo-Json -InputObject $report -Depth 6
    $outputFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Folder)
    [void][IO.Directory]::CreateDirectory($outputFolder)
    $basePath = [IO.Path]::Combine($outputFolder, "BloatBlaster_$($report.RunId)")
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText("$basePath.json", $json, $encoding)
    [IO.File]::WriteAllText("$basePath.html", $html, $encoding)
    "$basePath.html"
}
