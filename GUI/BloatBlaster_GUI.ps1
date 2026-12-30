#Requires -Version 5.1
<#
.SYNOPSIS
    BloatBlaster GUI - a front end for the BloatBlaster new-PC setup script.

.DESCRIPTION
    Lets a technician pick steps, optional apps and bloatware to remove, then runs the
    BloatBlaster script unattended (-Unattended) and streams its output live.

    The app lists (optional software, required apps, bloatware) are read straight from the
    BloatBlaster script, so editing the lists in the script is all that's needed.

    Keep this file in the GUI folder below BloatBlaster.ps1 (the repo layout) and launch it
    with BloatBlaster_GUI.cmd, or:
        powershell.exe -ExecutionPolicy Bypass -File .\GUI\BloatBlaster_GUI.ps1
    It re-launches itself elevated if needed. Use -ScriptPath to point at another copy.

.PARAMETER ScriptPath
    Path to the BloatBlaster script. Defaults to the script in the parent directory.

.PARAMETER NoElevate
    Open without elevating (preview only; Run is disabled).
#>
[CmdletBinding()]
param(
    [string]$ScriptPath,
    [switch]$NoElevate
)

$ErrorActionPreference = 'Stop'

#region ---------- Elevation / STA ----------

$psExe = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    "$env:SystemRoot\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
} else {
    "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$isSta = [Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA'

if ((-not $isAdmin -and -not $NoElevate) -or -not $isSta) {
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"")
    if ($ScriptPath) { $relaunch += @('-ScriptPath', "`"$ScriptPath`"") }
    if ($NoElevate)  { $relaunch += '-NoElevate' }
    try {
        if ($isAdmin -or $NoElevate) { Start-Process -FilePath $psExe -ArgumentList $relaunch }
        else                         { Start-Process -FilePath $psExe -ArgumentList $relaunch -Verb RunAs }
    }
    catch {
        Add-Type -AssemblyName PresentationFramework
        [void][System.Windows.MessageBox]::Show("BloatBlaster needs administrator rights.`n`n$($_.Exception.Message)", 'BloatBlaster', 'OK', 'Error')
    }
    exit
}

#endregion

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms
$packageRoot = Split-Path -Parent $PSScriptRoot
. (Join-Path $packageRoot 'Lib\RunState.ps1')
$launcherPath = Join-Path $PSScriptRoot 'Run-Setup.ps1'

#region ---------- Helper types ----------

if (-not ('BloatBlasterGui.Runner' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;

namespace BloatBlasterGui {
    public abstract class Notify : INotifyPropertyChanged {
        public event PropertyChangedEventHandler PropertyChanged;
        protected void Raise(string name) {
            var h = PropertyChanged;
            if (h != null) h(this, new PropertyChangedEventArgs(name));
        }
    }

    public class CheckItem : Notify {
        public string Name { get; set; }
        public string Id { get; set; }
        bool _checked;
        public bool IsChecked { get { return _checked; } set { _checked = value; Raise("IsChecked"); } }
    }

    public class LogLine {
        public string Level { get; set; }
        public string Text { get; set; }
        public string Color { get; set; }
        public string Weight { get; set; }
    }

    public class StepItem : Notify {
        public string Key { get; set; }
        public string Name { get; set; }
        public int Warnings;
        string _state = "pending";
        public string State {
            get { return _state; }
            set { _state = value; Raise("State"); Raise("Glyph"); Raise("Fore"); Raise("Back"); Raise("Tip"); }
        }
        public void Touch() { Raise("Tip"); }
        public string Glyph { get {
            switch (_state) {
                case "running": return "\u25B6";
                case "done":    return "\u2714";
                case "warn":    return "\u26A0";
                case "stopped": return "\u25A0";
                default:        return "\u25CB";
            } } }
        public string Fore { get {
            switch (_state) {
                case "running": return "#1D4ED8";
                case "done":    return "#047857";
                case "warn":    return "#B45309";
                case "stopped": return "#B91C1C";
                default:        return "#6B7280";
            } } }
        public string Back { get {
            switch (_state) {
                case "running": return "#DBEAFE";
                case "done":    return "#D1FAE5";
                case "warn":    return "#FEF3C7";
                case "stopped": return "#FEE2E2";
                default:        return "#F3F4F6";
            } } }
        public string Tip { get {
            return Name + ": " + _state + (Warnings > 0 ? " (" + Warnings + " warning" + (Warnings == 1 ? "" : "s") + ")" : "");
        } }
    }

    // Runs a process and queues its output lines; the UI drains the queue on a timer.
    public class Runner {
        public ConcurrentQueue<string> Lines = new ConcurrentQueue<string>();
        public Process Proc;
        public volatile bool OutputClosed;
        public volatile bool ErrorClosed;

        public void Start(string exe, string args, string workDir) {
            var psi = new ProcessStartInfo(exe, args);
            psi.UseShellExecute = false;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            psi.RedirectStandardInput = true;
            psi.CreateNoWindow = true;
            psi.WorkingDirectory = workDir;
            psi.StandardOutputEncoding = Encoding.UTF8;
            psi.StandardErrorEncoding = Encoding.UTF8;
            Proc = new Process();
            Proc.StartInfo = psi;
            Proc.OutputDataReceived += (s, e) => { if (e.Data == null) OutputClosed = true; else Lines.Enqueue(e.Data); };
            Proc.ErrorDataReceived  += (s, e) => { if (e.Data == null) ErrorClosed = true; else Lines.Enqueue("ERROR: " + e.Data); };
            Proc.Start();
            Proc.StandardInput.Close();   // nothing should ever prompt; EOF instead of hanging
            Proc.BeginOutputReadLine();
            Proc.BeginErrorReadLine();
        }

    }
}
'@
}

#endregion

#region ---------- Script discovery and parsing ----------

# Looks for the setup script in the repo root (parent of GUI\) first, then next to this file.
# Never returns this GUI file itself, whatever it is named.
# Same search order as BloatBlaster.ps1: .\agents next to the script, the folder above it
# (C:\Installs\agents when the download is in C:\Installs\BloatBlaster-main), then C:\Installs\agents.
# Returns the first that exists, else the first candidate.
function Find-AgentsFolder {
    param([string]$ScriptPath)
    $dir = Split-Path -Parent $ScriptPath
    $candidates = @((Join-Path $dir 'agents'))
    $parent = Split-Path -Parent $dir
    if ($parent) { $candidates += Join-Path $parent 'agents' }
    $candidates += 'C:\Installs\agents'
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Container) { return $c }
    }
    $candidates[0]
}

function Find-BloatBlasterScript {
    $here   = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $parent = Split-Path -Parent $here
    $self   = if ($PSCommandPath) { [IO.Path]::GetFullPath($PSCommandPath) } else { '' }
    $dirs   = @($parent, $here) | Where-Object { $_ }

    foreach ($dir in $dirs) {
        foreach ($name in 'BloatBlaster.ps1', 'BloatBlaster_Refactor.ps1', 'BloatBlaster_MSP.ps1') {
            $p = Join-Path $dir $name
            if ((Test-Path -LiteralPath $p -PathType Leaf) -and [IO.Path]::GetFullPath($p) -ne $self) { return $p }
        }
    }
    return $null
}

# Reads the app lists and parameter defaults from the script without running it
function Read-BloatBlasterScript {
    param([string]$Path)

    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw "The script has syntax errors: $($errors[0].Message) (line $($errors[0].Extent.StartLineNumber))" }
    if (-not $ast.ParamBlock) { throw 'The script has no param() block.' }

    $params = @{}
    foreach ($p in $ast.ParamBlock.Parameters) { $params[$p.Name.VariablePath.UserPath] = $p }

    $getDefault = {
        param($name)
        $p = $params[$name]
        if (-not $p -or -not $p.DefaultValue) { return $null }
        try { return $p.DefaultValue.SafeGetValue() } catch { return $null }
    }

    $getHashtables = {
        param($varName)
        $assign = $ast.Find({
                param($n)
                $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
                $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
                $n.Left.VariablePath.UserPath -eq $varName
            }, $true)
        if (-not $assign) { return @() }
        @($assign.Right.FindAll({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true) |
            ForEach-Object { $_.SafeGetValue() })
    }

    # $VendorCatalog = @{ Dell = @{...}; HP = @{...}; ... } (outermost hashtable only)
    $vendorCatalog = $null
    $vendorAssign = $ast.Find({
            param($n)
            $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and
            $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] -and
            $n.Left.VariablePath.UserPath -eq 'VendorCatalog'
        }, $true)
    if ($vendorAssign) {
        $outer = $vendorAssign.Right.Find({ param($n) $n -is [System.Management.Automation.Language.HashtableAst] }, $true)
        try { $vendorCatalog = $outer.SafeGetValue() } catch { $vendorCatalog = $null }
    }

    $bloat = @()
    if ($params['AppsToRemove'] -and $params['AppsToRemove'].DefaultValue) {
        $bloat = @($params['AppsToRemove'].DefaultValue.FindAll({
                    param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) |
                ForEach-Object { $_.Value })
    }

    [pscustomobject]@{
        Path             = (Get-Item -LiteralPath $Path).FullName
        SupportsGui      = $params.ContainsKey('Unattended') -and $params.ContainsKey('SkipStep') -and
                           $params.ContainsKey('SessionId') -and $params.ContainsKey('PlanOnly') -and
                           $params.ContainsKey('Resume') -and $params.ContainsKey('RetryFailed')
        SupportsSac      = $params.ContainsKey('DisableSmartAppControl')
        SupportsStart    = $params.ContainsKey('CleanStartMenu')
        SupportsPrivacy  = $params.ContainsKey('SetPrivacy')
        SupportsVendor   = $params.ContainsKey('RemoveVendorBloat') -and $params.ContainsKey('InstallVendorTool') -and $vendorCatalog
        SupportsDrivers  = $params.ContainsKey('InstallDriverUpdates') -and $params.ContainsKey('UpdateScope')
        SupportsBios     = $params.ContainsKey('InstallBiosUpdate') -and $params.ContainsKey('UpdateScope')
        VendorCatalog    = $vendorCatalog
        SupportsMcAfee   = $params.ContainsKey('RemoveMcAfee') -and $params.ContainsKey('McAfeeCloseBrowsers')
        SupportsW11      = $params.ContainsKey('RunWin11Debloat') -and $params.ContainsKey('Win11DebloatOptions')
        W11Catalog       = @(& $getHashtables 'Win11DebloatCatalog')
        Required         = @(& $getHashtables 'RequiredApps')
        Optional         = @(& $getHashtables 'OptionalSoftware')
        Bloatware        = $bloat
        LogFolder        = & $getDefault 'LogFolder'
        OfficeFolder     = & $getDefault 'OfficeFolder'
        OfficeConfigFile = & $getDefault 'OfficeConfigFile'
        MaxUpdateCycles  = & $getDefault 'MaxUpdateCycles'
    }
}

#endregion

#region ---------- Step definitions (in run order) ----------

# Section = the Write-Section title the script prints when the step starts
$StepDefs = @(
    @{ Key = 'RestorePoint';  Name = 'Restore point';   Section = 'System Restore point';          Box = 'StepRestorePoint' }
    @{ Key = 'WinGet';        Name = 'WinGet';          Section = 'Updating App Installer and verifying WinGet'; Box = 'StepWinGet' }
    @{ Key = 'WindowsUpdate'; Name = 'Windows Update';  Section = 'Windows Update';                Box = 'StepWindowsUpdate' }
    @{ Key = 'Bloatware';     Name = 'Bloatware';       Section = 'Targeted application removal'; Box = 'StepBloatware' }
    @{ Key = 'McAfee';        Name = 'McAfee';          Section = 'McAfee removal';                Box = 'OptMcAfee' }
    @{ Key = 'VendorBloat';   Name = 'Brand bloatware'; Section = 'Manufacturer bloatware*';       Box = 'OptVendorBloat' }
    @{ Key = 'SmartAppControl'; Name = 'Smart App Control'; Section = 'Smart App Control';         Box = 'OptSmartApp' }
    @{ Key = 'Apps';          Name = 'Apps';            Section = 'Application installs*';        Box = 'StepApps' }
    @{ Key = 'Drivers';       Name = 'Drivers & firmware'; Section = 'Driver and firmware updates*'; Box = 'OptVendorDrivers' }
    @{ Key = 'Power';         Name = 'Power';           Section = 'Power settings';                Box = 'StepPower' }
    @{ Key = 'Startup';       Name = 'Startup apps';    Section = 'Disabling startup apps*';      Box = 'StepStartup' }
    @{ Key = 'Win11Debloat';  Name = 'Win11Debloat';    Section = 'Win11Debloat';                  Box = 'OptWin11Debloat' }
    @{ Key = 'StartMenu';     Name = 'Start menu';      Section = 'Start menu';                    Box = 'OptStartMenu' }
    @{ Key = 'Privacy';       Name = 'Privacy';         Section = 'Privacy settings';              Box = 'OptPrivacy' }
    @{ Key = 'Taskbar';       Name = 'Taskbar';         Section = 'Taskbar pins';                  Box = 'OptTaskbar' }
    @{ Key = 'TimeZone';      Name = 'Time zone';       Section = 'Time zone';                     Box = 'OptTimeZone' }
    @{ Key = 'DiskCleanup';   Name = 'Disk Cleanup';    Section = 'Disk Cleanup';                  Box = 'StepDiskCleanup' }
    @{ Key = 'Agents';        Name = 'Agents';          Section = 'Management agents';             Box = 'StepAgents' }
    @{ Key = 'Office';        Name = 'Microsoft 365';   Section = 'Microsoft 365';                 Box = 'OptOffice' }
    @{ Key = 'Bios';          Name = 'BIOS update';     Section = 'BIOS update*';                  Box = 'OptVendorBios' }
)
# Steps the script can skip via -SkipStep (the rest are opt-in switches)
$SkippableSteps = 'WinGet', 'WindowsUpdate', 'Bloatware', 'Apps', 'Power', 'Startup', 'DiskCleanup', 'RestorePoint', 'Agents'

#region ---------- Window and controllers ----------
. (Join-Path $PSScriptRoot 'Inspection.ps1')
. (Join-Path $PSScriptRoot 'Catalog.ps1')
. (Join-Path $PSScriptRoot 'Progress.ps1')
. (Join-Path $PSScriptRoot 'Updates.ps1')
. (Join-Path $PSScriptRoot 'Shell.ps1')
[xml]$xaml = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Shell.xaml'))
$window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
$area = [System.Windows.SystemParameters]::WorkArea
$window.MinWidth  = [Math]::Min($window.MinWidth, $area.Width)
$window.MinHeight = [Math]::Min($window.MinHeight, $area.Height)
$window.Width     = [Math]::Min($window.Width, $area.Width)
$window.Height    = [Math]::Min($window.Height, $area.Height)
$ui = @{}
$xaml.SelectNodes('//*[@*[local-name()="Name"]]') | ForEach-Object {
    $name = $_.Attributes | Where-Object { $_.LocalName -eq 'Name' } | Select-Object -First 1 -ExpandProperty Value
    $ui[$name] = $window.FindName($name)
}

$optItems   = New-Object 'System.Collections.ObjectModel.ObservableCollection[BloatBlasterGui.CheckItem]'
$bloatItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[BloatBlasterGui.CheckItem]'
$w11Items   = New-Object 'System.Collections.ObjectModel.ObservableCollection[BloatBlasterGui.CheckItem]'
$stepItems  = New-Object 'System.Collections.ObjectModel.ObservableCollection[BloatBlasterGui.StepItem]'
$logItems   = New-Object 'System.Collections.ObjectModel.ObservableCollection[BloatBlasterGui.LogLine]'
$ui.W11List.ItemsSource   = $w11Items
$ui.Console.ItemsSource   = $logItems
foreach ($n in 1..10) { [void]$ui.UpdateCycles.Items.Add([int]$n) }

$state = @{
    Script      = $null      # parsed script info
    Runner      = $null
    Running     = $false
    StopRequested = $false
    CloseWhenDone = $false
    Mode        = $null
    SessionId   = $null
    Result      = $null
    LastRun     = $null
    ReportPath  = $null
    Scan        = $null
    Current     = $null      # running StepItem
    DoneCount   = 0
    WarnCount   = 0
    LogFile     = $null
    LastBlank   = $false
    Clock       = New-Object System.Diagnostics.Stopwatch
}

$ui.HostInfo.Text = "$([Environment]::MachineName)  |  $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
if (-not $isAdmin) { $ui.AdminText.Text = 'Not elevated' }
$state.Device = @{ Manufacturer = ''; Model = '' }
$state.SacState = 'Checking'
$ui.CopySpecs.IsEnabled = $ui.CopyComputerName.IsEnabled = $ui.CopySerialNumber.IsEnabled = $false
$state.McAfeeFound = @()
if ($env:BLOATBLASTER_GUI_NOSHOW) {
    $state.Device = @{ Manufacturer = 'Dell'; Model = 'Test PC' }
    $state.SacState = 'Evaluation'
}

#endregion

#region ---------- Device and selection ----------
function Show-DeviceInfo {
    param($Device)
    $state.Device = $state.Facts = $Device
    $ui.CopySpecs.IsEnabled = $ui.CopyComputerName.IsEnabled = $true
    $ui.CopySerialNumber.IsEnabled = [bool]$Device.SerialNumber -and $Device.SerialNumber -ne 'Unknown'
    $state.SacState = if ($Device.Sac) { $Device.Sac } else { 'NotAvailable' }
    $state.McAfeeFound = @($Device.McAfee)
    $ui.DeviceName.Text = "$($Device.Manufacturer) $($Device.Model)"
    $ui.ComputerName.Text = $Device.ComputerName
    $ui.SerialNumber.Text = $Device.SerialNumber
    $ui.DeviceDetail.Text = "$($Device.WindowsEdition) $($Device.WindowsVersion)  /  Build $($Device.WindowsBuild)"
    $ui.CheckedAt.Text = try { 'Checked ' + ([DateTimeOffset]$Device.CollectedAt).ToLocalTime().ToString('t') } catch { '' }
    $ui.DeviceHardware.Text = [string]$Device.Processor
    $ui.Warranty.Visibility = if ($Device.WarrantyUrl -like 'https://*') { 'Visible' } else { 'Collapsed' }
    $ui.Warranty.Tag = $Device.WarrantyUrl
    foreach ($key in 'PendingReboot','Activation','BitLocker','SecureBoot','TPM','PowerLine','Internet','Sac','Defender','Firewall') {
        $value = [string]$Device.$key
        $brush = 'Muted'
        if (($key -eq 'PendingReboot' -and $value -eq 'Yes') -or $value -like '*Disabled' -or
            $value -in 'Not activated','Protection off','Protection suspended','Not detected','No internet detected','On battery') { $brush = 'Warn' }
        if (($key -eq 'PendingReboot' -and $value -eq 'No') -or $value -like '*Enabled' -or
            $value -in 'Activated','Protection on','Connected') { $brush = 'Good' }
        foreach ($prefix in 'Home','Sec') {
            $control = $ui["$prefix$key"]
            if (!$control) { continue }
            $control.Text = if ($value) { $value } else { 'Unknown' }
            $control.Foreground = $window.Resources[$brush]
        }
        if ($ui["Dot$key"]) { $ui["Dot$key"].Fill = $window.Resources[$brush] }
    }
    $ui.HomeMemory.Text = $Device.Memory
    $ui.HomeStorage.Text = $Device.Storage
    $ui.HomeBattery.Text = $Device.BatteryHealth
    $ui.HomeBios.Text = $ui.BiosVersion.Text = $Device.BiosVersion
    $ui.BiosDate.Text = $Device.BiosDate
    $ui.DriverPower.Text = $Device.PowerLine
    $ui.DriverLock.Text = $Device.BitLocker
    $ui.DriverReboot.Text = $Device.PendingReboot
    $ui.ToolInfo.Text = $Device.ToolInfo
    if (!$state.Running) {
        Update-VendorOption
        Update-SacOption
        Update-McAfeeOption
        Update-Summary
    }
}

# Hardware and licensing queries can be slow. Only update WPF controls on the dispatcher.
$deviceTimer = New-Object System.Windows.Threading.DispatcherTimer
$deviceTimer.Interval = [TimeSpan]::FromMilliseconds(300)
$deviceTimer.Add_Tick({
    if (-not $state.Scan.Handle.IsCompleted) { return }
    $deviceTimer.Stop()
    try {
        $data = @($state.Scan.Worker.EndInvoke($state.Scan.Handle))
        if (-not $data.Count) { throw 'No device information was returned.' }
        Show-DeviceInfo $data[-1]
    }
    catch {
        $ui.DeviceName.Text = 'Could not refresh device details'
        $ui.DeviceDetail.Text = $_.Exception.Message
    }
    finally {
        $state.Scan.Worker.Dispose()
        $state.Scan = $null
        $ui.RefreshDevice.IsEnabled = $true
    }
})

function Update-DeviceInfo {
    if ($state.Scan -or $env:BLOATBLASTER_GUI_NOSHOW) { return }
    $worker = [PowerShell]::Create()
    try {
        [void]$worker.AddScript({
            param($root,$catalog)
            . (Join-Path $root 'Lib\Delivery.ps1')
            . (Join-Path $root 'Lib\VendorTools.ps1')
            . (Join-Path $root 'GUI\Inspection.ps1')
            Get-BBWorkstation $catalog
        }).AddArgument($packageRoot).AddArgument($state.Script.VendorCatalog)
        $state.Scan = @{ Worker = $worker; Handle = $worker.BeginInvoke() }
        $ui.RefreshDevice.IsEnabled = $false
        $deviceTimer.Start()
    }
    catch {
        $worker.Dispose()
        $ui.DeviceDetail.Text = $_.Exception.Message
    }
}

function Update-LastRun {
    $ui.LastRunTitle.Text = 'No saved run'
    $ui.LastRunDetail.Text = 'For this device and account'
    $state.LastRun = $null
    $state.ReportPath = $null
    try {
        $saved = if (!$env:BLOATBLASTER_GUI_NOSHOW) { Get-BBLastRun }
        if ($saved) {
            $state.LastRun = $saved
            $state.ReportPath = $saved.ReportPath
            $ui.LastRunTitle.Text = "Last run  /  $($saved.Status)"
            $ui.LastRunDetail.Text = try { ([DateTimeOffset]$saved.Updated).ToLocalTime().ToString('g') } catch { [string]$saved.Updated }
        }
    }
    catch {
        $ui.LastRunTitle.Text = 'Saved run unavailable'
        $ui.LastRunDetail.Text = $_.Exception.Message
    }
    Update-Summary
}

function Confirm-Action {
    param([string]$Message, [string]$Title, [string]$Icon = 'Question')
    ([System.Windows.MessageBox]::Show($window, $Message, $Title, 'YesNo', $Icon, 'No')) -eq 'Yes'
}

function Show-Banner {
    param([string]$Text)
    if ($Text) { $ui.BannerText.Text = $Text; $ui.Banner.Visibility = 'Visible' }
    else       { $ui.Banner.Visibility = 'Collapsed' }
}

function Get-StepEnabled {
    param([string]$Key)
    if ($Key -eq 'Agents' -and (-not $ui.AgentsBox.Text.Trim() -or -not $state.HasAgentFiles)) { return $false }
    if ($Key -eq 'Win11Debloat' -and -not ($w11Items | Where-Object IsChecked)) { return $false }
    if ($Key -eq 'Drivers') { return ($ui.OptVendorDrivers.IsChecked -or $ui.OptVendorFirmware.IsChecked) }
    $def = $StepDefs | Where-Object { $_.Key -eq $Key }
    [bool]$ui[$def.Box].IsChecked
}

function Update-Summary {
    $optSel   = @($optItems   | Where-Object IsChecked).Count
    $bloatSel = @($bloatItems | Where-Object IsChecked).Count
    $w11Sel = @($w11Items | Where-Object IsChecked).Count
    $ui.W11Count.Text  = "$w11Sel of $($w11Items.Count) tweaks selected"
    if ($state.W11Version) {
        $ui.W11Hint.Text = "Bundled version $($state.W11Version). $w11Sel tweak(s) selected" +
            $(if ($ui.OptWin11Debloat.IsChecked -and $w11Sel -eq 0) { ', so it will be skipped.' } else { '.' })
    }

    $steps = @($StepDefs | Where-Object { Get-StepEnabled $_.Key })
    $ui.FooterText.Text = if ($state.Lookups.Drivers) { 'Checking Windows Update...' }
        elseif ($state.Running) { $state.Mode } else { "$($steps.Count) steps selected" }
    $canStart = (-not $state.Running) -and !$state.Lookups.Drivers -and $isAdmin -and $state.Script -and $state.Script.SupportsGui
    $ui.RunBtn.IsEnabled = $canStart -and $steps.Count -gt 0
    $ui.PreviewBtn.IsEnabled = $ui.RunBtn.IsEnabled
    $ui.ResumeBtn.IsEnabled = $canStart -and $state.LastRun.CanResume
    $ui.RetryBtn.IsEnabled = $canStart -and $state.LastRun.CanRetry
    $ui.OpenReport.IsEnabled = [bool]$state.ReportPath -and (-not $state.Running)
    $ui.DriverScan.IsEnabled = !$state.Lookups.Drivers -and !$state.Running
    $ui.CountSteps.Text = [string]$steps.Count
    $ui.CountApps.Text = if ($ui.StepApps.IsChecked) {
        [string]($optSel + @($state.Script.Required | Where-Object { $_ }).Count + [int]$ui.OptVendorTool.IsChecked)
    } else { '0' }
    $inventory = Get-BBCatalogSummary
    $ui.CountRemovals.Text = if (!$ui.StepBloatware.IsChecked) { '0' } elseif ($inventory.BloatScanned) {
        [string]$inventory.SelectedRemovals
    } else { '--' }
    $ui.PlanDetail.Text = if ($state.Lookups.Drivers) { 'Waiting for the Windows Update inventory to finish.' }
        elseif ($inventory.Scanning) { 'Checking installed applications and removal targets...' }
        elseif (!$ui.StepBloatware.IsChecked) { 'Bloatware removal is off.' }
        elseif ($inventory.BloatScanned) {
            $size = if ($inventory.Measured) { "Measured estimate for $($inventory.Measured) selected: {0:N0} MB." -f ($inventory.EstimatedBytes / 1MB) } else { 'No size estimate available.' }
            "$($inventory.DetectedBloat) packages detected. $size"
        } else { "$bloatSel packages selected for inspection. Preview to verify targets." }
}


# Enables the Smart App Control option only when this PC has it on and the script supports it
function Update-SacOption {

    $sac = $state.SacState
    $box = $ui.OptSmartApp

    if (-not ($state.Script -and $state.Script.SupportsSac)) {
        $box.IsChecked = $false; $box.IsEnabled = $false
        $ui.SacHint.Text = "This version of the script doesn't support it."
    }
    elseif ($sac -in 'On', 'Evaluation') {
        $box.IsEnabled = $true
        $ui.SacHint.Text = "Currently '$sac' on this PC. Can block some installers. Usually can't be turned back on without reinstalling Windows."
    }
    else {
        $box.IsChecked = $false; $box.IsEnabled = $false
        $ui.SacHint.Text = if ($sac -eq 'Off') { 'Already off on this PC.' } else { 'Not available on this PC.' }
    }
}

# Detects the PC's brand with the script's own $VendorCatalog and sets up the Manufacturer options
function Update-VendorOption {
    if (-not $state.ContainsKey('Device')) {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
        $state.Device = @{ Manufacturer = ([string]$cs.Manufacturer).Trim(); Model = ([string]$cs.Model).Trim() }
    }
    $dev  = $state.Device
    $info = $null
    $cat  = if ($state.Script) { $state.Script.VendorCatalog } else { $null }
    if ($cat) {
        foreach ($k in $cat.Keys) { if ($dev.Manufacturer -match $cat[$k].Match) { $info = $cat[$k]; break } }
    }
    $state.VendorInfo = $info

    $boxes = $ui.OptVendorBloat, $ui.OptVendorTool, $ui.OptVendorDrivers, $ui.OptVendorFirmware, $ui.OptVendorBios
    $hints = 'VendorBloatHint', 'VendorToolHint', 'VendorDriversHint', 'VendorBiosHint'
    if (-not ($state.Script -and $state.Script.SupportsVendor)) {
        foreach ($b in $boxes) { $b.IsChecked = $false; $b.IsEnabled = $false }
        $ui.VendorInfo.Text = "This PC: $($dev.Manufacturer) $($dev.Model). This version of the script has no manufacturer options."
        foreach ($h in $hints) { $ui[$h].Text = '' }
        return
    }
    if (-not $info) {
        foreach ($b in $boxes) { $b.IsChecked = $false; $b.IsEnabled = $false }
        $ui.VendorInfo.Text      = if (!$dev.Manufacturer) { 'Looking up manufacturer...' } else { "This PC: $($dev.Manufacturer) $($dev.Model). Not Dell, HP or Lenovo, so there's nothing brand-specific to do." }
        $ui.VendorBloatTitle.Text = 'Remove brand bloatware'
        $ui.VendorToolTitle.Text  = 'Install driver/update tool'
        $ui.VendorDriversTitle.Text = 'Install driver updates'
        $ui.VendorBiosTitle.Text  = 'Install BIOS updates'
        foreach ($h in $hints) { $ui[$h].Text = '' }
        return
    }

    # Silent driver/firmware and BIOS updates: brands whose catalog entry names a tool (Drivers)
    $ui.VendorDriversTitle.Text = "Install $($info.Name) driver updates"
    $ui.VendorBiosTitle.Text    = "Install $($info.Name) BIOS updates"
    if ($state.Script.SupportsDrivers -and $info.Drivers) {
        $ui.OptVendorDrivers.IsEnabled = $true
        $ui.OptVendorFirmware.IsEnabled = $true
        $ui.VendorDriversHint.Text = "Runs $($info.ToolName) after the apps install. Firmware and BIOS are separate selections." +
            $(if ($info.Drivers -eq 'LSU') { ' Firmware requiring a forced restart needs both firmware and BIOS selected.' } else { '' })
    }
    else {
        $ui.OptVendorFirmware.IsChecked = $false; $ui.OptVendorFirmware.IsEnabled = $false
        $ui.OptVendorDrivers.IsChecked = $false; $ui.OptVendorDrivers.IsEnabled = $false
        $ui.VendorDriversHint.Text = if ($state.Script.SupportsDrivers) { "Not set up for $($info.Name). Run $($info.ToolName) by hand." }
                                     else { 'This version of the script has no driver update option.' }
    }
    if ($state.Script.SupportsBios -and $info.Drivers) {
        $ui.OptVendorBios.IsEnabled = $true
        $restart = switch ($info.Drivers) {
            'LSU'   { 'Lenovo System Update shows a prompt and restarts the PC within 5 minutes.' }
            'DCU'   { 'Finishes on the next restart; Dell Command Update suspends BitLocker itself.' }
            default { 'Finishes on the next restart.' }
        }
        $ui.VendorBiosHint.Text = "Last step. Requires AC power and checks BitLocker before updating. $restart"
    }
    else {
        $ui.OptVendorBios.IsChecked = $false; $ui.OptVendorBios.IsEnabled = $false
        $ui.VendorBiosHint.Text = if ($state.Script.SupportsBios) { "Not set up for $($info.Name). Run $($info.ToolName) by hand." }
                                  else { 'This version of the script has no BIOS update option.' }
    }

    $ui.VendorInfo.Text       = "This PC: $($dev.Manufacturer) $($dev.Model)"
    $ui.VendorBloatTitle.Text = "Remove $($info.Name) bloatware"
    $ui.VendorToolTitle.Text  = "Install $($info.ToolName)"
    $ui.OptVendorTool.IsEnabled = $true
    $ui.VendorToolHint.Text   = "Installed with winget ($($info.ToolId)) in the Apps step."

    $vendorScript = Join-Path (Join-Path (Split-Path -Parent $state.Script.Path) 'Vendors') $info.Script
    if (Test-Path -LiteralPath $vendorScript -PathType Leaf) {
        $ui.OptVendorBloat.IsEnabled = $true
        $ui.VendorBloatHint.Text = "Runs Vendors\$($info.Script)."
    }
    else {
        $ui.OptVendorBloat.IsChecked = $false; $ui.OptVendorBloat.IsEnabled = $false
        $ui.VendorBloatHint.Text = "Vendors\$($info.Script) not found next to the script."
    }
}

# Sets up the McAfee option from what's installed and whether the cleanup script is present
function Update-McAfeeOption {
    $found = @($state.McAfeeFound)
    $box   = $ui.OptMcAfee

    if (-not ($state.Script -and $state.Script.SupportsMcAfee)) {
        $box.IsChecked = $false; $box.IsEnabled = $false
        $ui.McAfeeHint.Text = "This version of the script doesn't support it."
    }
    elseif (-not (Test-Path -LiteralPath (Join-Path (Join-Path (Split-Path -Parent $state.Script.Path) 'Vendors') 'Remove_McAfee_ConsumerExtras.ps1') -PathType Leaf)) {
        $box.IsChecked = $false; $box.IsEnabled = $false
        $ui.McAfeeHint.Text = 'Vendors\Remove_McAfee_ConsumerExtras.ps1 not found next to the script.'
    }
    else {
        # Left available even when nothing is found: it also cleans up leftover browser extensions
        $box.IsEnabled = $true
        $ui.McAfeeHint.Text = if ($found.Count) { "Found: $($found -join ', ')." }
                              else { 'No McAfee apps found on this PC. Still removes leftover McAfee browser extensions.' }
    }
    $ui.OptMcAfeeClose.IsEnabled = [bool]$box.IsChecked
    if (-not $box.IsChecked) { $ui.OptMcAfeeClose.IsChecked = $false }
}

# Enables the Win11Debloat option when the script supports it and Vendors\Win11Debloat is present
function Update-W11Option {
    $box = $ui.OptWin11Debloat
    $state.W11Version = $null
    $w11Path = if ($state.Script) { Join-Path (Split-Path -Parent $state.Script.Path) 'Vendors\Win11Debloat\Win11Debloat.ps1' } else { $null }

    if (-not ($state.Script -and $state.Script.SupportsW11 -and $state.Script.W11Catalog.Count)) {
        $box.IsChecked = $false; $box.IsEnabled = $false
        $ui.W11Hint.Text = "This version of the script doesn't support it."
    }
    elseif (-not (Test-Path -LiteralPath $w11Path -PathType Leaf)) {
        $box.IsChecked = $false; $box.IsEnabled = $false
        $ui.W11Hint.Text = 'Vendors\Win11Debloat\Win11Debloat.ps1 not found next to the script.'
    }
    else {
        $box.IsEnabled = $true
        $text = Get-Content -LiteralPath $w11Path -Raw
        $state.W11Version = if ($text -match '\$script:Version\s*=\s*"([^"]+)"') { $Matches[1] } else { 'unknown' }
    }
}

# Rebuilds the step chips as "pending" from the current checkboxes (not during or right after a run)
function Reset-StepChips {
    if ($state.Running) { return }
    $stepItems.Clear()
    $driverStep = $StepDefs | Where-Object Key -eq 'Drivers'
    $driverStep.Name = if ($ui.OptVendorDrivers.IsChecked -and $ui.OptVendorFirmware.IsChecked) { 'Drivers and firmware' }
        elseif ($ui.OptVendorFirmware.IsChecked) { 'Firmware' } else { 'Drivers' }
    foreach ($d in ($StepDefs | Where-Object { Get-StepEnabled $_.Key })) {
        $stepItems.Add((New-Object BloatBlasterGui.StepItem -Property @{ Key = $d.Key; Name = $d.Name }))
    }
    $ui.Progress.Maximum = [Math]::Max(1, $stepItems.Count)
    $ui.Progress.Value   = 0
}

# Called when the step selection changes
function Update-StepSelection {
    if (!$ui.StepBloatware.IsChecked -or !($bloatItems | Where-Object { $_.Name -eq 'Microsoft.Copilot' -and $_.IsChecked })) {
        foreach ($item in $w11Items) {
            if ($item.Id -eq 'DisableCopilot' -and $item.IsChecked) {
                $item.IsChecked = $false
                $ui.FooterText.ToolTip = 'Copilot is kept. Its Win11Debloat removal tweak has been cleared.'
            }
        }
    }
    Reset-StepChips
    Update-Summary
}

function Update-PathStatus {
    $agents = $ui.AgentsBox.Text.Trim()
    $state.HasAgentFiles = $false
    if ($agents -and (Test-Path -LiteralPath $agents -PathType Container)) {
        $msis = @(Get-ChildItem -LiteralPath $agents -Filter *.msi -File -ErrorAction SilentlyContinue)
        $state.HasAgentFiles = $msis.Count -gt 0
        $ui.AgentsStatus.Text       = if ($msis.Count) { "$([char]0x2714) $($msis.Count) MSI(s): $(($msis.Name) -join ', ')" } else { "$([char]0x26A0) Folder exists but has no MSI files." }
        $ui.AgentsStatus.Foreground = if ($msis.Count) { $window.Resources['Good'] } else { $window.Resources['Warn'] }
        $ui.AgentsHint.Text         = if ($msis.Count) { "$($msis.Count) MSI(s) in the agents folder." } else { 'The agents folder has no MSI files; this step will be skipped.' }
    }
    else {
        $ui.AgentsStatus.Text       = "$([char]0x26A0) Folder not found. The agents step will be skipped."
        $ui.AgentsStatus.Foreground = $window.Resources['Warn']
        $ui.AgentsHint.Text         = 'Agents folder not found (see Settings); this step will be skipped.'
    }

    $office = $ui.OfficeBox.Text.Trim()
    $xml    = $ui.OfficeXmlBox.Text.Trim()
    $setupOk = $office -and (Test-Path -LiteralPath (Join-Path $office 'setup.exe') -PathType Leaf)
    $xmlOk   = $office -and $xml -and (Test-Path -LiteralPath (Join-Path $office $xml) -PathType Leaf)
    if ($setupOk -and $xmlOk) {
        $ui.OfficeStatus.Text = "$([char]0x2714) setup.exe and config found."; $ui.OfficeStatus.Foreground = $window.Resources['Good']
        $ui.OfficeHint.Text   = "Uses $xml."
    }
    else {
        $missing = @(); if (-not $setupOk) { $missing += 'setup.exe' }; if (-not $xmlOk) { $missing += 'config XML' }
        $ui.OfficeStatus.Text = "$([char]0x26A0) Missing: $($missing -join ', '). Microsoft 365 install will fail."; $ui.OfficeStatus.Foreground = $window.Resources['Warn']
        $ui.OfficeHint.Text   = 'Office files not found (see Settings).'
    }
}

function Import-ScriptInfo {
    param([string]$Path)

    $optItems.Clear(); $bloatItems.Clear(); $w11Items.Clear()
    $state.Script = $null
    $ui.ScriptBox.Text = $Path

    if (-not $Path -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        $ui.ScriptStatus.Text = "$([char]0x26A0) Script not found."; $ui.ScriptStatus.Foreground = $window.Resources['Danger']
        Show-Banner 'BloatBlaster script not found. Keep the GUI folder next to BloatBlaster.ps1, or pick the script in Settings.'
        Refresh-BBCatalog; Update-Summary; return
    }

    try { $info = Read-BloatBlasterScript -Path $Path }
    catch {
        $ui.ScriptStatus.Text = "$([char]0x26A0) $($_.Exception.Message)"; $ui.ScriptStatus.Foreground = $window.Resources['Danger']
        Show-Banner "Couldn't read the script: $($_.Exception.Message)"
        Refresh-BBCatalog; Update-Summary; return
    }
    $state.Script = $info

    foreach ($a in ($info.Optional | Sort-Object { $_.Name })) {
        $optItems.Add((New-Object BloatBlasterGui.CheckItem -Property @{ Name = $a.Name; Id = $a.Id; IsChecked = $false }))
    }
    foreach ($b in $info.Bloatware) {
        $bloatItems.Add((New-Object BloatBlasterGui.CheckItem -Property @{ Name = $b; Id = $b; IsChecked = $true }))
    }
    $w11Items.Clear()
    foreach ($t in $info.W11Catalog) {
        $w11Items.Add((New-Object BloatBlasterGui.CheckItem -Property @{ Name = $t.Name; Id = $t.Id; IsChecked = [bool]$t.Default }))
    }

    if ($info.LogFolder)        { $ui.LogBox.Text       = $info.LogFolder }
    if ($info.OfficeFolder)     { $ui.OfficeBox.Text    = $info.OfficeFolder }
    if ($info.OfficeConfigFile) { $ui.OfficeXmlBox.Text = $info.OfficeConfigFile }
    $ui.AgentsBox.Text = Find-AgentsFolder -ScriptPath $Path
    $ui.UpdateCycles.SelectedItem = if ($info.MaxUpdateCycles) { [int]$info.MaxUpdateCycles } else { 5 }

    $ui.ScriptStatus.Text = "$([char]0x2714) $($info.Optional.Count) optional apps, $($info.Required.Count) required, $($info.Bloatware.Count) bloatware entries."
    if (-not $info.SupportsStart) {
        $ui.OptStartMenu.IsChecked = $false; $ui.OptStartMenu.IsEnabled = $false
        $ui.StartMenuHint.Text = 'This version of the script has no Start menu option.'
    }
    if (-not $info.SupportsPrivacy) {
        $ui.OptPrivacy.IsChecked = $false; $ui.OptPrivacy.IsEnabled = $false
        $ui.PrivacyHint.Text = 'This version of the script has no privacy option.'
    }
    $ui.ScriptStatus.Foreground = $window.Resources['Good']

    if (-not $info.SupportsGui) {
        Show-Banner 'This script does not support the current GUI. Load the matching BloatBlaster.ps1.'
    }
    elseif (-not $isAdmin) {
        Show-Banner 'Preview mode: not running as administrator, so Run setup is disabled.'
    }
    else { Show-Banner $null }

    Refresh-BBCatalog
    Update-SacOption
    Update-VendorOption
    Update-McAfeeOption
    Update-W11Option
    Update-PathStatus
    Update-StepSelection
    if (!$env:BLOATBLASTER_GUI_NOSHOW) { Start-BBCatalogScan }
}

function Select-Folder {
    param([string]$Start)
    $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
    if ($Start -and (Test-Path -LiteralPath $Start)) { $dlg.SelectedPath = $Start }
    if ($dlg.ShowDialog() -eq 'OK') { return $dlg.SelectedPath }
    return $null
}

function Select-File {
    param([string]$Filter, [string]$StartDir)
    $dlg = New-Object Microsoft.Win32.OpenFileDialog
    $dlg.Filter = $Filter
    if ($StartDir -and (Test-Path -LiteralPath $StartDir)) { $dlg.InitialDirectory = $StartDir }
    if ($dlg.ShowDialog($window)) { return $dlg.FileName }
    return $null
}

#endregion

#region ---------- Output handling ----------

function Complete-CurrentStep {
    param([string]$As)
    $cur = $state.Current
    if (-not $cur) { return }
    if (-not $As) { $As = if ($cur.Warnings -gt 0) { 'warn' } else { 'done' } }
    $cur.State = $As
    if ($As -ne 'stopped') { $state.DoneCount++ }
    $ui.Progress.Value = $state.DoneCount
    $state.Current = $null
}

function Enter-Section {
    param([string]$Title)

    if ($state.Mode -eq 'Preview' -or $state.StopRequested) { return }
    if ($Title -eq 'Summary') {
        Complete-CurrentStep
        $ui.StatusTitle.Text = 'Wrapping up...'
        return
    }
    $def = $StepDefs | Where-Object { $Title -like $_.Section } | Select-Object -First 1
    if (-not $def) { return }

    Complete-CurrentStep
    $step = $stepItems | Where-Object { $_.Key -eq $def.Key } | Select-Object -First 1
    if (-not $step) { return }
    $step.State = 'running'
    $state.Current = $step
    $idx = $stepItems.IndexOf($step) + 1
    $ui.StatusTitle.Text  = "Running: $($step.Name)"
    $ui.StatusDetail.Text = "Step $idx of $($stepItems.Count)"
}

function Add-LogLine {
    param([string]$Text)

    if ($Text -match '^BBPROGRESS (.+)$') { Update-BBProgressEvent -Json $Matches[1]; return }
    if ($Text -match '^BBRESULT (.+)$') { Read-SetupResult $Matches[1]; return }
    # Drop winget spinner / progress bar noise
    if ($Text -match '^\s*[-\\|/]\s*$' -or $Text -match "[$([char]0x2588)$([char]0x2592)]") { return }
    if ([string]::IsNullOrWhiteSpace($Text)) {
        if ($state.LastBlank) { return }
        $state.LastBlank = $true
    }
    else { $state.LastBlank = $false }

    $level = 'Info'; $color = '#CBD5E1'; $weight = 'Normal'
    if ($Text -match '^=== (.+) ===$') {
        $color = '#60A5FA'; $weight = 'Bold'
        Enter-Section $Matches[1]
    }
    elseif ($Text -match '^WARNING:') {
        $level = 'Warning'; $color = '#FBBF24'
        $state.WarnCount++
        if ($state.Current) { $state.Current.Warnings++; $state.Current.Touch() }
    }
    elseif ($Text -match '^ERROR:') {
        $level = 'Error'; $color = '#FF9292'
        if ($state.Current) { $state.Current.Warnings++; $state.Current.Touch() }
    }
    elseif ($Text -match '(?i)(already installed|skipping|not present|not found or already disabled|not reset\.|not changed\.|not installed\.|No registered Dropbox)') {
        $color = '#9BAFCB'
    }
    elseif ($Text -match '(?i)(^\s*(installed|removed|disabled)\b|complete\.?$|verified\.?$|successfully|applied\.?$|created\.?$|is current\.?$|with no errors)') {
        $color = '#34D399'
    }

    if ($Text -match '^Log: (.+)$') { $state.LogFile = $Matches[1].Trim() }

    $logItems.Add((New-Object BloatBlasterGui.LogLine -Property @{ Level = $level; Text = $Text; Color = $color; Weight = $weight }))
}

function Set-RunningUi {
    param([bool]$Running)
    $state.Running = $Running
    foreach ($panel in 'PageSteps','PageApps','PageBloat','PageTweaks','PageDrivers','PageSecurity','PathPanel') {
        $ui[$panel].IsEnabled = !$Running
    }
    $ui.StopBtn.Visibility = if ($Running -and $state.Mode -ne 'Preview') { 'Visible' } else { 'Collapsed' }
    $ui.StopBtn.IsEnabled = $Running -and ($state.Mode -ne 'Preview') -and (-not $state.StopRequested)
    $ui.RunBtn.Content = if ($Running -and $state.Mode -ne 'Preview') { 'Running...' } else { 'Run setup' }
    $ui.PreviewBtn.Content = if ($Running -and $state.Mode -eq 'Preview') { 'Scanning...' } else { 'Scan & Preview' }
    Update-Summary
}

function Read-SetupResult {
    param([string]$Json)
    try {
        $record = ConvertFrom-Json -InputObject $Json -ErrorAction Stop
        if ($record.SessionId -ne $state.SessionId -or $record -is [array]) { return }
        if ($record.Status -notin 'Preview','Completed','Failed','Stopped','RebootRequired','Attention') { return }
        if ($state.Result) { $state.DuplicateResult = $true; return }
        $state.Result = $record
    }
    catch { return }
}

function Complete-Run {
    $timer.Stop()
    $state.Clock.Stop()
    $code = try { $state.Runner.Proc.ExitCode } catch { -1 }
    $state.Runner.Proc.Dispose()
    $state.Runner = $null
    if ($state.StopRequested) { Remove-Item -LiteralPath $state.StopPath -Force -ErrorAction SilentlyContinue }
    $result = $state.Result
    $preview = $state.Mode -eq 'Preview'
    $success = $result.Status -in 'Preview','Completed'
    $state.StatusBrush = 'Warn'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
    $ui.Progress.IsIndeterminate = $false
    if (-not $result -or $state.DuplicateResult -or
        ($success -and ($code -ne 0 -or $preview -ne ($result.Status -eq 'Preview')))) {
        $result = $null
        Complete-CurrentStep -As 'stopped'
        $ui.StatusTitle.Text = 'Unable to verify completion'
        $state.StatusBrush = 'Danger'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
        $ui.StatusDetail.Text = "No valid completion record for this session (exit $code). Check Activity before continuing."
    }
    else {
        if ($result.Status -eq 'Stopped') { Complete-CurrentStep -As 'stopped' } else { Complete-CurrentStep }
        if ($result.LogPath) { $state.LogFile = $result.LogPath }
        $ui.StatusDetail.Text = [string]$result.Message
        switch ($result.Status) {
            'Preview' {
                $state.PlanHash = $result.PlanHash
                $ui.StatusTitle.Text = 'Preview ready'
                $state.StatusBrush = 'Accent'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
                if ($logItems.Count) { $ui.Console.ScrollIntoView($logItems[0]) }
            }
            'Completed' {
                $ui.StatusTitle.Text = 'Setup complete'
                $state.StatusBrush = 'Good'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
                $ui.Progress.Value = $ui.Progress.Maximum
            }
            'RebootRequired' { $ui.StatusTitle.Text = 'Restart required' }
            'Attention' { $ui.StatusTitle.Text = 'Review required' }
            'Stopped' { $ui.StatusTitle.Text = 'Stopped after step' }
            'Failed' {
                $ui.StatusTitle.Text = if ($preview) { 'Preview failed' } else { 'Setup failed' }
                $state.StatusBrush = 'Danger'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
            }
        }
    }

    if (-not $preview) {
        $previousUpdate = $state.LastRun.Updated
        Update-LastRun
        # If the CLI rejects changed targets before recording the run, keep the old
        # fingerprint. A second click must not bypass the request for another scan.
        if ($result -and $previousUpdate -ne $state.LastRun.Updated) { $state.PlanHash = $null }
        if ($result.ReportPath -and $result.RunId -eq $state.LastRun.RunId -and $state.SessionId -eq $state.LastRun.SessionId) {
            $state.ReportPath = $result.ReportPath
        }
        # Use persisted outcomes for chips. Log text alone cannot distinguish failures from warnings.
        foreach ($item in $stepItems) {
            $saved = $state.LastRun.Steps | Where-Object { $_.Key -eq $item.Key } | Select-Object -First 1
            if (-not $saved -or -not $result -or $previousUpdate -eq $state.LastRun.Updated) { continue }
            $item.State = switch ($saved.Status) {
                'Completed' { 'done' }
                'Failed' { 'stopped' }
                'Pending' { 'pending' }
                default { 'warn' }
            }
        }
        if (-not $state.CloseWhenDone) {
            Update-DeviceInfo
            if (!$env:BLOATBLASTER_GUI_NOSHOW) { Start-BBCatalogScan }
            if ($state.Page -eq 'Reports') { Update-BBHistory }
        }
    }
    $savedRun = if (!$preview -and $result -and $state.LastRun.RunId -eq $result.RunId -and
        $state.LastRun.SessionId -eq $state.SessionId) { $state.LastRun }
    Complete-BBProgress -Result $result -Run $savedRun
    Set-RunningUi $false
    Send-BBNotice
    if ($state.CloseWhenDone) { $window.Close() }
}

$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(150)
$timer.Add_Tick({
    $runner = $state.Runner
    if (-not $runner) { return }

    $line = $null; $added = 0
    while ($added -lt 1500 -and $runner.Lines.TryDequeue([ref]$line)) { Add-LogLine $line; $added++ }
    if ($added -and $ui.Console.Items.Count) { $ui.Console.ScrollIntoView($ui.Console.Items[$ui.Console.Items.Count - 1]) }
    while ($logItems.Count -gt 30000) { $logItems.RemoveAt(0) }

    Update-BBProgressClock
    $ui.Elapsed.Text = $state.Clock.Elapsed.ToString('hh\:mm\:ss')

    # Wait for both asynchronous readers without blocking WPF on WaitForExit().
    if ($runner.Proc.HasExited -and $runner.OutputClosed -and $runner.ErrorClosed -and $runner.Lines.IsEmpty) { Complete-Run }
})

#endregion

#region ---------- Run / stop ----------

function Confirm-NewSetup {
    $steps    = @($StepDefs | Where-Object { Get-StepEnabled $_.Key })
    $optNames = @($optItems   | Where-Object IsChecked | ForEach-Object Name)
    $bloat    = @($bloatItems | Where-Object IsChecked | ForEach-Object Name)

    if (-not (Get-StepEnabled 'Bloatware')) { $bloat = @() }
    if (-not (Get-StepEnabled 'Apps')) { $optNames = @() }
    $msg = "Run BloatBlaster on $([Environment]::MachineName)?`n`n" +
           "Steps: $(($steps | ForEach-Object Name) -join ', ')`n`n" +
           "Optional apps: $(if ($optNames) { $optNames -join ', ' } else { 'none' })`n" +
           "Bloatware to remove: $($bloat.Count) app(s)`n`n"
    if ((Get-StepEnabled 'Office') -and $ui.OfficeStatus.Text -like "$([char]0x26A0)*") { $msg += "Note: Microsoft 365 files are missing, so that step will fail.`n" }
    if ((Get-StepEnabled 'Taskbar')) { $msg += "Windows will apply the taskbar policy at the next sign-in. Explorer stays open.`n" }
    $w11Ids = @($w11Items | Where-Object IsChecked | ForEach-Object Id)
    if (Get-StepEnabled 'Win11Debloat') {
        $msg += if ($w11Ids.Count) { "Win11Debloat will apply $($w11Ids.Count) tweak(s). Sign in again to see shell changes.`n" }
                else { "Win11Debloat: no tweaks selected, so it will be skipped.`n" }
    }
    if (Get-StepEnabled 'McAfee') {
        $msg += 'McAfee: remove apps and browser extensions' + $(if ($ui.OptMcAfeeClose.IsChecked) { ' (closes Chrome, Edge and Firefox; unsaved browser work is lost)' } else { '' }) + ".`n"
    }
    if ($state.VendorInfo -and ((Get-StepEnabled 'VendorBloat') -or $ui.OptVendorTool.IsChecked)) {
        $vi = $state.VendorInfo
        $what = @()
        if (Get-StepEnabled 'VendorBloat') { $what += "remove bloatware ($($vi.Script))" }
        if ($ui.OptVendorTool.IsChecked)   { $what += "install $($vi.ToolName)" }
        if ($ui.OptVendorDrivers.IsChecked)  { $what += 'install drivers' }
        if ($ui.OptVendorFirmware.IsChecked) { $what += 'install firmware' }
        if (Get-StepEnabled 'Bios')        { $what += $(if ($vi.Drivers -eq 'LSU') { 'install BIOS updates at the end (the PC restarts within 5 minutes)' } else { 'install BIOS updates at the end (finishes on restart)' }) }
        $msg += "$($vi.Name): $($what -join ', ').`n"
    }
    if ((Get-StepEnabled 'SmartAppControl')) { $msg += "Note: Smart App Control will be turned off. It usually can't be turned back on without reinstalling Windows.`n" }
    $msg += "`nThis changes system settings and can take an hour or more."
    if ($state.LastRun.CanResume -or $state.LastRun.CanRetry) {
        $msg += "`n`nStarting a new setup replaces the saved run. Use Resume or Retry failed steps to continue that run."
    }
    Confirm-Action $msg 'Run setup?' 'Question'
}

function Confirm-BBFirmware {
    param([bool]$Firmware, [bool]$Bios)
    if (!$Firmware -and !$Bios) { return $true }
    $targets = if ($Firmware -and $Bios) { 'firmware and BIOS' } elseif ($Bios) { 'BIOS' } else { 'firmware' }
    $facts = $state.Facts
    $message = "Authorize $targets updates on $env:COMPUTERNAME?" +
        "`n`nAC power: $($facts.PowerLine)`nBitLocker: $($facts.BitLocker)`nRestart pending: $($facts.PendingReboot)" +
        "`n`nUse stable AC power and verify access to the recovery key. BIOS servicing may suspend protection. " +
        "Save all work. The manufacturer tool may restart the computer. Do not interrupt an update."
    Confirm-Action $message 'Confirm firmware servicing' 'Warning'
}

function New-SetupOptions {
    param([string]$Mode, [string]$SessionId)
    $options = @{ Unattended = $true; SessionId = $SessionId }
    if ($Mode -eq 'Resume' -or $Mode -eq 'RetryFailed') {
        $options[$Mode] = $true
        return $options
    }
    if ($Mode -eq 'Preview') { $options.PlanOnly = $true }
    elseif ($state.PlanHash) { $options.PlanHash = $state.PlanHash }

    $options.SkipStep = @($SkippableSteps | Where-Object { -not (Get-StepEnabled $_) })
    $options.OptionalAppIds = @($optItems | Where-Object IsChecked | ForEach-Object Id)
    $options.AppsToRemove = @($bloatItems | Where-Object IsChecked | ForEach-Object Name)
    $options.MaxUpdateCycles = [int]$ui.UpdateCycles.SelectedItem
    $paths = @{ LogFolder = 'LogBox'; AgentsFolder = 'AgentsBox'; OfficeFolder = 'OfficeBox'; OfficeConfigFile = 'OfficeXmlBox' }
    foreach ($key in $paths.Keys) {
        $value = $ui[$paths[$key]].Text.Trim()
        if ($value) { $options[$key] = $value }
    }
    $switches = @{
        Taskbar = 'ResetTaskbar'; StartMenu = 'CleanStartMenu'; Privacy = 'SetPrivacy'
        TimeZone = 'SetTimeZone'; Office = 'InstallOffice'; SmartAppControl = 'DisableSmartAppControl'
        Win11Debloat = 'RunWin11Debloat'; McAfee = 'RemoveMcAfee'; VendorBloat = 'RemoveVendorBloat'
        Drivers = 'InstallDriverUpdates'; Bios = 'InstallBiosUpdate'
    }
    foreach ($key in $switches.Keys) {
        if (Get-StepEnabled $key) { $options[$switches[$key]] = $true }
    }
    if ($options.InstallDriverUpdates) {
        $options.UpdateScope = if (!$ui.OptVendorFirmware.IsChecked) { 'Drivers' }
            elseif (!$ui.OptVendorDrivers.IsChecked) { 'Firmware' } else { 'DriversAndFirmware' }
    }
    if ($options.RunWin11Debloat) { $options.Win11DebloatOptions = @($w11Items | Where-Object IsChecked | ForEach-Object Id) }
    if ($options.RemoveMcAfee -and $ui.OptMcAfeeClose.IsChecked) { $options.McAfeeCloseBrowsers = $true }
    if ($ui.OptVendorTool.IsChecked) { $options.InstallVendorTool = $true }
    $options
}

function Start-Setup {
    param([ValidateSet('Setup','Preview','Resume','RetryFailed')][string]$Mode = 'Setup')
    if ($state.Running -or $state.Lookups.Drivers -or $env:BLOATBLASTER_GUI_NOSHOW -or -not $isAdmin -or -not $state.Script.SupportsGui) { return }
    $savedRun = $Mode -in 'Resume','RetryFailed'
    if ($savedRun) {
        Update-LastRun
        if ($Mode -eq 'Resume' -and -not $state.LastRun.CanResume) { return }
        if ($Mode -eq 'RetryFailed' -and -not $state.LastRun.CanRetry) { return }
        $work = @($state.LastRun.Steps | Where-Object {
            if ($Mode -eq 'RetryFailed') { $_.Status -eq 'Failed' }
            else { $_.Status -in 'Pending','RebootPending' -or ($_.Status -eq 'Running' -and $_.Key -notin 'Bios','Drivers') }
        })
        $title = if ($Mode -eq 'Resume') { 'Resume setup' } else { 'Retry failed steps' }
        $action = if ($work.Count) { $work.Name -join ', ' } else { 'Verify the previous run after restart.' }
        $msg = "$title on $([Environment]::MachineName)?`n`nSaved run: $($state.LastRun.Updated)`n$action`n`nThis uses the saved settings and paths. Current selections will be ignored."
        if ($work.Key -contains 'Bios') { $msg += "`n`nBIOS updates require AC power and can restart the PC." }
        if (-not (Confirm-Action $msg $title)) { return }
        $cfg = $state.LastRun.Settings
        $bios = $work.Key -contains 'Bios'
        $firmware = ($work.Key -contains 'Drivers' -or $bios) -and $cfg.doDrivers -and $cfg.UpdateScope -ne 'Drivers'
        if (!(Confirm-BBFirmware $firmware $bios)) { return }
    }
    elseif ($Mode -eq 'Setup') {
        if (-not (Confirm-NewSetup)) { return }
        if (!(Confirm-BBFirmware $ui.OptVendorFirmware.IsChecked $ui.OptVendorBios.IsChecked)) { return }
    }

    $session = [guid]::NewGuid().ToString('D')
    $options = New-SetupOptions -Mode $Mode -SessionId $session
    $request = @{ Path = $state.Script.Path; Options = $options } | ConvertTo-Json -Depth 5 -Compress
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($request))
    $state.SessionId = $session
    $state.StopPath = [IO.Path]::Combine([IO.Path]::GetTempPath(), "BloatBlaster_Stop_$session.request")
    $state.Mode = $Mode
    $state.Result = $null
    $state.DuplicateResult = $false
    $state.StopRequested = $false
    $state.CloseWhenDone = $false
    $state.Current = $null
    $state.DoneCount = 0
    $state.WarnCount = 0
    $state.LastBlank = $false
    $state.LogFile = $null
    $logItems.Clear()
    if ($savedRun) {
        $stepItems.Clear()
        foreach ($s in $work) {
            $stepItems.Add((New-Object BloatBlasterGui.StepItem -Property @{ Key = $s.Key; Name = $s.Name }))
        }
        $ui.Progress.Maximum = [Math]::Max(1, $stepItems.Count)
        $ui.Progress.Value = 0
    }
    else { Reset-StepChips }
    $state.StatusBrush = 'Ink'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
    $ui.StatusTitle.Text = if ($Mode -eq 'Preview') { 'Scanning device...' } else { 'Starting setup...' }
    $ui.StatusDetail.Text = if ($savedRun) { 'Using the settings from the saved run.' } elseif ($Mode -eq 'Preview') { 'Read-only preview of the selected steps.' } else { "Step 0 of $($stepItems.Count)" }
    $ui.Elapsed.Text = '00:00:00'
    $ui.LevelFilter.SelectedIndex = 0
    $ui.LogSearch.Clear()
    $folder = if ($savedRun) { $state.LastRun.Settings.LogFolder } else { $ui.LogBox.Text }
    Start-BBProgress -Steps $stepItems -LogFolder $folder -SessionId $session -Preview:($Mode -eq 'Preview')
    if ($Mode -eq 'Preview') { Show-BBPage Activity } else { Show-BBPage Progress }
    $ui.Progress.IsIndeterminate = $Mode -eq 'Preview'
    Set-RunningUi $true

    $runner = New-Object BloatBlasterGui.Runner
    $state.Runner = $runner
    try {
        $runner.Start($psExe, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$launcherPath`" -Payload $payload", (Split-Path -Parent $state.Script.Path))
    }
    catch {
        $ui.Progress.IsIndeterminate = $false
        $ui.StatusTitle.Text = 'Could not start'
        $state.StatusBrush = 'Danger'; $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
        $ui.StatusDetail.Text = $_.Exception.Message
        $state.Runner = $null
        Complete-BBProgress -Result $null -Run $null
        Set-RunningUi $false
        Send-BBNotice
        return
    }
    $state.Clock.Restart()
    $timer.Start()
}

function Stop-Setup {
    param([switch]$Closing)
    if (-not $state.Running) { return }
    if ($state.StopRequested) {
        if ($Closing) { $state.CloseWhenDone = $true }
        return
    }
    $msg = "Finish the current step, then stop setup? Running installers and firmware updates will be allowed to finish."
    if ($Closing) { $msg += "`n`nThis window will close when the setup process exits." }
    if (-not (Confirm-Action $msg 'Stop after step?' 'Warning')) { return }
    # A completion can arrive while the modal confirmation dialog is open.
    if (-not $state.Running) { return }
    try {
        $file = [IO.File]::Open($state.StopPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $file.Dispose()
        $state.StopRequested = $true
        $state.CloseWhenDone = [bool]$Closing
        $ui.StopBtn.IsEnabled = $false
        $ui.StatusTitle.Text = 'Stopping after the current step...'
    }
    catch {
        $ui.StatusDetail.Text = "Could not send stop request. Setup is still running. $($_.Exception.Message)"
    }
}

#endregion

#region ---------- Events ----------

$ui.RunBtn.Add_Click({ Start-Setup })
$ui.PreviewBtn.Add_Click({ Start-Setup -Mode Preview })
$ui.ResumeBtn.Add_Click({ Start-Setup -Mode Resume })
$ui.RetryBtn.Add_Click({ Start-Setup -Mode RetryFailed })
$ui.RefreshDevice.Add_Click({ Update-DeviceInfo })
$ui.Warranty.Add_Click({
    try { Start-Process -FilePath $ui.Warranty.Tag -ErrorAction Stop }
    catch { [void][System.Windows.MessageBox]::Show($window, $_.Exception.Message, 'Warranty', 'OK', 'Warning') }
})
$ui.StopBtn.Add_Click({ Stop-Setup })

$window.Add_Closing({
    param($s, $e)
    if ($state.Running) {
        $e.Cancel = $true
        if ($state.Mode -eq 'Preview') {
            $state.CloseWhenDone = $true
            $ui.StatusTitle.Text = 'Closing after scan...'
        }
        else { Stop-Setup -Closing }
        return
    }
    $timer.Stop()
    Close-BBShell
    Stop-BBCatalogScan
    $deviceTimer.Stop()
    if ($state.Scan) { [void]$state.Scan.Worker.BeginStop($null,$null) }
})

# Any step checkbox
$stepBoxes = $StepDefs | ForEach-Object { $_.Box }
foreach ($b in $stepBoxes) { $ui[$b].Add_Click({ Update-StepSelection }) }

# App installs need WinGet (these run before the generic handler above, then it refreshes)
$ui.StepApps.Add_Click({
    if ($ui.StepApps.IsChecked) { $ui.StepWinGet.IsChecked = $true } else { $ui.OptVendorTool.IsChecked = $false; $ui.OptVendorDrivers.IsChecked = $false; $ui.OptVendorFirmware.IsChecked = $false; $ui.OptVendorBios.IsChecked = $false }
    Update-StepSelection
})
$ui.StepWinGet.Add_Click({
    if (-not $ui.StepWinGet.IsChecked) { $ui.StepApps.IsChecked = $false; $ui.OptVendorTool.IsChecked = $false; $ui.OptVendorDrivers.IsChecked = $false; $ui.OptVendorFirmware.IsChecked = $false; $ui.OptVendorBios.IsChecked = $false }
    Update-StepSelection
})
# The driver tool installs in the Apps step, which needs WinGet
$ui.OptVendorTool.Add_Click({
    if ($ui.OptVendorTool.IsChecked) { $ui.StepApps.IsChecked = $true; $ui.StepWinGet.IsChecked = $true }
    else { $ui.OptVendorDrivers.IsChecked = $false; $ui.OptVendorFirmware.IsChecked = $false; $ui.OptVendorBios.IsChecked = $false }
    Update-StepSelection
})
# Driver and BIOS updates use the driver tool
foreach ($box in 'OptVendorDrivers', 'OptVendorFirmware', 'OptVendorBios') {
    $ui[$box].Add_Click({
        if ($this.IsChecked) { $ui.OptVendorTool.IsChecked = $true; $ui.StepApps.IsChecked = $true; $ui.StepWinGet.IsChecked = $true }
        Update-StepSelection
    })
}

# "Close browsers" only applies when McAfee removal is ticked
$ui.OptMcAfee.Add_Click({ Update-McAfeeOption })

# Bulk selection must not enable optional servicing or security changes.
$ui.StepsAll.Add_Click({
    foreach ($k in $SkippableSteps) { $ui["Step$k"].IsChecked = $true }
    Update-StepSelection
})
$ui.StepsNone.Add_Click({
    foreach ($b in $stepBoxes) { $ui[$b].IsChecked = $false }
    $ui.OptVendorTool.IsChecked = $ui.OptVendorFirmware.IsChecked = $false
    Update-McAfeeOption
    Update-StepSelection
})

# Checklist clicks bubble up from the item checkboxes
$listClick = [System.Windows.RoutedEventHandler]{ Update-StepSelection }
$ui.W11List.AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, $listClick)
$ui.W11All.Add_Click({  foreach ($i in $w11Items) { $i.IsChecked = $true };  Update-StepSelection })
$ui.W11None.Add_Click({ foreach ($i in $w11Items) { $i.IsChecked = $false }; Update-StepSelection })
$ui.W11Defaults.Add_Click({
    foreach ($i in $w11Items) {
        $def = $state.Script.W11Catalog | Where-Object { $_.Id -eq $i.Id } | Select-Object -First 1
        $i.IsChecked = [bool]$def.Default
    }
    Update-StepSelection
})

# Paths
$ui.ScriptBrowse.Add_Click({
    $f = Select-File -Filter 'PowerShell scripts (*.ps1)|*.ps1' -StartDir (Split-Path -Parent $ui.ScriptBox.Text)
    if ($f) { Import-ScriptInfo $f }
})
$ui.ScriptReload.Add_Click({ Import-ScriptInfo $ui.ScriptBox.Text.Trim() })
$ui.LogBrowse.Add_Click({ $f = Select-Folder $ui.LogBox.Text; if ($f) { $ui.LogBox.Text = $f } })
$ui.AgentsBrowse.Add_Click({ $f = Select-Folder $ui.AgentsBox.Text; if ($f) { $ui.AgentsBox.Text = $f } })
$ui.OfficeBrowse.Add_Click({ $f = Select-Folder $ui.OfficeBox.Text; if ($f) { $ui.OfficeBox.Text = $f } })
$ui.OfficeXmlBrowse.Add_Click({
    $f = Select-File -Filter 'Office config (*.xml)|*.xml' -StartDir $ui.OfficeBox.Text
    if ($f) { $ui.OfficeBox.Text = Split-Path -Parent $f; $ui.OfficeXmlBox.Text = Split-Path -Leaf $f }
})
foreach ($tb in 'AgentsBox', 'OfficeBox', 'OfficeXmlBox') { $ui[$tb].Add_TextChanged({ Update-PathStatus }) }
$ui.AgentsBox.Add_TextChanged({ Update-StepSelection })

#endregion

#region ---------- Start ----------

try {
    Initialize-BBCatalog -AppsHost $ui.AppsHost -BloatHost $ui.BloatHost -Root $PSScriptRoot
    Initialize-BBProgress -HostControl $ui.ProgressHost -Root $PSScriptRoot
    Initialize-BBShell
    if (-not $ScriptPath) { $ScriptPath = Find-BloatBlasterScript }
    Import-ScriptInfo $ScriptPath
    Update-LastRun
    if ($env:BLOATBLASTER_GUI_NOSHOW) { return }   # Load the window without showing it in tests.
    Update-DeviceInfo
    [void]$window.ShowDialog()
}
catch {
    if ($env:BLOATBLASTER_GUI_NOSHOW) { throw }
    [void][System.Windows.MessageBox]::Show("BloatBlaster GUI error:`n`n$($_.Exception.Message)", 'BloatBlaster', 'OK', 'Error')
}

#endregion
