# Window-only preferences. Setup choices and installation paths are never persisted here.
function Set-BBTheme {
    $theme = [string]$ui.ThemeChoice.SelectedItem.Content
    if ($theme -eq 'System') {
        $value = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction SilentlyContinue
        $theme = if ($null -ne $value -and $value.AppsUseLightTheme -eq 0) { 'Dark' } else { 'Light' }
    }
    if ($theme -eq $state.Theme) { return }
    $state.Theme = $theme
    $dark = @{
        Surface='#19263B'; Base='#101A2C'; Ink='#F1F5FF'; Muted='#B1C0D9'; Line='#35455F'
        Accent='#87B1FF'; AccentSoft='#233D68'; Good='#5EE3B4'; Warn='#FFC278'; Danger='#FF97A3'; Hero='#263F68'
    }
    foreach ($key in $dark.Keys) {
        if ($theme -eq 'Dark') { $window.Resources[$key] = [Windows.Media.Brush]$dark[$key] }
        else { $window.Resources[$key] = $state.Light[$key] }
    }
    $ui.ThemeBtn.Content = if ($theme -eq 'Dark') { [char]0xE706 } else { [char]0xE708 }
    if ($state.Facts) { Show-DeviceInfo $state.Facts }
    $ui.StatusTitle.Foreground = $window.Resources[$state.StatusBrush]
    Update-PathStatus
}

function Set-BBSidebar {
    param([double]$Width)
    $Width = [Math]::Max(68, [Math]::Min(300, $Width))
    $small = $Width -lt 176
    $ui.Sidebar.Width = [Windows.GridLength]::new($Width)
    $visible = if ($small) { 'Collapsed' } else { 'Visible' }
    foreach ($key in 'Brand','UserPanel','SecSteps','SecProgress') { $ui[$key].Visibility = $visible }
    foreach ($key in $state.Pages) {
        $ui["NavText$key"].Visibility = $visible
        $nav = $ui["Nav$key"]
        $nav.Height = if ($small) { 32 } else { 39 }
        $nav.Padding = if ($small) { [Windows.Thickness]::new(2,0,0,0) } else { [Windows.Thickness]::new(12,0,0,0) }
        $nav.HorizontalContentAlignment = if ($small) { 'Center' } else { 'Left' }
        [Windows.Automation.AutomationProperties]::SetName($nav, $ui["NavText$key"].Text)
    }
    if (!$small) { $state.Expanded = $Width }
}

function Switch-BBSidebar {
    $state.Folded = $ui.Sidebar.Width.Value -ge 176
    if ($state.Folded) { Set-BBSidebar 68 } else { Set-BBSidebar $state.Expanded }
}

function Show-BBPage {
    param([string]$Page)
    if ($Page -notin $state.Pages) { return }
    $state.Page = $Page
    foreach ($key in $state.Pages) {
        $nav = $ui["Nav$key"]
        if ($key -eq $Page) {
            $ui["Page$key"].Visibility = 'Visible'
            $nav.Background = '#2759D8'
            $nav.Foreground = 'White'
            $ui.PageTitle.Text = $ui["NavText$key"].Text
        } else {
            $ui["Page$key"].Visibility = 'Collapsed'
            $nav.ClearValue([Windows.Controls.Control]::BackgroundProperty)
            $nav.ClearValue([Windows.Controls.Control]::ForegroundProperty)
        }
    }
    if ($Page -eq 'Reports') { Update-BBHistory }
}

function Copy-BBText {
    param([string]$Value, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Value)) { return }
    try {
        [Windows.Clipboard]::SetText($Value)
        $ui.FooterText.Text = "$Label copied"
    } catch { $ui.FooterText.Text = 'Clipboard busy. Try again.' }
}

function Get-BBSpecs {
    $facts = $state.Facts
    if (!$facts) { return 'Device information unavailable' }
    ($facts.PSObject.Properties | Where-Object { $_.Name -notin 'WarrantyUrl','McAfee' } |
        ForEach-Object { "$($_.Name): $($_.Value)" }) -join [Environment]::NewLine
}

function Update-BBLogFilter {
    $query = $ui.LogSearch.Text.Trim()
    $level = $ui.LevelFilter.SelectedIndex
    [Windows.Data.CollectionViewSource]::GetDefaultView($logItems).Filter = [Predicate[object]]{
        param($line)
        if ($query -and $line.Text.IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -lt 0) { return $false }
        switch ($level) {
            1 { return $line.Level -eq 'Warning' }
            2 { return $line.Level -eq 'Error' }
            3 { return $line.Level -in 'Warning','Error' }
            default { return $true }
        }
    }.GetNewClosure()
}

function Open-BBReport {
    param([string]$Path = $state.ReportPath)
    try {
        if (!$Path -or [IO.Path]::GetExtension($Path) -ne '.html' -or ![IO.File]::Exists($Path) -or
            ([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint)) { throw 'Report file unavailable.' }
        Start-Process -FilePath ([IO.Path]::GetFullPath($Path)) -ErrorAction Stop
    } catch { Show-Banner $_.Exception.Message }
}

function Open-BBLog {
    param([string]$Path = $state.LogFile)
    try {
        if ($Path -and [IO.File]::Exists($Path) -and [IO.Path]::GetExtension($Path) -in '.log','.txt') {
            Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\notepad.exe') -ArgumentList ('"' + [IO.Path]::GetFullPath($Path) + '"')
        } elseif ([IO.Directory]::Exists($ui.LogBox.Text)) {
            Start-Process -FilePath ([IO.Path]::GetFullPath($ui.LogBox.Text))
        } else { Show-Banner 'The log folder has not been created yet.' }
    } catch { Show-Banner $_.Exception.Message }
}

function Request-BBRestart {
    if ($state.Running -or $state.LastRun.PendingUpdate -or $state.LastRun.UpdateReview -or
        (Get-Process -Name HPImageAssistant,dcu-cli,tvsu,Tvsukernel -ErrorAction SilentlyContinue)) {
        Show-Banner 'An update is active or awaiting review. Check the log before restarting.'
        return
    }
    if (Confirm-Action "Restart $env:COMPUTERNAME now? Save your work and verify that all updates have finished." 'Restart Windows?' 'Warning') {
        try { Restart-Computer -ErrorAction Stop } catch { Show-Banner $_.Exception.Message }
    }
}

function Show-BBHistory {
    $query = $ui.ReportSearch.Text.Trim()
    $index = $ui.ReportFilter.SelectedIndex
    $rows = @($state.Reports | Where-Object {
        $_ -and ($index -eq 0 -or (($index -eq 1) -eq ($_.Status -eq 'Completed'))) -and
            "$($_.Computer) $($_.Model) $($_.Date) $($_.Status)".IndexOf($query,[StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    $ui.History.ItemsSource = $rows
    $ui.ReportStatus.Text = "$($rows.Count) reports  /  Search by computer, serial, date or outcome"
    if (!$state.Reports) { $ui.ReportStatus.Text = 'No paired reports found. Check the log folder in Settings.' }
    if ($rows.Count) { $ui.History.SelectedIndex = 0 }
}

function Update-BBHistory {
    $folders = @()
    if ($ui.LogBox.Text.Trim()) { $folders += [IO.Path]::Combine($ui.LogBox.Text.Trim(), 'Reports') }
    if ($state.ReportPath) { $folders += [IO.Path]::GetDirectoryName($state.ReportPath) }
    $state.ReportFolder = $folders | Where-Object { [IO.Directory]::Exists($_) } | Select-Object -First 1
    $ui.ReportFolder.IsEnabled = [bool]$state.ReportFolder
    $state.Reports = @(Get-BBReportHistory $folders | Sort-Object Stamp -Descending)
    Show-BBHistory
}

function Start-BBLookup {
    param([ValidateSet('Update','Drivers')]$Kind)
    if ($state.Lookups[$Kind]) { return }
    $worker = [PowerShell]::Create()
    if ($Kind -eq 'Update') {
        $ui.CheckUpdate.IsEnabled = $false
        $ui.UpdateInfo.Text = 'Checking GitHub...'
        $ui.ReleaseNotes.Visibility = $ui.ReleaseLink.Visibility = 'Collapsed'
        [void]$worker.AddScript({
            param($root)
            . (Join-Path $root 'Updates.ps1')
            Get-BBReleaseInfo -CurrentVersion (Get-BBVersion)
        }).AddArgument($PSScriptRoot)
    } else {
        $ui.DriverScan.IsEnabled = $false
        $ui.DriverOffers.ItemsSource = $null
        $ui.DriverScanStatus.Text = 'Scanning Windows Update. No updates will be installed.'
        [void]$worker.AddScript({
            param($root)
            . (Join-Path $root 'Inspection.ps1')
            Get-BBDriverOffers
        }).AddArgument($PSScriptRoot)
    }
    try {
        $state.Lookups[$Kind] = @{ Worker=$worker; Handle=$worker.BeginInvoke() }
        Update-Summary
    } catch {
        $worker.Dispose()
        $ui.CheckUpdate.IsEnabled = $ui.DriverScan.IsEnabled = $true
        Show-Banner $_.Exception.Message
    }
}

function Receive-BBLookups {
    foreach ($kind in @($state.Lookups.Keys)) {
        $job = $state.Lookups[$kind]
        if (!$job.Handle.IsCompleted) { continue }
        try {
            $result = @($job.Worker.EndInvoke($job.Handle))
            if ($job.Worker.HadErrors) { throw $job.Worker.Streams.Error[0] }
            if ($kind -eq 'Update') {
                $info = $result[-1]
                $ui.UpdateInfo.Text = $info.Message
                if ($info.Notes) { $ui.ReleaseNotes.Text = $info.Notes; $ui.ReleaseNotes.Visibility = 'Visible' }
                $ui.ReleaseLink.Tag = $info.Url
                $ui.ReleaseLink.Visibility = 'Visible'
            } else {
                $ui.DriverOffers.ItemsSource = $result
                $ui.DriverScanStatus.Text = "$($result.Count) Windows Update offers at $(Get-Date -Format 'HH:mm'). Categories are inferred from titles. Manufacturer tools use a separate catalog."
            }
        } catch {
            if ($kind -eq 'Update') { $ui.UpdateInfo.Text = "Check failed. $($_.Exception.Message)" }
            else { $ui.DriverScanStatus.Text = "Scan failed. $($_.Exception.Message)" }
        } finally {
            $job.Worker.Dispose()
            $state.Lookups.Remove($kind)
            if ($kind -eq 'Update') { $ui.CheckUpdate.IsEnabled = $true }
            else { $ui.DriverScan.IsEnabled = $true }
            Update-Summary
        }
    }
}

function Restore-BBWindow {
    $window.ShowInTaskbar = $true
    $window.WindowState = 'Normal'
    [void]$window.Activate()
    if ($state.Tray) { $state.Tray.Visible = $false }
}

function Send-BBNotice {
    if (!$state.Tray -or !$ui.NotifyDone.IsChecked -or $state.CloseWhenDone) { return }
    $icon = if ($ui.StatusTitle.Text -in 'Setup complete','Preview ready') { 'Info' } else { 'Warning' }
    try {
        $state.Tray.Visible = $true
        $state.Tray.ShowBalloonTip(6000, "BloatBlaster - $($ui.StatusTitle.Text)", $ui.StatusDetail.Text, $icon)
    } catch { $ui.FooterText.Text = 'Windows notification unavailable' }
}

function Close-BBShell {
    $state.Poll.Stop()
    if ($script:BBTrack.Reader) { [void]$script:BBTrack.Reader.Shell.BeginStop($null,$null) }
    foreach ($job in $state.Lookups.Values) { [void]$job.Worker.BeginStop($null,$null) }
    if ($state.Tray) { $state.Tray.Visible = $false; $state.Tray.Dispose(); $state.Icon.Dispose() }
    if ($env:BLOATBLASTER_GUI_NOSHOW) { return }
    try {
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($state.PreferencePath))
        $prefs = @{
            Theme = [int]$ui.ThemeChoice.SelectedIndex; Notify = [bool]$ui.NotifyDone.IsChecked; Tray = [bool]$ui.UseTray.IsChecked
            Width = $window.RestoreBounds.Width; Height = $window.RestoreBounds.Height
            Folded = $state.Folded; Sidebar = $state.Expanded
        }
        [IO.File]::WriteAllText($state.PreferencePath, ($prefs | ConvertTo-Json -Compress))
    } catch { Write-Verbose "Could not save window settings: $_" }
}

function Initialize-BBShell {
    $state.Pages = @('Home','Steps','Apps','Bloat','Tweaks','Drivers','Security','Progress','Activity','Reports','Settings')
    $state.Light = @{}
    $state.StatusBrush = 'Ink'
    foreach ($key in $window.Resources.Keys) { if ($key -is [string]) { $state.Light[$key] = $window.Resources[$key] } }
    $state.Lookups = @{}
    $state.Folded = $false
    $state.Expanded = 218
    $state.PreferencePath = Join-Path $env:LOCALAPPDATA 'BloatBlaster\window.json'
    $ui.VersionText.Text = "Installed version $(Get-BBVersion)"
    $window.Title = "BloatBlaster  $(Get-BBVersion)"
    $ico = Join-Path $PSScriptRoot 'BloatBlaster.ico'
    $window.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([uri]$ico)
    if (!$env:BLOATBLASTER_GUI_NOSHOW) {
        try {
            if ([IO.File]::Exists($state.PreferencePath)) {
                $prefs = [IO.File]::ReadAllText($state.PreferencePath) | ConvertFrom-Json
                if ($prefs.Theme -in 0,1,2) { $ui.ThemeChoice.SelectedIndex = [int]$prefs.Theme }
                $ui.NotifyDone.IsChecked = [bool]$prefs.Notify
                $ui.UseTray.IsChecked = [bool]$prefs.Tray
                $state.Folded = [bool]$prefs.Folded
                if ($prefs.Sidebar -ge 176 -and $prefs.Sidebar -le 300) { $state.Expanded = [double]$prefs.Sidebar }
                if ($prefs.Width -ge $window.MinWidth) { $window.Width = [Math]::Min([double]$prefs.Width, $area.Width) }
                if ($prefs.Height -ge $window.MinHeight) { $window.Height = [Math]::Min([double]$prefs.Height, $area.Height) }
            }
        } catch { Write-Verbose "Window defaults restored: $_" }
        try {
            $state.Icon = [Drawing.Icon]::new($ico,32,32)
            $state.Tray = [Windows.Forms.NotifyIcon]::new()
            $state.Tray.Icon = $state.Icon
            $state.Tray.Text = 'BloatBlaster'
            $state.Tray.Add_Click({ Restore-BBWindow })
            $state.Tray.Add_BalloonTipClicked({ Restore-BBWindow })
            $state.Tray.Add_BalloonTipClosed({ if ($window.ShowInTaskbar) { $state.Tray.Visible = $false } })
        } catch {
            $ui.UseTray.IsChecked = $ui.UseTray.IsEnabled = $false
            $ui.NotifyDone.IsChecked = $ui.NotifyDone.IsEnabled = $false
        }
    }
    $window.Add_StateChanged({
        if ($window.WindowState -eq 'Minimized' -and $ui.UseTray.IsChecked -and $state.Tray) {
            $state.Tray.Visible = $true
            $window.ShowInTaskbar = $false
        } elseif ($window.WindowState -ne 'Minimized') {
            $window.ShowInTaskbar = $true
            if ($state.Tray) { $state.Tray.Visible = $false }
        }
    })
    $window.Add_SizeChanged({
        if ($window.ActualWidth -lt 1000 -or $state.Folded) { Set-BBSidebar 68 }
        else { Set-BBSidebar $state.Expanded }
    })
    $ui.SideGrip.Add_DragCompleted({
        $state.Folded = $ui.Sidebar.ActualWidth -lt 176
        if ($state.Folded) { Set-BBSidebar 68 } else { Set-BBSidebar $ui.Sidebar.ActualWidth }
    })
    $ui.FoldNav.Add_Click({ Switch-BBSidebar })
    foreach ($key in $state.Pages) { $ui["Nav$key"].Add_Click({ Show-BBPage $this.Tag }) }
    $ui.ViewSteps.Add_Click({ Show-BBPage Steps })
    $ui.ViewDrivers.Add_Click({ Show-BBPage Drivers })
    $ui.ViewSecurity.Add_Click({ Show-BBPage Security })
    $ui.ThemeChoice.Add_SelectionChanged({ Set-BBTheme })
    $ui.ThemeBtn.Add_Click({ $ui.ThemeChoice.SelectedIndex = if ($state.Theme -eq 'Dark') { 1 } else { 2 } })
    $ui.CopySpecs.Add_Click({ Copy-BBText (Get-BBSpecs) 'Device details' })
    $ui.CopyComputerName.Add_Click({ Copy-BBText $ui.ComputerName.Text 'Computer name' })
    $ui.CopySerialNumber.Add_Click({ Copy-BBText $ui.SerialNumber.Text 'Serial number' })
    $ui.CopyDiag.Add_Click({
        $lines = @("BloatBlaster $(Get-BBVersion) / Windows PowerShell $($PSVersionTable.PSVersion)",
            (Get-BBSpecs), $ui.StatusTitle.Text, $ui.StatusDetail.Text)
        $lines += @($logItems | Where-Object { $_.Level -in 'Error','Warning' } | Select-Object -Last 25 -ExpandProperty Text)
        Copy-BBText ($lines -join [Environment]::NewLine) 'Diagnostics'
    })
    $ui.CopyOutput.Add_Click({ Copy-BBText (($ui.Console.Items | ForEach-Object Text) -join [Environment]::NewLine) 'Visible output' })
    $ui.OpenReport.Add_Click({ Open-BBReport })
    $ui.OpenLogs.Add_Click({ Open-BBLog })
    $ui.LevelFilter.Add_SelectionChanged({ Update-BBLogFilter })
    $ui.LogSearch.Add_TextChanged({ Update-BBLogFilter })
    $ui.ReportSearch.Add_TextChanged({ Show-BBHistory })
    $ui.ReportFilter.Add_SelectionChanged({ Show-BBHistory })
    $ui.RefreshReports.Add_Click({ Update-BBHistory })
    $ui.ReportFolder.Add_Click({ try { Start-Process -FilePath $state.ReportFolder } catch { Show-Banner $_.Exception.Message } })
    $ui.History.Add_SelectionChanged({
        $item = $ui.History.SelectedItem
        $ui.HistoryOpen.IsEnabled = [bool]$item.Path
        $ui.ReportDetail.Text = if (!$item) { 'Select a report.' } elseif (!$item.Path) { 'The matching HTML file is missing.' } else { $item.Message }
    })
    $ui.HistoryOpen.Add_Click({ Open-BBReport $ui.History.SelectedItem.Path })
    $ui.History.Add_MouseDoubleClick({ if ($ui.HistoryOpen.IsEnabled) { Open-BBReport $ui.History.SelectedItem.Path } })
    $ui.CheckUpdate.Add_Click({
        if ($state.Running) { Show-Banner 'Finish setup before checking for updates.'; return }
        $helper = Join-Path (Split-Path -Parent $PSScriptRoot) 'updates\BloatBlaster.Update.exe'
        if (!(Test-Path -LiteralPath $helper)) { Start-BBLookup Update; return }
        try { Start-Process -FilePath $helper -ArgumentList "$PID" -ErrorAction Stop }
        catch { Show-Banner 'Could not open the updater. Check the portable release.' }
    })
    $ui.ReleaseLink.Add_Click({
        if ($this.Tag -cmatch '^https://github\.com/gavinforsberg/BloatBlaster/releases(?:/tag/[A-Za-z0-9._-]+)?$') {
            try { Start-Process -FilePath $this.Tag } catch { Show-Banner $_.Exception.Message }
        }
    })
    $ui.DriverScan.Add_Click({ Start-BBLookup Drivers })
    $window.Add_PreviewKeyDown({
        param($sender,$e)
        if ($e.Key -eq 'F5') { Update-DeviceInfo; $e.Handled = $true; return }
        if ([Windows.Input.Keyboard]::Modifiers -ne 'Control') { return }
        switch -Regex ($e.Key.ToString()) {
            '^D([1-9])$' { Show-BBPage $state.Pages[([int]$Matches[1]-1)] }
            '^B$' { Switch-BBSidebar }
            '^P$' { if ($ui.PreviewBtn.IsEnabled) { Start-Setup Preview } }
            '^(Return|Enter)$' { if ($ui.RunBtn.IsEnabled) { Start-Setup } }
            '^F$' {
                switch ($state.Page) {
                    'Activity' { [void]$ui.LogSearch.Focus() }
                    'Reports'  { [void]$ui.ReportSearch.Focus() }
                    'Bloat'    { Focus-BBCatalogSearch -Page Bloat }
                    default    { Show-BBPage Apps; Focus-BBCatalogSearch -Page Apps }
                }
            }
            default { return }
        }
        $e.Handled = $true
    })
    $state.Poll = New-Object Windows.Threading.DispatcherTimer
    $state.Poll.Interval = [TimeSpan]::FromSeconds(1)
    $state.Poll.Add_Tick({
        Receive-BBLookups
        if ($ui.ThemeChoice.SelectedIndex -eq 0 -and (Get-Date).Second % 5 -eq 0) { Set-BBTheme }
    })
    if (!$env:BLOATBLASTER_GUI_NOSHOW) { $state.Poll.Start() }
    Set-BBTheme
    if ($state.Folded -or $window.Width -lt 1000) { Set-BBSidebar 68 } else { Set-BBSidebar $state.Expanded }
    Show-BBPage Home
}
