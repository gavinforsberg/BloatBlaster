#Requires -Version 5.1
# The live view consumes session-scoped notifications. Only the saved workflow
# and its matching final result can authorize a delivery or restart indication.
function Initialize-BBProgress {
    param($HostControl, [string]$Root)
    $view = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $Root 'Progress.xaml')))
    $controls = @{}
    foreach ($key in 'Empty','Deployment','Live','Summary','Stage','Current','Elapsed','Estimate','Fraction',
        'Overall','StepsTitle','StepsScroll','Steps','Seal','Mark','Outcome','OutcomeNote','Duration',
        'Installed','Removed','Recovered','Activity','Log','Report','Restart','Metrics','Actions') {
        $controls[$key] = $view.FindName($key)
    }
    $controls.Activity.Add_Click({ Show-BBPage 'Activity' })
    $controls.Log.Add_Click({ Open-BBLog })
    $controls.Report.Add_Click({ Open-BBReport })
    $controls.Restart.Add_Click({ Request-BBRestart })
    $HostControl.HorizontalContentAlignment = 'Stretch'
    $HostControl.VerticalContentAlignment = 'Stretch'
    $HostControl.Content = $view
    $script:BBTrack = @{
        Ui=$controls; RowXaml=[IO.File]::ReadAllText((Join-Path $Root 'ProgressStep.xaml'))
        Rows=@{}; Active=$false; History=@{}; Reader=$null
    }
}

function Get-BBProgressHistory {
    # Runs off the WPF thread. A missing, incomplete or corrupt report cannot
    # prevent a run. Use medians to reduce the effect of unusually slow installs.
    param([string]$LogFolder)
    $samples = @{}
    $medians = @{}
    if (-not $LogFolder) { return $medians }
    $reports = Join-Path $LogFolder 'Reports'
    $files = Get-ChildItem -LiteralPath $reports -File -Filter 'BloatBlaster_*.json' -ErrorAction SilentlyContinue |
        Where-Object { $_.Length -lt 1MB -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 12
    foreach ($file in $files) {
        try { $report = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($file.FullName)) -ErrorAction Stop }
        catch { continue }
        foreach ($step in $report.Steps) {
            if ($step.Status -ne 'Completed' -or -not $step.Key) { continue }
            try { $elapsed = ([DateTimeOffset]$step.Finished - [DateTimeOffset]$step.Started).TotalSeconds }
            catch { continue }
            if ($elapsed -le 0 -or $elapsed -gt 86400) { continue }
            if (-not $samples.ContainsKey($step.Key)) { $samples[$step.Key] = @() }
            $samples[$step.Key] += $elapsed
        }
    }
    foreach ($key in $samples.Keys) {
        $ordered = @($samples[$key] | Sort-Object)
        $mid = [int][Math]::Floor($ordered.Count / 2)
        $medians[$key] = if ($ordered.Count % 2) { $ordered[$mid] } else { ($ordered[$mid - 1] + $ordered[$mid]) / 2 }
    }
    $medians
}

function Format-BBProgressTime {
    param([double]$Seconds)
    $span = [TimeSpan]::FromSeconds([Math]::Max(0.0,$Seconds))
    if ($span.TotalHours -ge 1) { return ('{0:0}:{1:00}:{2:00}' -f [Math]::Floor($span.TotalHours),$span.Minutes,$span.Seconds) }
    '{0:00}:{1:00}' -f $span.Minutes,$span.Seconds
}

function Set-BBProgressRowState {
    param($Row, [string]$Status, [string]$Text, $Started, $Finished)
    $color = 'Muted'
    $label = switch ($Status) {
        'Pending'       { 'Queued' }
        'Selected'      { 'Selected' }
        'Running'       { $color='Accent'; 'In progress' }
        'Completed'     { $color='Good'; 'Completed' }
        'Warning'       { $color='Warn'; 'Warning' }
        'Review'        { $color='Warn'; 'Review' }
        'RebootPending' { $color='Warn'; 'Restart needed' }
        'Failed'        { $color='Danger'; 'Failed' }
        default         { 'Unconfirmed' }
    }
    $Row.State = $Status
    $Row.Status.Text = $label
    $Row.Status.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty,$color)
    $Row.Number.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty,$color)
    $fill = if ($Status -eq 'Running') { 'AccentSoft' } else { 'Base' }
    $Row.Badge.SetResourceReference([Windows.Controls.Border]::BackgroundProperty,$fill)
    $Row.Message.Text = if ($Text) { $Text } elseif ($Status -eq 'Pending') { 'Waiting to start.' } else { $label }
    $Row.Disclosure.SetValue([Windows.Automation.AutomationProperties]::NameProperty,"$($Row.Label.Text), $label. Toggle details.")
    $Row.Timer.Text = '--:--'
    if ($Status -eq 'Running') {
        $Row.Clock = [Diagnostics.Stopwatch]::StartNew()
    } elseif ($Started -and $Finished) {
        try { $Row.Timer.Text = Format-BBProgressTime ([DateTimeOffset]$Finished - [DateTimeOffset]$Started).TotalSeconds }
        catch { }
    }
}

function New-BBProgressRow {
    param($Step)
    $p = $script:BBTrack
    if (-not $Step.Key -or $p.Rows.ContainsKey($Step.Key)) { return }
    $view = [Windows.Markup.XamlReader]::Parse($p.RowXaml)
    $row = @{ Key=$Step.Key; View=$view }
    foreach ($key in 'Disclosure','Number','Badge','Label','Status','Timer','Message','Details','Warnings') {
        $row[$key] = $view.FindName($key)
    }
    $row.Label.Text = if ($Step.Name) { $Step.Name } else { $Step.Key }
    $row.Label.ToolTip = $row.Label.Text
    $row.Number.Text = [string]($p.Rows.Count + 1)
    $p.Rows[$Step.Key] = $row
    [void]$p.Ui.Steps.Children.Add($view)
    Set-BBProgressRowState $row Pending
}

function Start-BBProgress {
    param($Steps, [string]$LogFolder, [string]$SessionId, [switch]$Preview)
    $p = $script:BBTrack
    $v = $p.Ui
    $p.SessionId = $SessionId
    $p.Preview = [bool]$Preview
    $p.Active = $true
    $p.Clock = [Diagnostics.Stopwatch]::StartNew()
    $p.Rows = @{}
    $p.History = @{}
    $v.Steps.Children.Clear()
    foreach ($step in $Steps) { New-BBProgressRow $step }
    $v.StepsScroll.ScrollToTop()
    $v.Empty.Visibility = 'Collapsed'
    $v.Summary.Visibility = 'Collapsed'
    $v.Deployment.Visibility = 'Visible'
    $v.Live.Visibility = 'Visible'
    $v.StepsTitle.Text = 'Deployment steps'
    $v.Stage.Text = if ($Preview) { 'Previewing selections' } else { 'Preparing deployment' }
    $v.Current.Text = if ($Preview) { 'Read-only scan. No changes will be made.' } else { 'Checking selections and inventory' }
    $v.Current.ToolTip = $v.Current.Text
    $v.Estimate.ToolTip = 'Estimated time remaining uses completed steps from the last 12 reports in this log folder.'
    if (-not $Preview -and $LogFolder -and -not $p.Reader) {
        $reader = [PowerShell]::Create()
        try {
            [void]$reader.AddScript(${function:Get-BBProgressHistory}.ToString()).AddArgument($LogFolder)
            $p.Reader = @{ Shell=$reader; Task=$reader.BeginInvoke(); SessionId=$SessionId }
        } catch { $reader.Dispose() }
    }
    Update-BBProgressClock
}

function Update-BBProgressClock {
    $p = $script:BBTrack
    if (-not $p) { return }
    if ($p.Reader -and $p.Reader.Task.IsCompleted) {
        try {
            $history = $p.Reader.Shell.EndInvoke($p.Reader.Task)
            if ($p.Reader.SessionId -eq $p.SessionId -and $history.Count -eq 1) { $p.History = $history[0] }
        } catch { } finally { $p.Reader.Shell.Dispose(); $p.Reader=$null }
    }
    if (-not $p.Active) { return }
    $v = $p.Ui
    $v.Elapsed.Text = Format-BBProgressTime $p.Clock.Elapsed.TotalSeconds
    $left = 0
    $known = 0
    $seconds = 0.0
    foreach ($row in $p.Rows.Values) {
        if ($row.State -notin 'Pending','Running') { continue }
        $left++
        $elapsed = 0.0
        if ($row.State -eq 'Running') {
            $elapsed = $row.Clock.Elapsed.TotalSeconds
            $row.Timer.Text = Format-BBProgressTime $elapsed
        }
        if ($p.History[$row.Key]) {
            $known++
            $seconds += [Math]::Max(0.0, ($p.History[$row.Key] - $elapsed))
        }
    }
    $total = $p.Rows.Count
    $done = $total - $left
    $v.Overall.Value = if ($total) { 100 * $done / $total } else { 0 }
    $v.Fraction.Text = if ($p.Preview) { 'Preview only' } else { '{0} of {1} steps processed   ({2:0}%)' -f $done,$total,$v.Overall.Value }
    $v.Estimate.Text = if ($p.Preview -or -not $left) { '' }
        elseif ($p.Reader) { 'Checking previous runs' }
        elseif ($known -ne $left) { 'Not enough history for an estimate' }
        elseif ($seconds -le 0) { 'Longer than previous runs' }
        elseif ($seconds -lt 60) { 'Est. under a minute left' }
        else { 'Est. {0} min left' -f [Math]::Ceiling($seconds / 60) }
}

function Update-BBProgressEvent {
    param([string]$Json)
    $p = $script:BBTrack
    if (-not $p.Active -or $p.Preview -or $Json.Length -gt 65536) { return }
    try { $eventData = ConvertFrom-Json -InputObject $Json -ErrorAction Stop }
    catch { return }
    if (-not $eventData -or $eventData -is [array] -or $eventData.SessionId -ne $p.SessionId) { return }
    $v = $p.Ui
    if ($eventData.Kind -eq 'Finalize') {
        $v.Stage.Text = 'Final checks'
        $v.Current.Text = $eventData.Text
        $v.Current.ToolTip = $v.Current.Text
        $v.Estimate.Text = ''
        return
    }
    if ($eventData.Key -isnot [string] -or -not $p.Rows.ContainsKey($eventData.Key)) { return }
    $row = $p.Rows[$eventData.Key]
    $text = [string]$eventData.Text
    if ($eventData.Kind -eq 'Step') {
        if ($eventData.Status -notin 'Running','Completed','Failed','Warning','Review','RebootPending') { return }
        Set-BBProgressRowState $row $eventData.Status $text $eventData.Started $eventData.Finished
        if ($row.State -eq 'Running') {
            $v.Stage.Text = $row.Label.Text
            $v.Current.Text = "Step $($row.Number.Text) of $($p.Rows.Count)"
            $v.Current.ToolTip = $v.Current.Text
            $row.Disclosure.BringIntoView()
        }
        Update-BBProgressClock
    } elseif ($row.State -eq 'Running' -and $text) {
        switch ($eventData.Kind) {
            'Item' {
                if ($eventData.Index -is [int] -and $eventData.Total -is [int] -and
                    $eventData.Index -gt 0 -and $eventData.Index -le $eventData.Total) {
                    $text = "$($eventData.Index) of $($eventData.Total)  /  $text"
                }
                $v.Current.Text = $text
                $v.Current.ToolTip = $text
                $row.Message.Text = $text
            }
            'Detail' {
                $row.Details.Text = ($row.Details.Text + "`n" + $text).Trim()
                $row.Details.Visibility = 'Visible'
            }
            'Warning' {
                $row.Warnings.Text = ($row.Warnings.Text + "`n" + $text).Trim()
                $row.Warnings.Visibility = 'Visible'
            }
        }
    }
}

function Get-BBDeliveryIssues {
    param($Run, $Result, $ExpectedKeys)
    if ($Run.Status -ne 'Completed' -or $Result.Status -ne 'Completed') { 'Setup is incomplete.' }
    if (-not $Run.ReportPath -or $Result.ReportPath -ne $Run.ReportPath) { 'The delivery report was not confirmed.' }
    if (-not $Run.Steps -or $Run.CanResume -or $Run.CanRetry -or $Result.CanResume -or $Result.CanRetry -or
        @($Run.Steps | Where-Object { $_.Status -ne 'Completed' -or $_.Warnings.Count -or -not $_.Started -or -not $_.Finished }).Count -or
        @($ExpectedKeys | Where-Object { $_ -notin $Run.Steps.Key }).Count) { 'Review incomplete steps or warnings.' }
    if ($Run.PendingUpdate -or $Run.UpdateReview) { 'Verify update or servicing activity.' }
    if ($Run.ManualMcAfee) { 'Complete the manual McAfee removal.' }
    if ($Run.RebootRequired -or $Run.Device.PendingReboot -eq 'Yes') { 'Windows needs a restart.' }
    elseif ($Run.Device.PendingReboot -ne 'No') { 'Check whether a restart is pending.' }
    if ($Run.Device.Activation -ne 'Activated') { 'Check Windows activation.' }
    if ($Run.CheckProtection -or $Run.Device.BitLocker -notin 'Protection on','Protection off') { 'Check BitLocker protection.' }
}

function Format-BBRecoveredSpace {
    param($Bytes)
    if ($null -eq $Bytes) { return '--' }
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -gt 0 -and $Bytes -lt 1MB) { return '<1 MB' }
    '{0:N0} MB' -f ($Bytes / 1MB)
}

function Complete-BBProgress {
    param($Result, $Run)
    $p = $script:BBTrack
    if (-not $p.Active) { return }
    $v = $p.Ui
    $p.Clock.Stop()
    $p.Active = $false
    Update-BBProgressClock
    $sessionMatches = $p.SessionId -and $Result.SessionId -eq $p.SessionId
    $preview = $p.Preview -or $Result.Status -eq 'Preview'
    $confirmed = -not $preview -and $sessionMatches -and $Result.RunId -and
        $Result.RunId -eq $Run.RunId -and $Run.SessionId -eq $p.SessionId
    $tone = 'Warn'
    $headline = 'Check deployment status'
    $note = 'The latest result could not be confirmed. Review activity before continuing.'
    $mark = 'M 1,0 L 1,12 M 1,18 L 1,19'
    $v.StepsTitle.Text = 'Deployment steps'
    $v.Metrics.Visibility = 'Collapsed'
    $v.Actions.Visibility = 'Collapsed'
    $v.Restart.IsEnabled = $v.Report.IsEnabled = $v.Log.IsEnabled = $false
    if ($preview) {
        if ($sessionMatches -and $Result.Status -eq 'Preview') {
            $tone = 'Accent'
            $headline = 'Preview only'
            $note = 'No changes made. Review the planned actions in Activity before starting deployment.'
        } else {
            $tone = 'Danger'
            $headline = 'Preview failed'
            if ($sessionMatches -and $Result.Message) { $note = $Result.Message }
        }
        $v.StepsTitle.Text = 'Selected steps'
        foreach ($row in $p.Rows.Values) { Set-BBProgressRowState $row Selected 'Preview only. This step did not run.' }
    } elseif ($confirmed) {
        $issues = @(Get-BBDeliveryIssues -Run $Run -Result $Result -ExpectedKeys $p.Rows.Keys)
        if (-not $issues.Count) {
            $tone = 'Good'
            $headline = 'Ready for customer delivery'
            $note = 'All selected steps passed. Windows is activated and no restart is pending.'
            $mark = 'M 0,9 L 7,16 L 21,1'
        } elseif ($Result.Status -eq 'Completed') {
            $headline = 'Delivery checks need attention'
            $note = $issues -join ' '
        } else {
            if ($Result.Message) { $note = $Result.Message }
            $headline = switch ($Result.Status) {
                'RebootRequired' { 'Restart required' }
                'Stopped' { 'Deployment stopped' }
                'Failed' { $tone='Danger'; 'Deployment failed' }
                default { 'Deployment needs attention' }
            }
        }
        # A resumed/retried pass may contain just one step. Show the full
        # checkpoint in the summary, preserving any expanded sections.
        $expanded = @($p.Rows.Values | Where-Object { $_.Disclosure.IsChecked } | ForEach-Object { $_.Key })
        $p.Rows = @{}
        $v.Steps.Children.Clear()
        foreach ($step in $Run.Steps) {
            New-BBProgressRow $step
            $row = $p.Rows[$step.Key]
            $status = if ($step.Status -eq 'Running') { 'Unconfirmed' } else { $step.Status }
            Set-BBProgressRowState $row $status $step.Message $step.Started $step.Finished
            foreach ($field in 'Warnings','Details') {
                if ($step.$field.Count) {
                    $row[$field].Text = $step.$field -join "`n"
                    $row[$field].Visibility = 'Visible'
                }
            }
            $row.Disclosure.IsChecked = $step.Key -in $expanded
        }
        $done = @($Run.Steps | Where-Object { $_.Status -eq 'Completed' }).Count
        $v.StepsTitle.Text = "$done of $($Run.Steps.Count) steps completed"
        $v.Duration.Text = if ($null -ne $Run.Metrics.StepSeconds) { Format-BBProgressTime $Run.Metrics.StepSeconds } else { '--' }
        $v.Installed.Text = if ($Run.Metrics -and 'Apps' -in $Run.Steps.Key) { [string]$Run.Metrics.InstalledIds.Count } else { '--' }
        $v.Removed.Text = if ($Run.Metrics -and 'Bloatware' -in $Run.Steps.Key) { [string]$Run.Metrics.RemovedNames.Count } else { '--' }
        $v.Recovered.Text = Format-BBRecoveredSpace $Run.Metrics.FreedBytes
        $v.Log.IsEnabled = $Run.LogPath -and $Run.LogPath -eq $Result.LogPath
        $v.Report.IsEnabled = $Run.ReportPath -and $Run.ReportPath -eq $Result.ReportPath
        $v.Restart.IsEnabled = $Result.Status -in 'Completed','RebootRequired','Attention' -and
            $Result.Status -eq $Run.Status -and -not ($Run.PendingUpdate -or $Run.UpdateReview) -and
            -not @($Run.Steps | Where-Object { $_.Status -in 'Running','Review' }).Count
        $v.Metrics.Visibility = 'Visible'
        $v.Actions.Visibility = 'Visible'
    } else {
        if ($sessionMatches -and $Result.Status -eq 'Failed') {
            $tone = 'Danger'
            $headline = 'Deployment failed'
            if ($Result.Message) { $note = $Result.Message }
        }
        foreach ($row in $p.Rows.Values) {
            if ($row.State -eq 'Running') { Set-BBProgressRowState $row Unconfirmed 'Missing completion record.' }
        }
    }
    $v.Outcome.Text = $headline
    $v.OutcomeNote.Text = $note
    $v.OutcomeNote.ToolTip = $note
    $v.Seal.SetResourceReference([Windows.Controls.Border]::BackgroundProperty,$tone)
    $v.Mark.Data = [Windows.Media.Geometry]::Parse($mark)
    $v.Live.Visibility = 'Collapsed'
    $v.Summary.Visibility = 'Visible'
    $v.StepsScroll.ScrollToTop()
}
