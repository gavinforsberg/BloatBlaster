# Build the two pages from the same definitions used by preview and setup.
function Initialize-BBTweakControls {
    $ui.TweakGroups.Children.Clear()
    $ui.EncryptionChoices.Children.Clear()
    $script:tweakBoxes = [ordered]@{}
    $build = Get-BBTweakBuild
    foreach ($section in (Get-BBTweakCatalog | Group-Object Group)) {
        $hostPanel = $ui.EncryptionChoices
        if ($section.Name -ne 'Security') {
            $card = [Windows.Controls.Border]::new()
            $card.Style = $window.Resources['Card']
            $card.Margin = '0,14,0,0'
            $hostPanel = [Windows.Controls.StackPanel]::new()
            $card.Child = $hostPanel
            $heading = [Windows.Controls.TextBlock]::new()
            $heading.Style = $window.Resources['Heading']
            $heading.Text = $section.Name
            $heading.Margin = '0,0,0,6'
            [void]$hostPanel.Children.Add($heading)
            [void]$ui.TweakGroups.Children.Add($card)
        }
        foreach ($t in $section.Group) {
            $status = Get-BBTweakState $t $null $build
            $box = [Windows.Controls.CheckBox]::new()
            $box.Margin = '0,8,0,6'
            $box.ToolTip = "$($t.Id)`n" + (($t.Values | ForEach-Object { "$($_.Path)\$($_.Name)" }) -join "`n")
            $panel = [Windows.Controls.StackPanel]::new()
            $title = [Windows.Controls.TextBlock]::new()
            $title.TextWrapping = 'Wrap'
            $title.Text = $t.Name
            $title.FontWeight = 'SemiBold'
            $caption = [Windows.Controls.TextBlock]::new()
            $caption.Style = $window.Resources['Caption']
            $caption.Margin = '0,3,0,0'
            $scope = if ($t.Values.Path -like 'HKLM*') {
                if ($t.Values.Path -like 'HKCU*') { 'PC and current account' } else { 'This PC' }
            } else { 'Current account' }
            $label = "$scope  /  $($status.Label)"
            if ($t.Warning) { $label += "   $($t.Warning)"; $caption.SetResourceReference([Windows.Controls.TextBlock]::ForegroundProperty,'Warn') }
            $caption.Text = $label
            [void]$panel.Children.Add($title)
            [void]$panel.Children.Add($caption)
            $box.Content = $panel
            $box.Tag = @{Definition=$t;Caption=$caption;Label=$label;Available=(!$status.Reason -and $state.Script.SupportsTweaks)}
            $box.Add_Click({ Update-StepSelection })
            [void]$hostPanel.Children.Add($box)
            $script:tweakBoxes[$t.Id] = $box
        }
    }
    $ui.UndoTweaks.IsEnabled = $false
    $ui.UndoTweaks.ToolTip = 'No backup available for this account.'
    if ($isAdmin) {
        try {
            $saved = Get-BBTweakBackup
            if ($saved.Changes.Count) {
                $ui.UndoTweaks.IsEnabled = $true
                $ui.UndoTweaks.ToolTip = "Restore $($saved.Changes.Count) values saved $($saved.Created)"
            }
        } catch { $ui.UndoTweaks.ToolTip = $_.Exception.Message }
    }
}

function Update-BBTweakConflicts {
    if (!$tweakBoxes.Count) { return }
    $keep = !$ui.StepBloatware.IsChecked -or !($bloatItems | Where-Object { $_.Name -eq 'Microsoft.Copilot' -and $_.IsChecked })
    $conflicts = @{
        DisableCopilot = $(if ($keep) { 'Copilot is marked Keep in Bloatware.' })
        DisableStartPhoneLink = $(if ($ui.OptStartMenu.IsChecked) { 'Included in Clean up the Start menu.' })
        DisableDeliveryOptimization = $(if ($ui.OptPrivacy.IsChecked) { 'Included in Apply privacy policies.' })
    }
    foreach ($key in $tweakBoxes.Keys) {
        $box = $tweakBoxes[$key]
        $box.IsEnabled = $box.Tag.Available -and !$conflicts[$key]
        if (!$box.IsEnabled) { $box.IsChecked = $false }
        $box.Tag.Caption.Text = if ($conflicts[$key]) { $conflicts[$key] } else { $box.Tag.Label }
    }
}

function Get-BBCheckedTweaks {
    foreach ($key in $tweakBoxes.Keys) { if ($tweakBoxes[$key].IsChecked) { $key } }
}

function Show-BBTweakUndo {
    if (!$isAdmin -or $state.Running) { return }
    $lock = [Threading.Mutex]::new($false,'Global\BloatBlaster.TechnicianSetup')
    $owned = $false
    try {
        try { $owned = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned = $true }
        if (!$owned) { throw 'Another setup is in progress.' }
        $saved = Get-BBTweakBackup
        if (!$saved.Changes.Count) { throw 'No settings to restore.' }
        $names = ($saved.Changes.Id | Sort-Object -Unique) -join ', '
        $msg = "Restore $($saved.Changes.Count) saved values from $($saved.Created)?`n`n$names`n`nLater changes will be preserved. This cannot recover cleared pins, reinstall apps or reverse other setup steps."
        if ([Windows.MessageBox]::Show($window,$msg,'Undo Windows tweaks','YesNo','Warning','No') -ne 'Yes') { return }
        Restore-BBTweaks $saved.RunId | ForEach-Object { Add-LogLine $_ }
        Show-Banner 'Restored saved Windows settings. Sign in again for shell changes. See Activity for details.'
    } catch { Show-Banner $_.Exception.Message }
    finally {
        if ($owned) { $lock.ReleaseMutex() }
        $lock.Dispose()
        $state.PlanHash = $null
        Initialize-BBTweakControls
        Update-StepSelection
    }
}
