# Presentation metadata only. Choices and package IDs always come from the
# active script. The same CheckItem instances feed setup, preview and presets.
$script:BBCatalogIcons = @{
    Browsers     = '#1467C7','M1 10 A9 9 0 1 1 19 10 A9 9 0 1 1 1 10 M1 10 H19 M10 1 C4 6 4 14 10 19 C16 14 16 6 10 1'
    Creative     = '#8547CE','M2 14 L14 2 L18 6 L6 18 L1 19 Z M11 5 L15 9 M2 14 L6 18'
    Development  = '#127B84','M6 5 L1 10 L6 15 M14 5 L19 10 L14 15 M12 2 L8 18'
    Documents    = '#B5454E','M4 1 H12 L17 6 V19 H4 Z M12 1 V6 H17 M7 10 H14 M7 14 H12'
    Files        = '#BB6815','M1 4 H8 L11 7 H19 V17 H1 Z M1 10 H19'
    Games        = '#316FA8','M6 5 H14 Q17 5 18 10 L19 15 Q19 19 14 14 H6 Q1 19 1 15 L2 10 Q3 5 6 5 Z M5 10 H9 M7 8 V12 M13 10 H13.5 M15 8 H15.5'
    Media        = '#AF3976','M1 10 A9 9 0 1 1 19 10 A9 9 0 1 1 1 10 M8 6 L14 10 L8 14 Z'
    Meetings     = '#404BD4','M1 5 H13 V15 H1 Z M13 9 L19 5 V15 L13 11'
    Network      = '#167B71','M6 1 H14 V6 H6 Z M10 6 V9 M5 13 V9 H15 V13 M2 13 H8 V18 H2 Z M12 13 H18 V18 H12 Z'
    Shopping     = '#996124','M3 6 H17 L18 18 H2 Z M7 9 V5 A3 3 0 1 1 13 5 V9'
    Social       = '#465DDD','M2 3 H18 V15 H10 L5 19 V15 H2 Z M6 8 H14 M6 11 H11'
    Utilities    = '#48637F','M2 5 H6 M10 5 H18 M2 15 H10 M14 15 H18 M6 5 A2 2 0 1 1 10 5 A2 2 0 1 1 6 5 M10 15 A2 2 0 1 1 14 15 A2 2 0 1 1 10 15'
    Other        = '#536484','M2 2 H8 V8 H2 Z M12 2 H18 V8 H12 Z M2 12 H8 V18 H2 Z M12 12 H18 V18 H12 Z'
}

function Get-BBAppCategory {
    param([string]$Id)
    switch -Regex ($Id) {
        '^(Google\.Chrome|Mozilla\.Firefox|DuckDuckGo\.|Waterfox\.)' { return 'Browsers' }
        '^(Adobe\.CreativeCloud|Canva\.|ShareX\.)' { return 'Creative' }
        '^(Git\.|GNU\.Nano|Microsoft\.VisualStudioCode|Python\.|Oracle\.VirtualBox)' { return 'Development' }
        '^(Adobe\.Acrobat|PDFgear\.|Bluebeam\.)' { return 'Documents' }
        '^(7zip\.|Dropbox\.|CopyTrans\.|Eraser\.|CodeSector\.|JAMSoftware\.)' { return 'Files' }
        '^(VideoLAN\.|Spotify\.|Apple\.iTunes)' { return 'Media' }
        '^(Zoom\.|GoTo\.|Cisco\.Webex)' { return 'Meetings' }
        '^(Cloudflare\.|Famatech\.|Insecure\.|OpenVPNTechnologies\.|PuTTY\.|Splashtop\.|WiresharkFoundation\.)' { return 'Network' }
        '^(CyberPowerSystemsInc\.|Google\.EarthPro|RevoUninstaller\.|Rufus\.|CrystalDewWorld\.)' { return 'Utilities' }
        default { return 'Other' }
    }
}

# Display name, category, impact and a specific reason for reviewing removal.
$script:BBPackageDetails = @{
    '4DF9E0F8.Netflix' = 'Netflix','Media','Low','Optional streaming app. Check for offline downloads.'
    '5319275A.WhatsAppDesktop' = 'WhatsApp','Social','Medium','Remove only if the client does not need desktop messaging.'
    '7EE7776C.LinkedInforWindows' = 'LinkedIn','Social','Low','Optional social app. LinkedIn remains available on the web.'
    'Amazon.com.Amazon' = 'Amazon','Shopping','Low','Optional shopping app. Purchases remain linked to the account.'
    'AmazonVideo.PrimeVideo' = 'Prime Video','Media','Low','Optional streaming app. Check for offline downloads.'
    'BytedancePte.Ltd.TikTok' = 'TikTok','Social','Low','Optional social video app. Check for local drafts.'
    'Clipchamp.Clipchamp' = 'Clipchamp','Creative','Medium','Video editor. Check for local projects before removal.'
    'Disney.37853FC22B2CE' = 'Disney+','Media','Low','Optional streaming app. Check for offline downloads.'
    'DropboxInc.Dropbox' = 'Dropbox','Files','Medium','Store client. Check whether the user relies on it for cloud files.'
    'DropboxInc.DropboxOEM' = 'Dropbox offer','Files','Low','OEM promotion for Dropbox storage.'
    'Facebook.Facebook' = 'Facebook','Social','Low','Optional social app. Facebook remains available on the web.'
    'Facebook.InstagramBeta' = 'Instagram','Social','Low','Optional social app. Check for local drafts.'
    'king.com.BubbleWitch3Saga' = 'Bubble Witch 3 Saga','Games','Low','Optional game. Unsynced progress may be lost.'
    'king.com.CandyCrushSaga' = 'Candy Crush Saga','Games','Low','Optional game. Unsynced progress may be lost.'
    'king.com.CandyCrushSodaSaga' = 'Candy Crush Soda Saga','Games','Low','Optional game. Unsynced progress may be lost.'
    'Microsoft.BingSearch' = 'Bing Search','Utilities','Medium','Optional search app. Keep to retain the app or hide online suggestions in Windows tweaks.'
    'Microsoft.BingNews' = 'Microsoft News','Media','Low','Optional news feed. Removing it also removes the app notifications.'
    'Microsoft.BingWeather' = 'MSN Weather','Utilities','Low','Optional forecast app. Removing it stops its weather alerts.'
    'Microsoft.Copilot' = 'Microsoft Copilot','Utilities','Medium','Standalone assistant. Check whether the user relies on it.'
    'Microsoft.GamingApp' = 'Xbox','Games','Medium','Game Pass client. Keep for game downloads and library management.'
    'Microsoft.Xbox.TCUI' = 'Xbox sign-in UI','Games','Medium','Provides Xbox account dialogs used by games.'
    'Microsoft.XboxApp' = 'Xbox Console Companion','Games','Low','Legacy companion app for Xbox consoles.'
    'Microsoft.XboxGameOverlay' = 'Xbox Game Overlay','Games','Medium','Provides in-game controls for compatible games.'
    'Microsoft.XboxGamingOverlay' = 'Xbox Game Bar','Games','Medium','Provides Win+G, screen capture and gaming widgets.'
    'Microsoft.XboxIdentityProvider' = 'Xbox Identity Provider','Games','Medium','Some games require this component for account sign-in.'
    'Microsoft.XboxSpeechToTextOverlay' = 'Xbox speech overlay','Games','Medium','Provides accessibility features for in-game chat.'
    'PricelinePartnerNetwork.Booking.comBigsavingsonhot' = 'Booking.com','Shopping','Low','Optional travel booking app.'
    'SpotifyAB.SpotifyMusic' = 'Spotify','Media','Low','Store music player. Check for offline downloads.'
}

function Format-BBPackageSize {
    param($Bytes)
    if ($null -eq $Bytes) { return 'Unknown' }
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -lt 1MB) { return '<1 MB' }
    '{0:N0} MB' -f ($Bytes / 1MB)
}

function New-BBCatalogRow {
    param($Page, $Item, [switch]$Required)
    $id = [string]$Item.Id
    $entry = if ($Page.Result) { $Page.Result.Entries[$id] }
    $name = $Item.Name
    $info = ''
    $scope = ''
    $reason = ''
    $size = $null
    $priority = 1
    $caution = $false
    $locked = $false
    $status = 'Unknown'
    if ($Page.Key -eq 'Bloat') {
        $details = $script:BBPackageDetails[$id]
        if (-not $details) { $details = $id,'Other','Review','Custom package. Confirm its purpose and dependencies before removal.' }
        $name, $category, $value, $reason = $details
        $subtitle = $id
        $present = $entry.Installed -or $entry.Provisioned
        $locked = $entry.Protected -or $id -match 'McAfee' -or $id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]+$'
        $ifOff = 'Keep'
        $ifOn = 'Remove'
        $scope = 'AppX'
        $priority = 2
        if ($entry.Installed) {
            $priority = 0
            $status = 'Installed'
            if ($entry.Provisioned) { $scope = 'AppX + image' }
        }
        elseif ($entry.Provisioned) { $priority = 1; $status = 'Provisioned'; $scope = 'AppX image' }
        elseif ($entry -and $Page.Result.Complete) { $priority = 3; $status = 'Absent'; $ifOn = 'If present' }
        if ($locked) {
            $reason = 'Setup skips protected, shared or excluded package identities.'
            $value = 'Protected'
            $ifOn = 'Keep'
        }
        else { $size = $entry.Bytes }
        $caution = $value -ne 'Low'
        $info = "$status ($scope). Risk - $value. $reason"
    }
    else {
        $category = Get-BBAppCategory $id
        $subtitle = $category + '  ' + [char]0x00B7 + '  ' + $id
        $present = [bool]$entry.Present
        if ($present) {
            $status = if ($entry.Installed) { $entry.Installed } else { 'Installed' }
        }
        elseif ($entry -and $Page.Result.Complete) { $status = 'Not detected' }
        $value = if ($entry.Available) { $entry.Available } else { 'Unknown' }
        $ifOff = if ($present) { 'Installed' } else { 'Skip' }
        $ifOn = if ($Required) { 'Required' } elseif ($present) { 'Installed' } else { 'Install' }
        $info = "Installed - $status. Available - $value."
        if ($Required) { $priority = 0; $info += ' Required when the Apps step runs.' }
    }
    $icon = $script:BBCatalogIcons[$category]
    [pscustomobject]@{
        Item=$Item; Name=$name; Id=$id; Category=$category; Subtitle=$subtitle; Icon=$icon[1]; IconColor=$icon[0]
        Required=[bool]$Required; Editable=(-not $Required); Protected=$locked; Priority=$priority; Present=$present
        IfOn=$ifOn; IfOff=$ifOff; Status=$status; Value=$value; Scope=$scope; Bytes=$size; Size=Format-BBPackageSize $size
        Caution=$caution; Reason=$reason; Tip="$name ($id)`n$category. $info"
        BloatDetails=if ($Page.Key -eq 'Bloat') { 'Visible' } else { 'Collapsed' }
    }
}

function Get-BBCatalogSummary {
    $apps = $script:BBCatalog.Apps
    $bloat = $script:BBCatalog.Bloat
    $detected = @($bloat.Data | Where-Object Present)
    $removing = @($detected | Where-Object { $_.Item.IsChecked -and -not $_.Protected })
    $sizes = @($removing | Where-Object { $null -ne $_.Bytes })
    [pscustomobject]@{
        InstalledApps = $(if ($apps.Result.Complete) { @($apps.Data | Where-Object Present).Count })
        DetectedBloat = $(if ($bloat.Result.Complete -or $detected.Count) { $detected.Count })
        SelectedRemovals = $(if ($bloat.Result.Complete -or $detected.Count) { $removing.Count })
        EstimatedBytes = $(if ($sizes.Count) { [long](($sizes | Measure-Object Bytes -Sum).Sum) })
        Measured = $sizes.Count
        AppsScanned = [bool]$apps.Result.Complete
        BloatScanned = [bool]$bloat.Result.Complete
        Scanning = [bool]($apps.Job -or $bloat.Job)
    }
}

function Update-BBCatalogCounts {
    param($Page)
    $summary = Get-BBCatalogSummary
    $c = $Page.Controls
    $visible = @($Page.Filtered | Where-Object Editable)
    $c.SelectAll.IsEnabled = [bool]($visible | Where-Object { -not $_.Item.IsChecked -and -not $_.Protected })
    $c.Clear.IsEnabled = [bool]($visible | Where-Object { $_.Item.IsChecked })
    $selected = @($Page.Data | Where-Object { $_.Editable -and $_.Item.IsChecked -and -not $_.Protected }).Count
    $dot = '  ' + [char]0x00B7 + '  '
    $scan = if ($Page.Job) { 'Scanning' + [char]0x2026 }
            elseif ($Page.Result) { $Page.Result.Note }
            else { 'Ready to scan' }
    if ($Page.Key -eq 'Bloat') {
        $c.Count.Text = "$selected selected$dot$($Page.Filtered.Count) shown"
        if ($null -ne $summary.DetectedBloat) {
            $scan += "$dot$($summary.DetectedBloat) detected$dot$($summary.SelectedRemovals) to remove"
            if ($summary.SelectedRemovals) {
                $scan += "$dot" + 'Est. space saved ' + (Format-BBPackageSize $summary.EstimatedBytes)
                if ($summary.Measured -and $summary.Measured -lt $summary.SelectedRemovals) {
                    $scan += " ($($summary.Measured) measured)"
                }
            }
        }
        $c.Status.ToolTip = 'Estimate from selected AppX file sizes. Shared files, encryption and compression can change actual savings.'
    }
    else {
        $required = @($Page.Data | Where-Object Required).Count
        $c.Count.Text = "$selected optional selected$dot$required required$dot$($Page.Filtered.Count) shown"
        if ($summary.AppsScanned) { $scan += "$dot$($summary.InstalledApps) installed in this catalog" }
        $c.Status.ToolTip = 'WinGet can omit or truncate package IDs and versions. Setup rechecks each exact ID.'
    }
    $c.Status.Text = $scan
    $c.Count.ToolTip = $c.Count.Text
    $c.ScanLabel.Text = if ($summary.Scanning) { 'Scanning' } elseif ($Page.Result) { 'Rescan' } else { 'Scan' }
    $c.Scan.IsEnabled = -not $summary.Scanning
}

function Set-BBCatalogFilter {
    param($Page, [switch]$Top)
    if ($Page.Loading) { return }
    $c = $Page.Controls
    $query = $c.Search.Text.Trim()
    $c.Hint.Visibility = if ($c.Search.Text) { 'Hidden' } else { 'Visible' }
    $category = $c.Category.SelectedItem
    $Page.Filtered = @(foreach ($row in $Page.Data) {
        if ($category -eq 'Required' -and -not $row.Required) { continue }
        if ($category -eq 'Optional' -and $row.Required) { continue }
        if ($category -notin 'All categories','Required','Optional' -and $category -ne $row.Category) { continue }
        if ($c.SelectedOnly.IsChecked -and (-not $row.Item.IsChecked -or $row.Protected)) { continue }
        if ($c.DetectedOnly.IsChecked -and -not $row.Present) { continue }
        if ($query -and $row.Name.IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and
            $row.Id.IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
        $row
    })
    $c.Rows.ItemsSource = $Page.Filtered
    $c.Empty.Visibility = if ($Page.Filtered.Count) { 'Collapsed' } else { 'Visible' }
    $c.EmptyText.Text = if (-not $Page.Data.Count) { 'No entries in this script' } else { 'No matches' }
    $c.Reset.Visibility = if ($Page.Data.Count) { 'Visible' } else { 'Collapsed' }
    if ($Top) { $c.Scroll.ScrollToHome() }
    Update-BBCatalogCounts $Page
}

function Refresh-BBCatalog {
    param([ValidateSet('Apps','Bloat')][string[]]$Page = @('Apps','Bloat'))
    if (-not $script:BBCatalog) { return }
    foreach ($key in $Page) {
        $p = $script:BBCatalog[$key]
        $rows = @(
            if ($key -eq 'Apps') {
                foreach ($a in $state.Script.Required) {
                    $item = New-Object BloatBlasterGui.CheckItem -Property @{ Id=$a.Id; Name=$a.Name; IsChecked=$true }
                    New-BBCatalogRow $p $item -Required
                }
                foreach ($item in $optItems) { New-BBCatalogRow $p $item }
            }
            else {
                foreach ($item in $bloatItems) { New-BBCatalogRow $p $item }
            }
        )
        $p.Data = @($rows | Sort-Object Priority,Name)
        $p.Loading = $true
        $box = $p.Controls.Category
        $previous = $box.SelectedItem
        $groups = @('All categories')
        if ($key -eq 'Apps') { $groups += 'Optional','Required' }
        $groups += @($rows | Select-Object -ExpandProperty Category -Unique | Sort-Object)
        $box.ItemsSource = $groups
        $box.SelectedItem = if ($previous -in $groups) { $previous } else { $groups[0] }
        $p.Loading = $false
        Set-BBCatalogFilter $p
    }
}

function Set-BBCatalogSelection {
    param($Page, [bool]$Checked, [switch]$Bulk)
    if ($Bulk) {
        foreach ($row in $Page.Filtered) {
            if ($row.Editable -and (-not $Checked -or -not $row.Protected)) { $row.Item.IsChecked = $Checked }
        }
    }
    if ($Checked) {
        if ($Page.Key -eq 'Apps') {
            $ui.StepWinGet.IsChecked = $true
            $ui.StepApps.IsChecked = $true
        }
        else { $ui.StepBloatware.IsChecked = $true }
    }
    if ($Page.Controls.SelectedOnly.IsChecked) { Set-BBCatalogFilter $Page }
    else { Update-BBCatalogCounts $Page }
    Update-StepSelection
}

function Focus-BBCatalogSearch {
    param([ValidateSet('Apps','Bloat')][string]$Page)
    $search = $script:BBCatalog[$Page].Controls.Search
    [void]$search.Focus()
    $search.SelectAll()
}

function Initialize-BBCatalog {
    param($AppsHost, $BloatHost, [string]$Root)
    $script:BBCatalog = @{
        InventoryPath=Join-Path $Root 'CatalogInventory.ps1'
        Timer=[Windows.Threading.DispatcherTimer]::new()
    }
    $script:BBCatalog.Timer.Interval = [TimeSpan]::FromMilliseconds(240)
    $script:BBCatalog.Timer.Add_Tick({ Complete-BBCatalogScan })
    $markup = [IO.File]::ReadAllText((Join-Path $Root 'Catalog.xaml'))
    foreach ($key in 'Apps','Bloat') {
        $view = [Windows.Markup.XamlReader]::Parse($markup)
        $c = @{}
        foreach ($name in 'Search','Hint','Scan','ScanLabel','Count','Category','SelectedOnly','DetectedOnly',
            'SelectAll','Clear','AppHead','StatusHead','ValueHead','Scroll','Rows','Empty','EmptyText','Reset','Status','Note') {
            $c[$name] = $view.FindName($name)
            $c[$name].Tag = $key
        }
        $script:BBCatalog[$key] = @{ Key=$key; Controls=$c; Data=@(); Filtered=@(); Result=$null; Job=$null }
        if ($key -eq 'Bloat') {
            $c.DetectedOnly.Visibility = 'Visible'
            $c.AppHead.Text = 'Package'
            $c.StatusHead.Text = 'Status / type'
            $c.ValueHead.Text = 'Risk / size'
            $c.Clear.Content = 'Keep visible'
            $c.Note.Text = 'Checked packages are removed for all users and new profiles. This step also cleans promotional shortcuts and native Dropbox offers.'
            $BloatHost.Content = $view
        }
        else {
            $c.Note.Text = 'Setup installs missing selections and required apps, then upgrades all eligible WinGet apps, including those outside this list.'
            $AppsHost.Content = $view
        }
        $filter = { Set-BBCatalogFilter $script:BBCatalog[$this.Tag] -Top }
        $c.Search.Add_TextChanged($filter)
        $c.Category.Add_SelectionChanged($filter)
        $c.SelectedOnly.Add_Click($filter)
        $c.DetectedOnly.Add_Click($filter)
        $c.SelectAll.Add_Click({ Set-BBCatalogSelection $script:BBCatalog[$this.Tag] $true -Bulk })
        $c.Clear.Add_Click({ Set-BBCatalogSelection $script:BBCatalog[$this.Tag] $false -Bulk })
        $c.Scan.Add_Click({ Start-BBCatalogScan })
        $c.Reset.Add_Click({
            $p = $script:BBCatalog[$this.Tag]
            $p.Loading = $true
            $p.Controls.Search.Clear()
            $p.Controls.Category.SelectedIndex = 0
            $p.Controls.SelectedOnly.IsChecked = $false
            $p.Controls.DetectedOnly.IsChecked = $false
            $p.Loading = $false
            Set-BBCatalogFilter $p -Top
        })
        $c.Rows.AddHandler([Windows.Controls.Primitives.ButtonBase]::ClickEvent, [Windows.RoutedEventHandler]{
            param($sender, $eventArgs)
            Set-BBCatalogSelection $script:BBCatalog[$sender.Tag] $eventArgs.OriginalSource.IsChecked
        })
    }
    Refresh-BBCatalog
}

function Start-BBCatalogScan {
    if (-not $script:BBCatalog -or (Get-BBCatalogSummary).Scanning) { return }
    # Separate jobs let AppX results arrive even when the WinGet source is
    # offline. Only the dispatcher reads or updates the live WPF objects.
    foreach ($page in $script:BBCatalog.Bloat, $script:BBCatalog.Apps) {
        if (-not $page.Data.Count) { continue }
        $worker = [PowerShell]::Create()
        try {
            $ids = [string[]]@($page.Data | ForEach-Object Id)
            [void]$worker.AddScript({
                param($inventory, $key, $ids)
                $ErrorActionPreference = 'Stop'
                . $inventory
                if ($key -eq 'Bloat') { Get-BBCatalogPackages -Ids $ids }
                else { Get-BBCatalogVersions -Ids $ids }
            }).AddArgument($script:BBCatalog.InventoryPath).AddArgument($page.Key).AddArgument($ids)
            $page.Job = @{ Worker=$worker; Handle=$worker.BeginInvoke() }
        }
        catch {
            $worker.Dispose()
            $page.Result = @{ Entries=@{}; Complete=$false; Note='Could not start inventory' }
            Refresh-BBCatalog $page.Key
        }
    }
    Update-BBCatalogCounts $script:BBCatalog.Apps
    Update-BBCatalogCounts $script:BBCatalog.Bloat
    if ((Get-BBCatalogSummary).Scanning) { $script:BBCatalog.Timer.Start() }
}

function Complete-BBCatalogScan {
    foreach ($page in $script:BBCatalog.Bloat, $script:BBCatalog.Apps) {
        $job = $page.Job
        if (-not $job -or -not $job.Handle.IsCompleted) { continue }
        try { $page.Result = $job.Worker.EndInvoke($job.Handle)[0] }
        catch { $page.Result = $null }
        finally { $job.Worker.Dispose(); $page.Job = $null }
        if (-not $page.Result) {
            $page.Result = @{ Entries=@{}; Complete=$false; Note='Inventory unavailable. Try scanning again.' }
        }
        # Always rebuild against the current script and checkbox objects.
        # A user may have changed selections while this query was running.
        Refresh-BBCatalog $page.Key
        Update-Summary
    }
    if (-not ($script:BBCatalog.Apps.Job -or $script:BBCatalog.Bloat.Job)) {
        $script:BBCatalog.Timer.Stop()
        Update-BBCatalogCounts $script:BBCatalog.Apps
        Update-BBCatalogCounts $script:BBCatalog.Bloat
    }
}

function Stop-BBCatalogScan {
    if (-not $script:BBCatalog) { return }
    $script:BBCatalog.Timer.Stop()
    foreach ($page in $script:BBCatalog.Bloat, $script:BBCatalog.Apps) {
        if ($page.Job) {
            # Called on window close. A stalled inventory must not keep the
            # window open while Windows finishes servicing a read request.
            $job = $page.Job
            $page.Job = $null
            if ($job.Handle.IsCompleted) { $job.Worker.Dispose() }
            else { [void]$job.Worker.BeginStop($null, $null) }
        }
    }
}
