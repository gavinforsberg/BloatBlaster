# Queries used only by the catalog's background runspaces. Never import or
# execute the selected setup script here. The only input is a list of IDs.

function Read-BBPackageBytes {
    param([string]$Location)

    # The installed block map records each file's uncompressed size. Avoid
    # walking user directories, counting duplicate bundle entries or taking
    # ownership of WindowsApps. Shared files can make actual savings smaller.
    if (-not $Location) { return }
    $reader = $null
    try {
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = 'Prohibit'
        $settings.XmlResolver = $null
        $settings.MaxCharactersInDocument = 16MB
        $reader = [Xml.XmlReader]::Create([IO.Path]::Combine($Location, 'AppxBlockMap.xml'), $settings)
        [long]$total = 0
        while ($reader.Read()) {
            if ($reader.NodeType -eq 'Element' -and $reader.LocalName -eq 'File') {
                $length = $reader.GetAttribute('Size')
                if ($length -notmatch '^[0-9]+$') { return }
                $total += [long]$length
            }
        }
        if ($total -gt 0) { $total }
    }
    catch { } # The package can be unreadable or in the middle of an update.
    finally { if ($reader) { $reader.Dispose() } }
}

function Get-BBCatalogPackages {
    param([string[]]$Ids)
    $ProgressPreference = 'SilentlyContinue'
    $allUsers = $true
    $installedOK = $true
    $imageOK = $true
    try {
        $installed = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main,Bundle,Framework -ErrorAction Stop)
    }
    catch {
        $allUsers = $false
        try { $installed = @(Get-AppxPackage -PackageTypeFilter Main,Bundle,Framework -ErrorAction Stop) }
        catch { $installedOK = $false; $installed = @() }
    }
    try { $image = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop) }
    catch { $imageOK = $false; $image = @() }

    $entries = @{}
    foreach ($id in $Ids) {
        $matches = @($installed | Where-Object { $_.Name -eq $id })
        $provisioned = @($image | Where-Object { $_.DisplayName -eq $id })
        $protected = [bool]($matches | Where-Object { $_.NonRemovable -or $_.IsFramework })
        $size = $null
        if (-not $protected) {
            foreach ($p in ($matches | Where-Object { -not $_.IsBundle } | Sort-Object PackageFullName -Unique)) {
                $bytes = Read-BBPackageBytes $p.InstallLocation
                if ($null -eq $bytes) { $size = $null; break }
                $size = [long]$size + $bytes
            }
        }
        $entries[$id] = [pscustomobject]@{
            Installed = $matches.Count -gt 0
            Provisioned = $provisioned.Count -gt 0
            Protected = $protected
            Bytes = $size
        }
    }
    $coverage = @()
    if ($allUsers) { $coverage += 'all users' }
    elseif ($installedOK) { $coverage += 'current user' }
    if ($imageOK) { $coverage += 'provisioned apps' }
    $complete = $allUsers -and $imageOK
    $note = if ($complete) { 'All users and provisioning checked' }
            elseif ($coverage.Count) { 'Partial scan (' + ($coverage -join ', ') + ')' }
            else { 'Windows package inventory unavailable' }
    [pscustomobject]@{ Entries=$entries; Complete=$complete; Note=$note }
}

function Invoke-BBVersionQuery {
    param([string]$Path, [ValidateSet('list','search')][string]$Mode)

    # Use two fixed, read-only queries, regardless of catalog size. No imported
    # names or paths are interpolated into the process arguments. Do not accept
    # source agreements or repair a missing client from the inventory panel.
    $process = [Diagnostics.Process]::new()
    try {
        $start = $process.StartInfo
        $start.FileName = $Path
        $start.Arguments = if ($Mode -eq 'search') { 'search --query "" --source winget --disable-interactivity' }
                           else { 'list --source winget --disable-interactivity' }
        $start.UseShellExecute = $false
        $start.CreateNoWindow = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $start.StandardOutputEncoding = [Text.Encoding]::UTF8
        if (-not $process.Start()) { return }
        $output = $process.StandardOutput.ReadToEndAsync()
        $errors = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            # This process is only the version query started immediately above.
            $process.Kill()
            return
        }
        if ($process.ExitCode -eq 0 -and $output.Wait(2000)) { $output.Result }
    }
    catch { }
    finally { $process.Dispose() }
}

function ConvertFrom-BBVersionTable {
    param([string]$Table, [string[]]$Ids, [switch]$Installed)
    $entries = @{}
    if (-not $Table -or -not $Ids.Count) { return $entries }
    # WinGet localizes its headings and truncates long IDs to the console
    # width. Match only complete IDs as tokens and never infer a version.
    $alternatives = ($Ids | ForEach-Object { [regex]::Escape($_) }) -join '|'
    $pattern = '(?i)\s(' + $alternatives + ')\s+(\S+)(?:\s+(\S+))?'
    foreach ($line in ($Table -split '\r?\n')) {
        if ($line -notmatch $pattern) { continue }
        $id = $Matches[1]
        $version = $Matches[2]
        $next = $Matches[3]
        if ($version -match '[\u2026]|\.\.\.$') { $version = '' }
        if ($Installed) {
            if ($next -notmatch '^[vV]?\d[\w.\-+]*$') { $next = '' }
            $entries[$id] = @{ Installed=$version; Available=$next }
        }
        elseif ($version -match '\d') { $entries[$id] = $version }
    }
    $entries
}

function Get-BBCatalogVersions {
    param([string[]]$Ids)
    $client = Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction SilentlyContinue |
        Sort-Object Version -Descending | Select-Object -First 1
    $exe = if ($client.InstallLocation -and $client.PublisherId -eq '8wekyb3d8bbwe') {
        [IO.Path]::Combine($client.InstallLocation, 'winget.exe')
    }
    $entries = @{}
    if ($exe -and [IO.File]::Exists($exe) -and $Ids.Count) {
        $list = Invoke-BBVersionQuery $exe list
        $search = Invoke-BBVersionQuery $exe search
        $installed = ConvertFrom-BBVersionTable $list $Ids -Installed
        $available = ConvertFrom-BBVersionTable $search $Ids
        foreach ($id in $Ids) {
            $entries[$id] = [pscustomobject]@{
                Present = $installed.ContainsKey($id)
                Installed = $installed[$id].Installed
                Available = if ($installed[$id].Available) { $installed[$id].Available } else { $available[$id] }
            }
        }
    }
    $note = if ($list -and $search) { 'WinGet inventory checked' }
            elseif ($list) { 'WinGet catalog unavailable' }
            elseif ($search) { 'Installed versions unavailable' }
            else { 'WinGet inventory unavailable' }
    [pscustomobject]@{ Entries=$entries; Complete=[bool]$list; Note=$note }
}
