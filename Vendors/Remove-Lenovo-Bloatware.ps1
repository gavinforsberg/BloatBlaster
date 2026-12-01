<#
Remove common Lenovo bloatware and commonly preinstalled Lenovo software.

Designed for remote deployment as Administrator or LocalSystem.
Uses AppX removal, provisioned package removal, registry-based Win32 uninstall discovery,
service cleanup, scheduled task cleanup, shortcut cleanup, and stale uninstall-entry cleanup.

By default this avoids Lenovo driver/firmware/hotkey/system-interface components.
#>

[CmdletBinding()]
param(
    [switch]$KeepVantage,
    [switch]$KeepLenovoUtility,
    [switch]$RemoveUserData,
    [string]$LogPath = "C:\ProgramData\Lenovo_Bloatware_Removal.log",
    [ValidateRange(30, 900)][int]$UninstallTimeoutSeconds = 180
)

$ErrorActionPreference = "Continue"
$script:CompletedUninstalls = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:RemovalIssues = [Collections.Generic.List[string]]::new()
$script:AdditionalProductPattern = 'Legion\s*Space|Lenovo\s*AI\s*Now|LenovoAINow|(?:Motorola|Lenovo)\s*Smart\s*Connect|^(?:Smart\s*Connect|AI\s*Now)(?:\s|$)'

function Test-IsAddedProduct {
    param([string]$Name)
    return ($Name -match $script:AdditionalProductPattern)
}

function Get-AdditionalProductPaths {
    $relativePaths = @('Lenovo\LegionSpace', 'Lenovo\Legion Space', 'Lenovo\Lenovo LegionSpace',
        'Lenovo\AINow', 'Lenovo\AI Now', 'Lenovo\Lenovo AI Now', 'Lenovo\LenovoAINow',
        'Lenovo\SmartConnect', 'Lenovo\Smart Connect', 'Motorola\SmartConnect',
        'Motorola\Smart Connect', 'Motorola Smart Connect')
    $result = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($base in @($env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if (-not $base) { continue }
        foreach ($relative in $relativePaths) { [void]$result.Add((Join-Path $base $relative)) }
    }
    $profiles = @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath })
    foreach ($profile in $profiles) {
        foreach ($area in @('AppData\Local', 'AppData\Roaming', 'AppData\Local\Programs')) {
            foreach ($relative in $relativePaths) {
                [void]$result.Add((Join-Path (Join-Path $profile.LocalPath $area) $relative))
            }
        }
    }
    foreach ($path in $result) { $path }
}

function Assert-LocalProductTree {
    param([string]$Path)
    $current = [IO.Path]::GetFullPath($Path)
    if ($current.StartsWith('\\') -or $current -eq [IO.Path]::GetPathRoot($current)) { throw 'Unsafe directory target.' }
    while ($current) {
        if ((Test-Path -LiteralPath $current) -and
            ((Get-Item -LiteralPath $current -Force -ErrorAction Stop).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point in target path: $current"
        }
        $parent = [IO.Directory]::GetParent($current)
        if (-not $parent) { break }
        $current = $parent.FullName
    }
    foreach ($item in @(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse point inside target: $($item.FullName)" }
        if ($item.PSIsContainer) { Assert-LocalProductTree $item.FullName }
    }
}

function Write-Log {
    param([string]$Message)

    $timestamp = [DateTime]::Now.ToString("yyyy-MM-dd HH:mm:ss")
    $line = "[$timestamp] $Message"
    [Console]::Out.WriteLine($line)

    try {
        $logFolder = Split-Path -Path $LogPath -Parent
        if ($logFolder -and -not (Test-Path -LiteralPath $logFolder)) {
            New-Item -Path $logFolder -ItemType Directory -Force | Out-Null
        }
        Add-Content -LiteralPath $LogPath -Value $line -ErrorAction Stop
    }
    catch {
        Write-Output "Unable to write to log path: $LogPath"
    }
}

function Test-IsLenovoBloatAppxName {
    param([string]$Name)

    if (-not $Name) {
        return $false
    }

    # Store identities can omit the spaces and vendor in the displayed title.
    if ($Name -match '(?i)LegionSpace|(?:Lenovo|E046[0-9A-F]{4}|Motorola)\.[\w.]*?(?:AINow|SmartConnect|LenovoAI)|LenovoAINow|MotorolaSmartConnect|5A894077\.McAfeeSecurity|McAfee\.Security') {
        return $true
    }

    if (($Name -match "Lenovo(Vantage|Companion|Settings)") -and $KeepVantage) {
        return $false
    }

    if (($Name -match "LenovoUtility|Lenovo.Utility") -and $KeepLenovoUtility) {
        return $false
    }

    return ($Name -match "E046963F\.LenovoCompanion|E046963F\.LenovoSettings|E046963F\.LenovoVantage|E046963F\.LenovoUtility|Lenovo(Vantage|Companion|Settings|Utility|Welcome|Now|SmartAppearance|Voice|DisplayRefresh)|Lenovo\.SmartAppearance|Lenovo\.LenovoWelcome|Lenovo\.LenovoNow|Lenovo\.Voice")
}

function Test-IsLenovoBloatProgramName {
    param([string]$Name)

    if (-not $Name) {
        return $false
    }

    $excludePattern = "Driver|Firmware|BIOS|Hotkey|Power Management Driver|System Interface Foundation|System Interface Foundation Service|Lenovo PM Device|Lenovo Intelligent Sensing|Keyboard|Mouse|Touchpad|TrackPoint|Audio|WLAN|Bluetooth|Graphics|Display Driver|Thunderbolt|Dock|USB|Camera Driver|Monitor|Printer|Update Retriever"
    $includePattern = "Lenovo Vantage|Lenovo Commercial Vantage|Lenovo Companion|Lenovo Settings|Lenovo Utility|Lenovo Welcome|Lenovo Now|Lenovo Smart Appearance|Lenovo Voice|Lenovo App Explorer|Lenovo Service Bridge|Lenovo Solution Center|Lenovo Registration|Lenovo Customer Feedback|Lenovo Experience Improvement|Lenovo Welcome Center|Lenovo Migration Assistant|Lenovo User Guide|Lenovo Quick Clean|Lenovo Smart Meeting|Lenovo View|Lenovo Display Refresh|Lenovo Smart Privacy|McAfee|Norton|ExpressVPN|Dropbox|Amazon|Booking.com|WildTangent|Candy Crush|Spotify"

    if ($Name -match $excludePattern) {
        return $false
    }

    if (($Name -match "Lenovo Vantage|Lenovo Commercial Vantage|Lenovo Companion|Lenovo Settings") -and $KeepVantage) {
        return $false
    }

    if (($Name -match "Lenovo Utility") -and $KeepLenovoUtility) {
        return $false
    }

    return (($Name -match $includePattern) -or (Test-IsAddedProduct $Name))
}

function Get-LenovoBloatUninstallEntries {
    $uninstallPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )

    Get-ItemProperty -Path $uninstallPaths -ErrorAction SilentlyContinue |
        Where-Object {
            (Test-IsLenovoBloatProgramName -Name $_.DisplayName) -or
            ((Test-IsLenovoBloatProgramName -Name $_.InstallLocation) -and $_.Publisher -match "Lenovo|McAfee|Norton|Symantec|ExpressVPN|Dropbox|Amazon|WildTangent|Spotify")
        } |
        Sort-Object -Property PSPath -Unique
}

function Remove-LenovoBloatUninstallEntries {
    foreach ($entry in @(Get-LenovoBloatUninstallEntries)) {
        # Never conceal an unsupported/failed uninstall, particularly McAfee.
        if ($entry.DisplayName -match 'McAfee' -or $entry.WindowsInstaller -eq 1 -or
            -not $script:CompletedUninstalls.Contains([string]$entry.PSPath)) { continue }
        if (-not $entry.PSPath) {
            continue
        }

        try {
            if (-not $entry.InstallLocation -or (Test-Path -LiteralPath $entry.InstallLocation)) { continue }
            Remove-Item -LiteralPath $entry.PSPath -Recurse -Force -ErrorAction Stop
            Write-Log "Removed stale uninstall registry entry: $($entry.DisplayName)"
        }
        catch {
            Write-Log "Unable to remove uninstall registry entry: $($entry.DisplayName)"
        }
    }
}

function Invoke-ProcessAndWait {
    param(
        [string]$FilePath,
        [string]$Arguments
    )

    Write-Log "Running: $FilePath $Arguments"

    $process = $null
    try {
        $process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -PassThru -WindowStyle Hidden -ErrorAction Stop
        if (-not $process.WaitForExit($UninstallTimeoutSeconds * 1000)) {
            try { $process.Kill() } catch {}
            throw "Uninstaller timed out after $UninstallTimeoutSeconds seconds."
        }
        Write-Log "Exit code: $($process.ExitCode)"
        if ($process.ExitCode -notin @(0, 3010, 1605, 1614)) {
            $script:LenovoUninstallHadFailure = $true
        }
        return $process.ExitCode
    }
    catch {
        Write-Log "Failed to run uninstall command. $($_.Exception.Message)"
        $script:LenovoUninstallHadFailure = $true
        return 1
    }
    finally {
        if ($process) { $process.Dispose() }
    }
}

function Split-CommandLine {
    param([string]$Command)

    if ($Command -match '^\s*"([^"]+)"\s*(.*)$') {
        return @{
            FilePath = $Matches[1]
            Arguments = $Matches[2]
        }
    }

    if ($Command -match '^\s*(.+?\.exe)(?:\s+(.*))?$') {
        return @{ FilePath = $Matches[1]; Arguments = [string]$Matches[2] }
    }
    $parts = $Command.Trim() -split "\s+", 2
    return @{
        FilePath = $parts[0]
        Arguments = if ($parts.Count -gt 1) { $parts[1] } else { "" }
    }
}

function Invoke-LenovoBloatUninstallEntry {
    param($Entry)

    $quietCommand = $Entry.QuietUninstallString
    $regularCommand = $Entry.UninstallString
    $productCode = $Entry.PSChildName

    $isMcAfee = $Entry.DisplayName -match 'McAfee'
    if ($productCode -match "^\{[A-Fa-f0-9-]{36}\}$" -and
        ($Entry.WindowsInstaller -eq 1 -or $regularCommand -match '(?i)msiexec(?:\.exe)?')) {
        return Invoke-ProcessAndWait -FilePath "msiexec.exe" -Arguments "/x $productCode /qn /norestart /L*v `"$LogPath.msi.log`""
    }

    $command = if ($quietCommand) { $quietCommand } else { $regularCommand }

    if (-not $command) {
        Write-Log "No uninstall command found for: $($Entry.DisplayName)"
        $script:LenovoUninstallHadFailure = $true
        return 1
    }

    if ($command -match '(?i)msiexec(?:\.exe)?' -and $command -match "\{[A-Fa-f0-9-]{36}\}") {
        $guid = $Matches[0]
        return Invoke-ProcessAndWait -FilePath "msiexec.exe" -Arguments "/x $guid /qn /norestart /L*v `"$LogPath.msi.log`""
    }

    $parsed = Split-CommandLine -Command $command
    $exePath = $parsed.FilePath
    $arguments = $parsed.Arguments

    if ($isMcAfee) {
        # The consumer UI host is interactive even with guessed /quiet switches.
        # Accept only an advertised quiet command with explicit silent flags.
        if (-not $quietCommand -or $exePath -match '(?i)(mcuihost|mcclnui|mcpr)\.exe$' -or
            $arguments -notmatch '(?i)(?:^|\s)(?:/quiet|/silent|/verysilent|/qn|--silent|-silent)(?:\s|$)|(?:^|\s)/s(?:\s|$)') {
            $message = "No supported silent command advertised for $($Entry.DisplayName). Left installed; use a vendor-supported silent removal package."
            Write-Log $message
            $script:RemovalIssues.Add($message)
            $script:LenovoUninstallHadFailure = $true
            return 1
        }
        return Invoke-ProcessAndWait -FilePath $exePath -Arguments $arguments
    }

    if ([IO.Path]::GetFileName($exePath) -match '(?i)^unins\d*\.exe$') {
        return Invoke-ProcessAndWait -FilePath $exePath -Arguments '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-'
    }
    if ($quietCommand) {
        return Invoke-ProcessAndWait -FilePath $exePath -Arguments $arguments
    }

    if ($exePath -match "uninstall\.exe$|unins\d*\.exe$|setup\.exe$|setup64\.exe$|installshield") {
        if ($arguments -notmatch "/S\b|/silent|/quiet|/qn|/VERYSILENT|/s\b") {
            $arguments = "$arguments /S /v`"/qn /norestart`""
        }
    }
    elseif ($arguments -notmatch "/S\b|/silent|/quiet|/qn|/VERYSILENT|/s\b") {
        $arguments = "$arguments /quiet /norestart"
    }

    return Invoke-ProcessAndWait -FilePath $exePath -Arguments $arguments.Trim()
}

function Remove-LenovoAppxBloat {
    Write-Log "Removing Lenovo and common preinstalled AppX packages."

    $installedPackages = Get-AppxPackage -AllUsers -ErrorAction Stop |
        Where-Object { Test-IsLenovoBloatAppxName -Name $_.Name }

    foreach ($package in $installedPackages) {
        Write-Log "Attempting to remove AppX package: $($package.Name)"
        try {
            Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop
            Write-Log "Removed AppX package: $($package.Name)"
        }
        catch {
            Write-Log "Failed to remove AppX package: $($package.Name)"
            $script:LenovoUninstallHadFailure = $true
        }
    }

    $provisionedPackages = Get-AppxProvisionedPackage -Online -ErrorAction Stop |
        Where-Object { Test-IsLenovoBloatAppxName -Name $_.DisplayName }

    foreach ($package in $provisionedPackages) {
        Write-Log "Attempting to remove provisioned AppX package: $($package.DisplayName)"
        try {
            Remove-AppxProvisionedPackage -PackageName $package.PackageName -Online -ErrorAction Stop | Out-Null
            Write-Log "Removed provisioned AppX package: $($package.DisplayName)"
        }
        catch {
            Write-Log "Failed to remove provisioned AppX package: $($package.DisplayName)"
            $script:LenovoUninstallHadFailure = $true
        }
    }
}

function Get-LenovoBloatServices {
    Get-Service -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -match "LenovoVantage|LenovoUtility|LenovoSmart|LenovoWelcome|LenovoNow|LenovoVoice|LenovoAppExplorer|LenovoServiceBridge|LSB|Lenovo.Modern.ImController.PluginHost|Norton|WildTangent|LegionSpace|LenovoAINow|MotorolaSmartConnect" -or
            $_.DisplayName -match "Lenovo Vantage|Lenovo Utility|Lenovo Smart Appearance|Lenovo Welcome|Lenovo Now|Lenovo Voice|Lenovo App Explorer|Lenovo Service Bridge|Norton|WildTangent" -or
            (Test-IsAddedProduct $_.DisplayName)
        }
}

function Stop-LenovoBloatComponents {
    Write-Log "Stopping Lenovo bloatware services and processes."

    foreach ($service in @(Get-LenovoBloatServices)) {
        try {
            if ($service.Status -ne "Stopped") {
                Stop-Service -Name $service.Name -Force -ErrorAction SilentlyContinue
                $service.WaitForStatus("Stopped", "00:00:30")
                Write-Log "Stopped service: $($service.Name)"
            }
        }
        catch {
            Write-Log "Service did not stop cleanly within timeout: $($service.Name)"
        }
    }

    Get-Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.ProcessName -match "LenovoVantage|LenovoUtility|LenovoWelcome|LenovoNow|LenovoVoice|LenovoSmart|LenovoAppExplorer|LenovoServiceBridge|Norton|WildTangent|LegionSpace|LenovoAINow|MotorolaSmartConnect" -or
            $_.Path -match "Lenovo\\(Vantage|Utility|Welcome|Now|Voice|Smart|App Explorer|Legion\s*Space|AI\s*Now)|Motorola\\Smart\s*Connect|Norton\\|WildTangent\\" -or
            (Test-IsAddedProduct $_.ProcessName)
        } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

function Remove-LenovoBloatShortcuts {
    Write-Log "Removing Lenovo bloatware desktop shortcuts."

    $shortcutFolders = @("$env:Public\Desktop")
    $userProfiles = Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") }

    foreach ($profile in $userProfiles) {
        $shortcutFolders += Join-Path -Path $profile.FullName -ChildPath "Desktop"
    }

    foreach ($folder in $shortcutFolders | Where-Object { $_ -and (Test-Path -LiteralPath $_) }) {
        Get-ChildItem -LiteralPath $folder -File -ErrorAction SilentlyContinue |
            Where-Object {
                $_.Extension -in @(".lnk", ".url", ".website", ".appref-ms") -and
                ($_.Name -match "Lenovo Vantage|Lenovo Welcome|Lenovo Now|Lenovo Smart|Lenovo Voice|Lenovo App Explorer|Lenovo Service Bridge|Norton|WildTangent|ExpressVPN|Dropbox|Amazon" -or
                    (Test-IsAddedProduct $_.BaseName))
            } |
            ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                Write-Log "Removed shortcut: $($_.FullName)"
            }
    }
}

function Test-IsStartMenuPromotion {
    param([string]$Name)
    return ($Name.Trim() -match '^(?i:Adobe\s+Apps|Lenovo\s+Promotional|LinkedIn|WhatsApp)$')
}

function Get-StartMenuPromotionRoots {
    Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'
    foreach ($profile in @(Get-CimInstance Win32_UserProfile -ErrorAction Stop | Where-Object { -not $_.Special -and $_.LocalPath })) {
        Join-Path $profile.LocalPath 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs'
    }
}

function Update-StartMenuPromotionFolder {
    param([string]$Folder, [switch]$Verify)
    foreach ($item in @(Get-ChildItem -LiteralPath $Folder -Force -ErrorAction Stop)) {
        $isLink = $item.Extension -in @('.lnk', '.url', '.website', '.appref-ms')
        $name = if ($item.PSIsContainer) { $item.Name } else { $item.BaseName }
        if ((Test-IsStartMenuPromotion $name) -and ($item.PSIsContainer -or $isLink)) {
            if ($Verify) {
                $script:RemovalIssues.Add("Start Menu item still present: $($item.FullName)")
                continue
            }
            try {
                if ($item.PSIsContainer) {
                    # Only these four exact folder names may be removed recursively.
                    Assert-LocalProductTree $item.FullName
                    Remove-Item -LiteralPath $item.FullName -Recurse -Force -ErrorAction Stop
                } else {
                    Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
                }
                Write-Log "Removed Start Menu item: $($item.FullName)"
            } catch { $script:RemovalIssues.Add("Start Menu item $($item.FullName): $($_.Exception.Message)") }
        } elseif ($item.PSIsContainer -and -not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            try { Update-StartMenuPromotionFolder -Folder $item.FullName -Verify:$Verify }
            catch { $script:RemovalIssues.Add("Start Menu scan $($item.FullName): $($_.Exception.Message)") }
        }
    }
}

function Update-StartMenuPromotions {
    param([switch]$Verify)
    try {
        foreach ($folder in @(Get-StartMenuPromotionRoots | Sort-Object -Unique)) {
            try {
                if (Test-Path -LiteralPath $folder -ErrorAction Stop) {
                    Update-StartMenuPromotionFolder -Folder $folder -Verify:$Verify
                }
            } catch { $script:RemovalIssues.Add("Start Menu location $folder`: $($_.Exception.Message)") }
        }
    } catch { $script:RemovalIssues.Add("Start Menu discovery failed: $($_.Exception.Message)") }
}

function Remove-LenovoBloatLeftovers {
    param([switch]$ForceUserDataCleanup)

    Write-Log "Removing common Lenovo bloatware leftovers."

    $paths = @(
        "$env:ProgramFiles\Lenovo\Lenovo Vantage",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Vantage",
        "$env:ProgramFiles\Lenovo\Lenovo Utility",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Utility",
        "$env:ProgramFiles\Lenovo\Lenovo Welcome",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Welcome",
        "$env:ProgramFiles\Lenovo\Lenovo Now",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Now",
        "$env:ProgramFiles\Lenovo\Lenovo Smart Appearance",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Smart Appearance",
        "$env:ProgramFiles\Lenovo\Lenovo Voice",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Voice",
        "$env:ProgramFiles\Lenovo\Lenovo App Explorer",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo App Explorer",
        "$env:ProgramFiles\Lenovo\Lenovo Service Bridge",
        "${env:ProgramFiles(x86)}\Lenovo\Lenovo Service Bridge",
        "$env:ProgramData\Lenovo\Lenovo Vantage",
        "$env:ProgramData\Lenovo\Lenovo Utility",
        "$env:ProgramData\Lenovo\Lenovo Welcome",
        "$env:ProgramData\Lenovo\Lenovo Now",
        "$env:ProgramData\Lenovo\Lenovo Smart Appearance",
        "$env:ProgramData\Lenovo\Lenovo Voice",
        "$env:ProgramData\Lenovo\Lenovo App Explorer",
        "$env:ProgramData\Lenovo\Lenovo Service Bridge",
        "$env:ProgramData\Norton",
        "$env:ProgramData\WildTangent"
    )

    try { $paths += @(Get-AdditionalProductPaths) }
    catch { $script:RemovalIssues.Add("Additional product folder discovery failed: $($_.Exception.Message)") }

    if ($RemoveUserData -or $ForceUserDataCleanup) {
        $userProfiles = Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") }

        foreach ($profile in $userProfiles) {
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Lenovo\Lenovo Vantage"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Lenovo\Lenovo Utility"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Lenovo\Lenovo Smart Appearance"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\Lenovo\Lenovo Vantage"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\Lenovo\Lenovo Utility"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\Lenovo\Lenovo Smart Appearance"
        }
    }

    Remove-LenovoBloatShortcuts

    foreach ($path in $paths | Where-Object { $_ } | Sort-Object -Unique) {
        if (Test-Path -LiteralPath $path) {
            try {
                Assert-LocalProductTree $path
                Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
                Write-Log "Removed path: $path"
            } catch {
                $message = "Unable to remove folder $path`: $($_.Exception.Message)"
                Write-Log $message
                $script:RemovalIssues.Add($message)
            }
        }
    }

    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object {
                $_.TaskName -match "Lenovo Vantage|Lenovo Welcome|Lenovo Now|Lenovo Smart|Lenovo Voice|Lenovo App Explorer|Lenovo Service Bridge|Norton|WildTangent" -or
                $_.TaskPath -match "Lenovo Vantage|Lenovo Welcome|Lenovo Now|Lenovo Smart|Lenovo Voice|Lenovo App Explorer|Lenovo Service Bridge|Norton|WildTangent" -or
                (Test-IsAddedProduct $_.TaskName) -or (Test-IsAddedProduct $_.TaskPath)
            } |
            Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    }
    catch {
        Write-Log "Unable to check or remove Lenovo scheduled tasks."
    }

    foreach ($service in @(Get-LenovoBloatServices)) {
        Start-Process -FilePath "sc.exe" -ArgumentList "delete `"$($service.Name)`"" -Wait -NoNewWindow -ErrorAction SilentlyContinue
        Write-Log "Requested service deletion: $($service.Name)"
    }
}

function Write-LenovoRemovalSummary {
    param(
        [array]$RemainingAppx,
        [array]$RemainingEntries,
        [array]$RemainingServices,
        [array]$RemainingProvisioned,
        [array]$RemainingPaths
    )

    Write-Log "=== Lenovo removal summary ==="

    foreach ($message in $script:RemovalIssues) { Write-Log "NOT COMPLETED: $message" }
    foreach ($package in $RemainingProvisioned) { Write-Log "Provisioned package still present: $($package.DisplayName)" }
    foreach ($path in $RemainingPaths) { Write-Log "Folder still present: $path" }
    if ($RemainingAppx.Count -eq 0 -and $RemainingEntries.Count -eq 0 -and $RemainingServices.Count -eq 0 -and
        $RemainingProvisioned.Count -eq 0 -and $RemainingPaths.Count -eq 0 -and $script:RemovalIssues.Count -eq 0) {
        Write-Log "No targeted Lenovo bloatware remains detected."
        return
    }

    if ($RemainingAppx.Count -gt 0) {
        Write-Log "AppX packages still present:"
        foreach ($item in $RemainingAppx | Sort-Object -Property Name -Unique) {
            Write-Log " - $($item.Name) [$($item.PackageFullName)]"
        }
    }
    else {
        Write-Log "AppX packages still present: none"
    }

    if ($RemainingEntries.Count -gt 0) {
        Write-Log "Win32 uninstall entries still present:"
        foreach ($item in $RemainingEntries | Sort-Object -Property DisplayName -Unique) {
            Write-Log " - $($item.DisplayName) [$($item.PSChildName)]"
        }
    }
    else {
        Write-Log "Win32 uninstall entries still present: none"
    }

    if ($RemainingServices.Count -gt 0) {
        Write-Log "Services still present:"
        foreach ($item in $RemainingServices | Sort-Object -Property Name -Unique) {
            Write-Log " - $($item.Name) [$($item.DisplayName)] Status=$($item.Status)"
        }
    }
    else {
        Write-Log "Services still present: none"
    }
}

Write-Log "Starting Lenovo bloatware removal."

$script:LenovoUninstallHadFailure = $false

Stop-LenovoBloatComponents
try { Remove-LenovoAppxBloat }
catch { $script:RemovalIssues.Add("AppX removal/query incomplete: $($_.Exception.Message)") }

$entries = @(Get-LenovoBloatUninstallEntries)

if ($entries.Count -eq 0) {
    Write-Log "No matching Lenovo/common preinstall Win32 uninstall entries found. Proceeding with cleanup."
}
else {
    foreach ($entry in $entries) {
        Write-Log "Found installed application: $($entry.DisplayName)"
        $code = Invoke-LenovoBloatUninstallEntry -Entry $entry
        if ($code -in @(0, 3010, 1605, 1614)) { [void]$script:CompletedUninstalls.Add([string]$entry.PSPath) }
    }
}

Start-Sleep -Seconds 5
Stop-LenovoBloatComponents
if ($script:LenovoUninstallHadFailure) {
    Write-Log "One or more uninstall steps failed. Salvage cleanup will remove remaining traces."
}
Remove-LenovoBloatLeftovers -ForceUserDataCleanup:$script:LenovoUninstallHadFailure
Remove-LenovoBloatUninstallEntries
Update-StartMenuPromotions
Update-StartMenuPromotions -Verify

$remainingAppx = @()
$remainingProvisioned = @()
try {
    $remainingAppx = @(Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { Test-IsLenovoBloatAppxName -Name $_.Name })
    $remainingProvisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop | Where-Object { Test-IsLenovoBloatAppxName -Name $_.DisplayName })
} catch { $script:RemovalIssues.Add("AppX verification incomplete: $($_.Exception.Message)") }
$remainingPaths = @()
try { $remainingPaths = @(Get-AdditionalProductPaths | Where-Object { Test-Path -LiteralPath $_ }) }
catch { $script:RemovalIssues.Add("Additional product folder verification failed: $($_.Exception.Message)") }
$remainingEntries = @(Get-LenovoBloatUninstallEntries)
$remainingServices = @(Get-LenovoBloatServices)

Write-LenovoRemovalSummary -RemainingAppx $remainingAppx -RemainingEntries $remainingEntries -RemainingServices $remainingServices -RemainingProvisioned $remainingProvisioned -RemainingPaths $remainingPaths

if ($remainingAppx.Count -gt 0 -or $remainingEntries.Count -gt 0 -or $remainingServices.Count -gt 0 -or
    $remainingProvisioned.Count -gt 0 -or $remainingPaths.Count -gt 0 -or $script:RemovalIssues.Count -gt 0) {
    Write-Log "Some targeted Lenovo bloatware still appears to be present after removal."
    exit 1
}

Write-Log "Lenovo bloatware removal verified."
exit 0
