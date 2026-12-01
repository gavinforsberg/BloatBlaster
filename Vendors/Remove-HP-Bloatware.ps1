<#
Remove common HP consumer/commercial bloatware.

Designed for remote deployment as Administrator or LocalSystem.
Uses AppX removal, provisioned package removal, registry-based Win32 uninstall discovery,
service cleanup, scheduled task cleanup, and stale uninstall-entry cleanup.

By default this avoids HP driver/firmware/hotkey/audio/printer components.
#>

[CmdletBinding()]
param(
    [switch]$KeepWolfSecurity,
    [switch]$KeepHPDocumentation,
    [switch]$RemoveUserData,
    [string]$LogPath = "C:\ProgramData\HP_Bloatware_Removal.log"
)

$ErrorActionPreference = "Continue"

function Write-Log {
    param([string]$Message)

    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $line = "[$timestamp] $Message"
    Write-Output $line

    try {
        $logFolder = Split-Path -Path $LogPath -Parent
        if ($logFolder -and -not (Test-Path -LiteralPath $logFolder)) {
            New-Item -Path $logFolder -ItemType Directory -Force | Out-Null
        }
        Add-Content -Path $LogPath -Value $line
    }
    catch {
        Write-Output "Unable to write to log path: $LogPath"
    }
}

function Test-IsHpBloatAppxName {
    param([string]$Name)

    if (-not $Name) {
        return $false
    }

    return ($Name -match "^AD2F1837\." -or
        $Name -match "HPJumpStarts|HPPCHardwareDiagnosticsWindows|HPPowerManager|HPPrivacySettings|HPSupportAssistant|HPSystemInformation|HPQuickDrop|HPWorkWell|myHP|HPDesktopSupportUtilities|HPQuickTouch|HPEasyClean|HPPresence")
}

function Test-IsHpBloatProgramName {
    param([string]$Name)

    if (-not $Name) {
        return $false
    }

    $includePattern = "HP Presence|HP Presence Video|HP Connection Optimizer|HP Documentation|HP Notifications|HP Security Update Service|HP System Default Settings|HP Sure Recover|HP Sure Sense|HP Sure Run|HP Sure Run Module|HP Wolf Security|HP Wolf Security Console|HP Wolf Security Application Support|HP Client Security Manager|HP Privacy Settings|HP QuickDrop|HP Support Assistant|HP Support Solutions|HP Support Solutions Framework|HP JumpStarts|HP Audio Switch|HP ePrint|HP Registration Service|HP MAC Address Manager|HP WorkWell|HP Easy Clean|myHP"
    $excludePattern = "Driver|Firmware|BIOS|Hotkey|Audio Driver|Graphics|Display Control|LAN|WLAN|Bluetooth|Touchpoint Analytics|Print|Printer|Scan|Dock|Thunderbolt|System Event Utility|PC Hardware Diagnostics"

    if ($Name -match $excludePattern) {
        return $false
    }

    if (($Name -match "HP Wolf Security|HP Sure Click|HP Sure Sense|HP Sure Run|HP Client Security Manager") -and $KeepWolfSecurity) {
        return $false
    }

    if (($Name -match "HP Documentation") -and $KeepHPDocumentation) {
        return $false
    }

    return ($Name -match $includePattern)
}

function Get-HpBloatUninstallEntries {
    $uninstallPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )

    Get-ItemProperty -Path $uninstallPaths -ErrorAction SilentlyContinue |
        Where-Object {
            (Test-IsHpBloatProgramName -Name $_.DisplayName) -or
            ((Test-IsHpBloatProgramName -Name $_.InstallLocation) -and $_.Publisher -match "HP|HP Inc|Hewlett-Packard|Bromium")
        } |
        Sort-Object -Property PSPath -Unique
}

function Remove-HpBloatUninstallEntries {
    foreach ($entry in @(Get-HpBloatUninstallEntries)) {
        if (-not $entry.PSPath) {
            continue
        }

        try {
            Remove-Item -LiteralPath $entry.PSPath -Recurse -Force -ErrorAction SilentlyContinue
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

    try {
        $process = Start-Process -FilePath $FilePath -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden
        Write-Log "Exit code: $($process.ExitCode)"
        if ($process.ExitCode -notin @(0, 3010, 1605)) {
            $script:HpUninstallHadFailure = $true
        }
        return $process.ExitCode
    }
    catch {
        Write-Log "Failed to run uninstall command. $($_.Exception.Message)"
        $script:HpUninstallHadFailure = $true
        return 1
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

    $parts = $Command -split "\s+", 2
    return @{
        FilePath = $parts[0]
        Arguments = if ($parts.Count -gt 1) { $parts[1] } else { "" }
    }
}

function Invoke-HpBloatUninstallEntry {
    param($Entry)

    $quietCommand = $Entry.QuietUninstallString
    $regularCommand = $Entry.UninstallString
    $productCode = $Entry.PSChildName

    if ($productCode -match "^\{[A-Fa-f0-9-]{36}\}$") {
        return Invoke-ProcessAndWait -FilePath "msiexec.exe" -Arguments "/x $productCode /qn /norestart /L*v `"$LogPath.msi.log`""
    }

    $command = if ($quietCommand) { $quietCommand } else { $regularCommand }

    if (-not $command) {
        Write-Log "No uninstall command found for: $($Entry.DisplayName)"
        $script:HpUninstallHadFailure = $true
        return 1
    }

    if ($command -match "\{[A-Fa-f0-9-]{36}\}") {
        $guid = $Matches[0]
        return Invoke-ProcessAndWait -FilePath "msiexec.exe" -Arguments "/x $guid /qn /norestart /L*v `"$LogPath.msi.log`""
    }

    $parsed = Split-CommandLine -Command $command
    $exePath = $parsed.FilePath
    $arguments = $parsed.Arguments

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

function Remove-HpAppxBloat {
    Write-Log "Removing HP AppX packages."

    $installedPackages = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue |
        Where-Object { Test-IsHpBloatAppxName -Name $_.Name }

    foreach ($package in $installedPackages) {
        Write-Log "Attempting to remove AppX package: $($package.Name)"
        try {
            Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop
            Write-Log "Removed AppX package: $($package.Name)"
        }
        catch {
            Write-Log "Failed to remove AppX package: $($package.Name)"
            $script:HpUninstallHadFailure = $true
        }
    }

    $provisionedPackages = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { Test-IsHpBloatAppxName -Name $_.DisplayName }

    foreach ($package in $provisionedPackages) {
        Write-Log "Attempting to remove provisioned AppX package: $($package.DisplayName)"
        try {
            Remove-AppxProvisionedPackage -PackageName $package.PackageName -Online -ErrorAction Stop | Out-Null
            Write-Log "Removed provisioned AppX package: $($package.DisplayName)"
        }
        catch {
            Write-Log "Failed to remove provisioned AppX package: $($package.DisplayName)"
            $script:HpUninstallHadFailure = $true
        }
    }
}

function Get-HpBloatServices {
    Get-Service -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -match "HPCommRecovery|HPJumpStart|HPNotifications|HPSupportSolutions|HPAppHelper|HPDiagsCap|HPNetworkCap|HPSysInfoCap|HPTechPulse|HPWolf|HPSure|Bromium|BrService|BrHost|BrRemoteMgmt|SecurityUpdateService" -or
            $_.DisplayName -match "HP Connection Optimizer|HP Security Update Service|HP Support Assistant|HP Support Solutions|HP Wolf|HP Sure|Bromium|HP Presence"
        }
}

function Stop-HpBloatComponents {
    Write-Log "Stopping HP bloatware services and processes."

    foreach ($service in @(Get-HpBloatServices)) {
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
            $_.ProcessName -match "HPJumpStart|HPSupport|HPSA|HPNotifications|HPConnectionOptimizer|HPPresence|HPWolf|HPSure|Bromium|BrConsole|BrHost|BrService" -or
            $_.Path -match "HP\\|Hewlett-Packard\\|Bromium\\"
        } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

function Remove-HpBloatShortcuts {
    Write-Log "Removing HP bloatware desktop shortcuts."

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
                $_.Name -match "HP Support|HP Documentation|HP Wolf|HP Sure|myHP|HP JumpStart|HP Presence"
            } |
            ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                Write-Log "Removed shortcut: $($_.FullName)"
            }
    }
}

function Remove-HpBloatLeftovers {
    param([switch]$ForceUserDataCleanup)

    Write-Log "Removing common HP bloatware leftovers."

    $paths = @(
        "$env:ProgramFiles\HP\HP Documentation",
        "${env:ProgramFiles(x86)}\HP\HP Documentation",
        "$env:ProgramFiles\HP\HP Connection Optimizer",
        "${env:ProgramFiles(x86)}\HP\HP Connection Optimizer",
        "$env:ProgramFiles\HP\HP Presence Video",
        "${env:ProgramFiles(x86)}\HP\HP Presence Video",
        "$env:ProgramFiles\HP\HP Wolf Security",
        "${env:ProgramFiles(x86)}\HP\HP Wolf Security",
        "$env:ProgramFiles\HP\Sure Click",
        "${env:ProgramFiles(x86)}\HP\Sure Click",
        "$env:ProgramFiles\HP\Sure Run",
        "${env:ProgramFiles(x86)}\HP\Sure Run",
        "$env:ProgramFiles\Bromium",
        "${env:ProgramFiles(x86)}\Bromium",
        "$env:ProgramData\HP\HP Documentation",
        "$env:ProgramData\HP\HP Connection Optimizer",
        "$env:ProgramData\HP\HP Wolf Security",
        "$env:ProgramData\HP\Sure Run",
        "$env:ProgramData\Bromium"
    )

    if ($RemoveUserData -or $ForceUserDataCleanup) {
        $userProfiles = Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") }

        foreach ($profile in $userProfiles) {
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\HP\myHP"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\HP\HP Support Assistant"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\HP\myHP"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\HP\HP Support Assistant"
        }
    }

    Remove-HpBloatShortcuts

    foreach ($path in $paths | Where-Object { $_ } | Sort-Object -Unique) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
            Write-Log "Removed path: $path"
        }
    }

    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object {
                $_.TaskName -match "HP Support|HP JumpStart|HP Notifications|HP Wolf|HP Sure|Bromium|HP Connection Optimizer|HP Security Update" -or
                $_.TaskPath -match "HP Support|HP JumpStart|HP Notifications|HP Wolf|HP Sure|Bromium|HP Connection Optimizer|HP Security Update"
            } |
            Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    }
    catch {
        Write-Log "Unable to check or remove HP scheduled tasks."
    }

    foreach ($service in @(Get-HpBloatServices)) {
        Start-Process -FilePath "sc.exe" -ArgumentList "delete `"$($service.Name)`"" -Wait -NoNewWindow -ErrorAction SilentlyContinue
        Write-Log "Requested service deletion: $($service.Name)"
    }
}

function Write-HpRemovalSummary {
    param(
        [array]$RemainingAppx,
        [array]$RemainingEntries,
        [array]$RemainingServices
    )

    Write-Log "=== HP removal summary ==="

    if ($RemainingAppx.Count -eq 0 -and $RemainingEntries.Count -eq 0 -and $RemainingServices.Count -eq 0) {
        Write-Log "No targeted HP bloatware remains detected."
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

Write-Log "Starting HP bloatware removal."

$script:HpUninstallHadFailure = $false

Stop-HpBloatComponents
Remove-HpAppxBloat

$entries = @(Get-HpBloatUninstallEntries)

if ($entries.Count -eq 0) {
    Write-Log "No matching HP Win32 uninstall entries found. Proceeding with cleanup."
}
else {
    foreach ($entry in $entries) {
        Write-Log "Found installed application: $($entry.DisplayName)"
        Invoke-HpBloatUninstallEntry -Entry $entry
    }
}

Start-Sleep -Seconds 5
Stop-HpBloatComponents
if ($script:HpUninstallHadFailure) {
    Write-Log "One or more uninstall steps failed. Salvage cleanup will remove remaining traces."
}
Remove-HpBloatLeftovers -ForceUserDataCleanup:$script:HpUninstallHadFailure
Remove-HpBloatUninstallEntries

$remainingAppx = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { Test-IsHpBloatAppxName -Name $_.Name })
$remainingEntries = @(Get-HpBloatUninstallEntries)
$remainingServices = @(Get-HpBloatServices)

Write-HpRemovalSummary -RemainingAppx $remainingAppx -RemainingEntries $remainingEntries -RemainingServices $remainingServices

if ($remainingAppx.Count -gt 0 -or $remainingEntries.Count -gt 0 -or $remainingServices.Count -gt 0) {
    Write-Log "Some targeted HP bloatware still appears to be present after removal."
    exit 1
}

Write-Log "HP bloatware removal verified."
exit 0
