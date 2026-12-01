<#
Remove common Dell bloatware and commonly preinstalled Dell software.

Designed for remote deployment as Administrator or LocalSystem.
Uses AppX removal, provisioned package removal, registry-based Win32 uninstall discovery,
service cleanup, scheduled task cleanup, shortcut cleanup, and stale uninstall-entry cleanup.

By default this avoids Dell driver/firmware/BIOS/security-management/core hardware tools.
#>

[CmdletBinding()]
param(
    [switch]$KeepDellCommandUpdate,
    [switch]$KeepDellOptimizer,
    [switch]$KeepDellPeripheralManager,
    [switch]$RemoveUserData,
    [string]$LogPath = "C:\ProgramData\Dell_Bloatware_Removal.log"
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

function Test-IsDellBloatAppxName {
    param([string]$Name)

    if (-not $Name) {
        return $false
    }

    if (($Name -match "DellInc\.Dell(CommandUpdate|Update)") -and $KeepDellCommandUpdate) {
        return $false
    }

    if (($Name -match "DellInc\.DellOptimizer|DellOptimizer") -and $KeepDellOptimizer) {
        return $false
    }

    return ($Name -match "DellInc\.DellDigitalDelivery|DellInc\.DellSupportAssist|DellInc\.DellCustomerConnect|DellInc\.MyDell|DellInc\.DellCinema|DellInc\.DellMobileConnect|DellInc\.DellPowerManager|DellInc\.DellOptimizer|DellInc\.DellCommandUpdate|DellInc\.DellUpdate|DellSupportAssist|DellDigitalDelivery|MyDell|DellCustomerConnect|DellMobileConnect|DellCinema|DellPowerManager|DellOptimizer")
}

function Test-IsDellBloatProgramName {
    param([string]$Name)

    if (-not $Name) {
        return $false
    }

    $excludePattern = "Driver|Firmware|BIOS|TPM|Trusted Platform|Command Configure|Command Monitor|Command Integration Suite|Command Deploy|Command PowerShell Provider|Data Protection|Encryption|Endpoint Security|Wyse|Dock|Thunderbolt|Audio|WLAN|Bluetooth|Graphics|Display Driver|Touchpad|Keyboard|Mouse|Chipset|Serial IO|Storage|RAID|Update Package|Platform Tags|Dell Pair"
    $includePattern = "Dell SupportAssist|SupportAssist Remediation|SupportAssist OS Recovery Plugin|SupportAssist Update Plugin|Dell Digital Delivery|Dell Digital Delivery Services|Dell Update|Dell Command \| Update|Dell Command Update|Dell Optimizer|Dell Optimizer Core|Dell Core Services|Dell Foundation Services|Dell Customer Connect|Dell Product Registration|Dell Help & Support|Dell Mobile Connect|Dell Cinema|Dell CinemaColor|Dell CinemaStream|Dell CinemaSound|Dell Power Manager|Dell Peripheral Manager|Dell Display Manager|Dell Watchdog Timer|My Dell|SmartByte|Killer Performance Driver Suite|Killer Control Center|McAfee|Norton|Dropbox|Amazon|ExpressVPN|WildTangent"

    if ($Name -match $excludePattern) {
        return $false
    }

    if (($Name -match "Dell Command \| Update|Dell Command Update|Dell Update") -and $KeepDellCommandUpdate) {
        return $false
    }

    if (($Name -match "Dell Optimizer") -and $KeepDellOptimizer) {
        return $false
    }

    if (($Name -match "Dell Peripheral Manager|Dell Display Manager") -and $KeepDellPeripheralManager) {
        return $false
    }

    return ($Name -match $includePattern)
}

function Get-DellBloatUninstallEntries {
    $uninstallPaths = @(
        "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
        "Registry::HKEY_USERS\*\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
    )

    Get-ItemProperty -Path $uninstallPaths -ErrorAction SilentlyContinue |
        Where-Object {
            (Test-IsDellBloatProgramName -Name $_.DisplayName) -or
            ((Test-IsDellBloatProgramName -Name $_.InstallLocation) -and $_.Publisher -match "Dell|Rivet Networks|Killer|McAfee|Norton|Symantec|Dropbox|Amazon|ExpressVPN|WildTangent")
        } |
        Sort-Object -Property PSPath -Unique
}

function Remove-DellBloatUninstallEntries {
    foreach ($entry in @(Get-DellBloatUninstallEntries)) {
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
            $script:DellUninstallHadFailure = $true
        }
        return $process.ExitCode
    }
    catch {
        Write-Log "Failed to run uninstall command. $($_.Exception.Message)"
        $script:DellUninstallHadFailure = $true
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

function Invoke-DellBloatUninstallEntry {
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
        $script:DellUninstallHadFailure = $true
        return 1
    }

    if ($command -match "\{[A-Fa-f0-9-]{36}\}") {
        $guid = $Matches[0]
        return Invoke-ProcessAndWait -FilePath "msiexec.exe" -Arguments "/x $guid /qn /norestart /L*v `"$LogPath.msi.log`""
    }

    $parsed = Split-CommandLine -Command $command
    $exePath = $parsed.FilePath
    $arguments = $parsed.Arguments

    if ($exePath -match "uninstall\.exe$|unins\d*\.exe$|setup\.exe$|setup64\.exe$|installshield|SupportAssistUninstaller\.exe$") {
        if ($arguments -notmatch "/S\b|/silent|/quiet|/qn|/VERYSILENT|/s\b") {
            $arguments = "$arguments /S /v`"/qn /norestart`""
        }
    }
    elseif ($arguments -notmatch "/S\b|/silent|/quiet|/qn|/VERYSILENT|/s\b") {
        $arguments = "$arguments /quiet /norestart"
    }

    return Invoke-ProcessAndWait -FilePath $exePath -Arguments $arguments.Trim()
}

function Remove-DellAppxBloat {
    Write-Log "Removing Dell and common preinstalled AppX packages."

    $installedPackages = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue |
        Where-Object { Test-IsDellBloatAppxName -Name $_.Name }

    foreach ($package in $installedPackages) {
        Write-Log "Attempting to remove AppX package: $($package.Name)"
        try {
            Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop
            Write-Log "Removed AppX package: $($package.Name)"
        }
        catch {
            Write-Log "Failed to remove AppX package: $($package.Name)"
            $script:DellUninstallHadFailure = $true
        }
    }

    $provisionedPackages = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue |
        Where-Object { Test-IsDellBloatAppxName -Name $_.DisplayName }

    foreach ($package in $provisionedPackages) {
        Write-Log "Attempting to remove provisioned AppX package: $($package.DisplayName)"
        try {
            Remove-AppxProvisionedPackage -PackageName $package.PackageName -Online -ErrorAction Stop | Out-Null
            Write-Log "Removed provisioned AppX package: $($package.DisplayName)"
        }
        catch {
            Write-Log "Failed to remove provisioned AppX package: $($package.DisplayName)"
            $script:DellUninstallHadFailure = $true
        }
    }
}

function Get-DellBloatServices {
    Get-Service -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Name -match "SupportAssist|DDVDataCollector|DDVRulesProcessor|DDVCollectorSvcApi|DellDigitalDelivery|DellClientManagementService|DellOptimizer|DellTechHub|DellUpdate|DellCommandUpdate|DellCoreServices|DellFoundationServices|DellDisplayManager|DellPeripheralManager|SmartByte|Killer|McAfee|Norton|WildTangent" -or
            $_.DisplayName -match "Dell SupportAssist|Dell Digital Delivery|Dell Client Management|Dell Optimizer|Dell TechHub|Dell Update|Dell Command Update|Dell Core Services|Dell Foundation Services|Dell Display Manager|Dell Peripheral Manager|SmartByte|Killer|McAfee|Norton|WildTangent"
        }
}

function Stop-DellBloatComponents {
    Write-Log "Stopping Dell bloatware services and processes."

    foreach ($service in @(Get-DellBloatServices)) {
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
            $_.ProcessName -match "SupportAssist|DellDigitalDelivery|DellOptimizer|DellTechHub|DellUpdate|DellCommandUpdate|DellPeripheralManager|DellDisplayManager|SmartByte|Killer|McAfee|Norton|WildTangent" -or
            $_.Path -match "Dell\\(SupportAssist|Digital Delivery|Optimizer|Update|Peripheral Manager|Display Manager)|SmartByte\\|Killer\\|McAfee\\|Norton\\|WildTangent\\"
        } |
        Stop-Process -Force -ErrorAction SilentlyContinue
}

function Remove-DellBloatShortcuts {
    Write-Log "Removing Dell bloatware desktop shortcuts."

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
                $_.Name -match "Dell SupportAssist|Dell Digital Delivery|Dell Optimizer|Dell Update|Dell Customer Connect|My Dell|Dell Mobile Connect|Dell Cinema|SmartByte|Killer|McAfee|Norton|WildTangent|Dropbox|Amazon|ExpressVPN"
            } |
            ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                Write-Log "Removed shortcut: $($_.FullName)"
            }
    }
}

function Remove-DellBloatLeftovers {
    param([switch]$ForceUserDataCleanup)

    Write-Log "Removing common Dell bloatware leftovers."

    $paths = @(
        "$env:ProgramFiles\Dell\SupportAssistAgent",
        "${env:ProgramFiles(x86)}\Dell\SupportAssistAgent",
        "$env:ProgramFiles\Dell\SupportAssist",
        "${env:ProgramFiles(x86)}\Dell\SupportAssist",
        "$env:ProgramFiles\Dell\Dell Digital Delivery",
        "${env:ProgramFiles(x86)}\Dell Digital Delivery",
        "${env:ProgramFiles(x86)}\Dell\Dell Digital Delivery",
        "$env:ProgramFiles\Dell\Dell Optimizer",
        "${env:ProgramFiles(x86)}\Dell\Dell Optimizer",
        "$env:ProgramFiles\Dell\Dell Update",
        "${env:ProgramFiles(x86)}\Dell\Dell Update",
        "$env:ProgramFiles\Dell\CommandUpdate",
        "${env:ProgramFiles(x86)}\Dell\CommandUpdate",
        "$env:ProgramFiles\Dell\Dell Peripheral Manager",
        "$env:ProgramFiles\Dell\Dell Display Manager 2",
        "$env:ProgramFiles\Dell\Dell Mobile Connect",
        "${env:ProgramFiles(x86)}\Dell\Dell Mobile Connect",
        "$env:ProgramFiles\Dell\Dell Customer Connect",
        "${env:ProgramFiles(x86)}\Dell\Dell Customer Connect",
        "$env:ProgramFiles\SmartByte",
        "${env:ProgramFiles(x86)}\SmartByte",
        "$env:ProgramFiles\Killer Networking",
        "${env:ProgramFiles(x86)}\Killer Networking",
        "$env:ProgramData\Dell\SupportAssist",
        "$env:ProgramData\Dell\SupportAssistAgent",
        "$env:ProgramData\Dell\Dell Digital Delivery",
        "$env:ProgramData\Dell\Dell Optimizer",
        "$env:ProgramData\Dell\Dell Update",
        "$env:ProgramData\Dell\CommandUpdate",
        "$env:ProgramData\Dell\Dell Peripheral Manager",
        "$env:ProgramData\Dell\Dell Display Manager",
        "$env:ProgramData\SmartByte",
        "$env:ProgramData\Killer",
        "$env:ProgramData\McAfee",
        "$env:ProgramData\Norton",
        "$env:ProgramData\WildTangent"
    )

    if ($RemoveUserData -or $ForceUserDataCleanup) {
        $userProfiles = Get-ChildItem -Path "C:\Users" -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -notin @("Public", "Default", "Default User", "All Users") }

        foreach ($profile in $userProfiles) {
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Dell\SupportAssist"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Dell\Dell Digital Delivery"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Dell\Dell Optimizer"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Local\Dell\Dell Update"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\Dell\SupportAssist"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\Dell\Dell Digital Delivery"
            $paths += Join-Path -Path $profile.FullName -ChildPath "AppData\Roaming\Dell\Dell Optimizer"
        }
    }

    Remove-DellBloatShortcuts

    foreach ($path in $paths | Where-Object { $_ } | Sort-Object -Unique) {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
            Write-Log "Removed path: $path"
        }
    }

    try {
        Get-ScheduledTask -ErrorAction SilentlyContinue |
            Where-Object {
                $_.TaskName -match "SupportAssist|Dell Digital Delivery|Dell Optimizer|Dell Update|Dell Command Update|Dell Customer Connect|My Dell|Dell Mobile Connect|Dell Cinema|SmartByte|Killer|McAfee|Norton|WildTangent" -or
                $_.TaskPath -match "SupportAssist|Dell Digital Delivery|Dell Optimizer|Dell Update|Dell Command Update|Dell Customer Connect|My Dell|Dell Mobile Connect|Dell Cinema|SmartByte|Killer|McAfee|Norton|WildTangent"
            } |
            Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    }
    catch {
        Write-Log "Unable to check or remove Dell scheduled tasks."
    }

    foreach ($service in @(Get-DellBloatServices)) {
        Start-Process -FilePath "sc.exe" -ArgumentList "delete `"$($service.Name)`"" -Wait -NoNewWindow -ErrorAction SilentlyContinue
        Write-Log "Requested service deletion: $($service.Name)"
    }
}

function Write-DellRemovalSummary {
    param(
        [array]$RemainingAppx,
        [array]$RemainingEntries,
        [array]$RemainingServices
    )

    Write-Log "=== Dell removal summary ==="

    if ($RemainingAppx.Count -eq 0 -and $RemainingEntries.Count -eq 0 -and $RemainingServices.Count -eq 0) {
        Write-Log "No targeted Dell bloatware remains detected."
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

Write-Log "Starting Dell bloatware removal."

$script:DellUninstallHadFailure = $false

Stop-DellBloatComponents
Remove-DellAppxBloat

$entries = @(Get-DellBloatUninstallEntries)

if ($entries.Count -eq 0) {
    Write-Log "No matching Dell/common preinstall Win32 uninstall entries found. Proceeding with cleanup."
}
else {
    foreach ($entry in $entries) {
        Write-Log "Found installed application: $($entry.DisplayName)"
        Invoke-DellBloatUninstallEntry -Entry $entry
    }
}

Start-Sleep -Seconds 5
Stop-DellBloatComponents
if ($script:DellUninstallHadFailure) {
    Write-Log "One or more uninstall steps failed. Salvage cleanup will remove remaining traces."
}
Remove-DellBloatLeftovers -ForceUserDataCleanup:$script:DellUninstallHadFailure
Remove-DellBloatUninstallEntries

$remainingAppx = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue | Where-Object { Test-IsDellBloatAppxName -Name $_.Name })
$remainingEntries = @(Get-DellBloatUninstallEntries)
$remainingServices = @(Get-DellBloatServices)

Write-DellRemovalSummary -RemainingAppx $remainingAppx -RemainingEntries $remainingEntries -RemainingServices $remainingServices

if ($remainingAppx.Count -gt 0 -or $remainingEntries.Count -gt 0 -or $remainingServices.Count -gt 0) {
    Write-Log "Some targeted Dell bloatware still appears to be present after removal."
    exit 1
}

Write-Log "Dell bloatware removal verified."
exit 0
