#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    BloatBlaster (MSP) - new PC setup.

.DESCRIPTION
    Builds a read-only plan, runs selected setup steps with checkpoints, and writes
    a JSON and HTML delivery report. Use -Resume after a reboot or safe stop and
    -RetryFailed to retry failed steps only. Both use the latest run on this machine
    under this technician's Windows account.

    All questions are asked up front, so the rest of the run is unattended.

    Run in 64-bit Windows PowerShell 5.1 as an elevated technician or end-user account
    (not SYSTEM). Per-user settings (taskbar pins, startup apps, Copilot button) apply to
    the account running the script, so run it as the end user's account where possible.

    All logs (transcript, brand / McAfee / Win11Debloat logs, MSI logs) are written to
    C:\Installs\BloatBlaster_Logs (see -LogFolder).

.EXAMPLE
    .\BloatBlaster.ps1
    Console mode: asks the setup questions, then runs unattended.

.EXAMPLE
    .\BloatBlaster.ps1 -Unattended -OptionalAppIds 7zip.7zip, Zoom.Zoom -SetTimeZone -SkipStep DiskCleanup
    No questions; options come from parameters. This is how GUI\BloatBlaster_GUI.cmd runs it.
.EXAMPLE
    .\BloatBlaster.ps1 -PlanOnly -RemoveVendorBloat
.EXAMPLE
    .\BloatBlaster.ps1 -Resume
.EXAMPLE
    .\BloatBlaster.ps1 -RetryFailed
#>
[CmdletBinding()]
param (
    # Exact AppX package names (no wildcards)
    [string[]]$AppsToRemove = @(
        '4DF9E0F8.Netflix',
        '5319275A.WhatsAppDesktop',
        '7EE7776C.LinkedInforWindows',
        'Amazon.com.Amazon',
        'AmazonVideo.PrimeVideo',
        'BytedancePte.Ltd.TikTok',
        'Clipchamp.Clipchamp',
        'Disney.37853FC22B2CE',
        'DropboxInc.Dropbox',
        'DropboxInc.DropboxOEM',
        'Facebook.Facebook',
        'Facebook.InstagramBeta',
        'king.com.BubbleWitch3Saga',
        'king.com.CandyCrushSaga',
        'king.com.CandyCrushSodaSaga',
        'Microsoft.BingNews',
        'Microsoft.BingWeather',
        'Microsoft.Copilot',
        'Microsoft.GamingApp',
        'Microsoft.Xbox.TCUI',
        'Microsoft.XboxApp',
        'Microsoft.XboxGameOverlay',
        'Microsoft.XboxGamingOverlay',
        'Microsoft.XboxIdentityProvider',
        'Microsoft.XboxSpeechToTextOverlay',
        'PricelinePartnerNetwork.Booking.comBigsavingsonhot',
        'SpotifyAB.SpotifyMusic'
    ),

    # Every log goes here: the transcript, brand / McAfee / Win11Debloat logs and MSI logs.
    # Created if missing.
    [string]$LogFolder = 'C:\Installs\BloatBlaster_Logs',

    # Office Deployment Tool folder (setup.exe + config XML)
    [string]$OfficeFolder = 'C:\Installs\Office 365 Business Premium - Offline',
    [string]$OfficeConfigFile = 'General M365 Business.xml',

    # Folder of agent MSIs. If not given: .\agents next to the script, then the folder
    # above the script (e.g. C:\Installs\agents), then C:\Installs\agents.
    [string]$AgentsFolder,

    [ValidateRange(1, 10)]
    [int]$MaxUpdateCycles = 5,

    # ----- Unattended mode (used by BloatBlaster_GUI.ps1) -----
    # Skips the up-front questions and uses the switches below instead.
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$PlanHash,
    [switch]$Unattended,
    [switch]$PlanOnly,
    [switch]$Resume,
    [switch]$RetryFailed,
    [guid]$SessionId = [guid]::NewGuid(),

    # winget IDs from the optional software list to install (unattended only)
    [string[]]$OptionalAppIds = @(),

    # Clears the taskbar and pins only File Explorer, Firefox and PowerShell (account running setup
    # and new user profiles)
    [switch]$ResetTaskbar,

    # Turns off recent files and "Show mobile device" in the Start menu (every account)
    [switch]$CleanStartMenu,

    # Turns off personalized offers, advertising ID, optional diagnostic data, inking and typing
    # personalization and Delivery Optimization peer downloads for every account, using policies
    # (see Set-PrivacySetting)
    [switch]$SetPrivacy,
    [switch]$SetTimeZone,
    [switch]$InstallOffice,

    # Turns Smart App Control off (Windows 11). On most builds it cannot be turned
    # back on without reinstalling or resetting Windows.
    [switch]$DisableSmartAppControl,

    # ----- Manufacturer (Dell / HP / Lenovo) -----
    # Auto detects the brand from the PC; set it to force one.
    [ValidateSet('Auto', 'Dell', 'HP', 'Lenovo')]
    [string]$Vendor = 'Auto',

    # Runs the brand's cleanup script from the Vendors folder (e.g. Remove-Dell-Bloatware.ps1)
    [switch]$RemoveVendorBloat,

    # Installs the brand's driver/update tool with winget
    # (Dell Command Update, HP Image Assistant, Lenovo System Update)
    [switch]$InstallVendorTool,

    # Installs driver and firmware updates silently with the brand's tool after the apps step
    # (also installs the tool): HP Image Assistant, Dell Command Update or Lenovo System Update.
    # BIOS updates are separate (-InstallBiosUpdate).
    [switch]$InstallDriverUpdates,
    [ValidateSet('DriversAndFirmware', 'Drivers', 'Firmware')]
    [string]$UpdateScope = 'DriversAndFirmware',

    # Installs BIOS updates with the brand's tool as the last step of setup (also installs the tool).
    # Needs AC power. BitLocker is suspended until the next restart. Lenovo System Update shows a
    # prompt and restarts the PC within 5 minutes; Dell and HP finish on the next restart.
    [switch]$InstallBiosUpdate,

    # Folder with the brand and McAfee cleanup scripts. Defaults to .\Vendors next to this script.
    [string]$VendorScriptsFolder,

    # ----- McAfee -----
    # Runs Vendors\Remove_McAfee_ConsumerExtras.ps1: McAfee apps, Store packages and
    # browser extensions (WebAdvisor etc.) in Chrome, Edge and Firefox.
    [switch]$RemoveMcAfee,

    # Lets the McAfee cleanup close Chrome, Edge and Firefox so it can remove extension
    # files now. Unsaved browser work is lost. Without it, extension removal waits for a browser restart.
    [switch]$McAfeeCloseBrowsers,

    # ----- Win11Debloat (bundled in Vendors\Win11Debloat) -----
    # Runs Win11Debloat silently with the tweaks below.
    [switch]$RunWin11Debloat,

    # Win11Debloat tweaks to apply (IDs from $Win11DebloatCatalog). Defaults to the catalog's
    # Default = $true entries; pass an empty list to apply none.
    [string[]]$Win11DebloatOptions,

    # Steps to skip. Works with or without -Unattended.
    [ValidateSet('WinGet', 'WindowsUpdate', 'Bloatware', 'Apps', 'Power', 'Startup', 'DiskCleanup', 'RestorePoint', 'Agents')]
    [string[]]$SkipStep = @()
)

. (Join-Path $PSScriptRoot 'Lib\RunState.ps1')
. (Join-Path $PSScriptRoot 'Lib\Policy.ps1')
. (Join-Path $PSScriptRoot 'Lib\Delivery.ps1')
. (Join-Path $PSScriptRoot 'Lib\Preview.ps1')
. (Join-Path $PSScriptRoot 'Lib\Workflow.ps1')
$script:ExitCode       = 0
$script:ActiveStep     = $null
$script:SetupRoot      = $PSScriptRoot
$script:CancelPath     = Join-Path ([IO.Path]::GetTempPath()) "BloatBlaster_Stop_$SessionId.request"
$script:UpdateInFlight = $false
$script:AgentPlan      = @()
$script:RebootRequired = $false
$script:McAfeeWpsUninstaller = $null
$script:WinGetPath     = $null
$ProgressPreference    = 'SilentlyContinue'   # Appx cmdlets run much faster without progress bars

# winget exit codes that are not real failures
$WINGET_ALREADY_INSTALLED = -1978335135   # 0x8A150061
$WINGET_NO_UPGRADE        = -1978335189   # 0x8A15002B

#region ---------- Software lists ----------

$RequiredApps = @(
    @{ Name = 'Google Chrome';           Id = 'Google.Chrome' }
    @{ Name = 'Mozilla Firefox';         Id = 'Mozilla.Firefox' }
    @{ Name = 'Adobe Acrobat Reader DC'; Id = 'Adobe.Acrobat.Reader.64-bit' }
)

$OptionalSoftware = @(
    @{ Name = '7-Zip';                Id = '7zip.7zip' }
    @{ Name = 'Acrobat Pro';          Id = 'Adobe.Acrobat.Pro' }
    @{ Name = 'Advanced IP Scanner';  Id = 'Famatech.AdvancedIPScanner' }
    @{ Name = 'Bluebeam Revu 20';     Id = 'Bluebeam.Revu.20' }   # Confirm this version matches the client's license
    @{ Name = 'Canva';                Id = 'Canva.Canva' }
    @{ Name = 'CopyTrans';            Id = 'CopyTrans.Studio' }
    @{ Name = 'Creative Cloud';       Id = 'Adobe.CreativeCloud' }
    @{ Name = 'CrystalDiskInfo';      Id = 'CrystalDewWorld.CrystalDiskInfo.KureiKeiEdition' }
    @{ Name = 'Dropbox';              Id = 'Dropbox.Dropbox' }
    @{ Name = 'DuckDuckGo';           Id = 'DuckDuckGo.DesktopBrowser' }
    @{ Name = 'Eraser';               Id = 'Eraser.Eraser' }
    @{ Name = 'Git';                  Id = 'Git.Git' }
    @{ Name = 'Google Earth Pro';     Id = 'Google.EarthPro' }
    @{ Name = 'GoTo';                 Id = 'GoTo.GoTo' }
    @{ Name = 'iTunes';               Id = 'Apple.iTunes' }
    @{ Name = 'Nano Text Editor';     Id = 'GNU.Nano' }
    @{ Name = 'Nmap';                 Id = 'Insecure.Nmap' }
    @{ Name = 'OpenVPN Connect';      Id = 'OpenVPNTechnologies.OpenVPNConnect' }
    @{ Name = 'PDFgear';              Id = 'PDFgear.PDFgear' }
    @{ Name = 'PowerPanel Personal';  Id = 'CyberPowerSystemsInc.PowerPanelPersonal' }
    @{ Name = 'PuTTY';                Id = 'PuTTY.PuTTY' }
    @{ Name = 'Python 3.14';          Id = 'Python.Python.3.14' }
    @{ Name = 'Revo Uninstaller';     Id = 'RevoUninstaller.RevoUninstaller' }
    @{ Name = 'Rufus';                Id = 'Rufus.Rufus' }
    @{ Name = 'ShareX';               Id = 'ShareX.ShareX' }
    @{ Name = 'Splashtop Business';   Id = 'Splashtop.SplashtopBusiness' }
    @{ Name = 'Spotify';              Id = 'Spotify.Spotify' }
    @{ Name = 'TeraCopy';             Id = 'CodeSector.TeraCopy' }
    @{ Name = 'TreeSize Free';        Id = 'JAMSoftware.TreeSize.Free' }
    @{ Name = 'VirtualBox';           Id = 'Oracle.VirtualBox' }
    @{ Name = 'Visual Studio Code';   Id = 'Microsoft.VisualStudioCode' }
    @{ Name = 'VLC Media Player';     Id = 'VideoLAN.VLC' }
    @{ Name = 'Cloudflare WARP';      Id = 'Cloudflare.Warp' }
    @{ Name = 'Waterfox';             Id = 'Waterfox.Waterfox' }
    @{ Name = 'Webex';                Id = 'Cisco.Webex' }
    @{ Name = 'Wireshark';            Id = 'WiresharkFoundation.Wireshark' }
    @{ Name = 'Zoom';                 Id = 'Zoom.Zoom' }
)

# Brand-specific cleanup script and driver/update tool, keyed by -Vendor name.
# Match is tested against Win32_ComputerSystem.Manufacturer.
# KeepToolSwitch is passed to the cleanup script when the tool is being installed, so it isn't removed.
# Drivers names the tool used for silent driver/firmware/BIOS updates: HPIA, DCU or LSU ('' = none).
$VendorCatalog = @{
    Dell   = @{ Name = 'Dell';   Match = '^Dell';                     Script = 'Remove-Dell-Bloatware.ps1';   ToolName = 'Dell Command Update';  ToolId = 'Dell.CommandUpdate';  KeepToolSwitch = 'KeepDellCommandUpdate'; Drivers = 'DCU' }
    HP     = @{ Name = 'HP';     Match = '^(HP(?!E)\b|Hewlett[- ]?Packard(?! Enterprise))'; Script = 'Remove-HP-Bloatware.ps1';     ToolName = 'HP Image Assistant';   ToolId = 'HP.ImageAssistant';   KeepToolSwitch = ''; Drivers = 'HPIA' }
    Lenovo = @{ Name = 'Lenovo'; Match = '^Lenovo';                   Script = 'Remove-Lenovo-Bloatware.ps1'; ToolName = 'Lenovo System Update'; ToolId = 'Lenovo.SystemUpdate'; KeepToolSwitch = ''; Drivers = 'LSU' }
}

# OEM promo shortcuts in the Start menu (regex on the shortcut name, case-insensitive). These are
# .lnk/.url links, not installed apps, so they don't show in Installed apps.
$StartMenuPromos = @(
    '^Adobe Offers?$'
    '^Booking\.com'
    '^Child Safety (and|&) Learning'
    '^Dropbox (Promotion|25 GB|OEM)$'
    '^Get Dropbox$'
    '^Find My HP'
)

# Win11Debloat tweaks BloatBlaster offers. Id is the Win11Debloat parameter, Name is its own label.
# Left out on purpose: app removal and Fast Startup (BloatBlaster does those itself), and settings
# that hurt end users (notifications, location, Find My Device).
$Win11DebloatCatalog = @(
    @{ Id = 'DisableCopilot';                 Name = 'Disable Microsoft Copilot';                                   Default = $true }
    @{ Id = 'DisableRecall';                  Name = 'Disable Windows Recall';                                      Default = $true }
    @{ Id = 'DisableClickToDo';               Name = 'Disable Click To Do, AI text & image analysis';               Default = $true }
    @{ Id = 'DisableAISvcAutoStart';          Name = 'Prevent AI service from starting automatically';              Default = $true }
    @{ Id = 'DisablePaintAI';                 Name = 'Disable AI features in Paint';                                Default = $true }
    @{ Id = 'DisableNotepadAI';               Name = 'Disable AI features in Notepad';                              Default = $true }
    @{ Id = 'DisableEdgeAI';                  Name = 'Disable AI features in Microsoft Edge';                       Default = $true }
    @{ Id = 'DisableTelemetry';               Name = 'Disable telemetry, tracking & targeted ads';                  Default = $true }
    @{ Id = 'DisableBing';                    Name = 'Disable Bing web search & Copilot integration in search';     Default = $true }
    @{ Id = 'DisableSuggestions';             Name = 'Disable tips, tricks & suggested content throughout Windows'; Default = $true }
    @{ Id = 'DisableLockscreenTips';          Name = 'Disable tips & tricks on the lock screen';                    Default = $true }
    @{ Id = 'DisableEdgeAds';                 Name = 'Disable ads, suggestions and newsfeed in Edge';               Default = $true }
    @{ Id = 'DisableSettings365Ads';          Name = 'Hide Microsoft 365 Copilot ads in Settings Home';             Default = $true }
    @{ Id = 'DisableStoreSearchSuggestions';  Name = 'Disable Microsoft Store app suggestions in search';           Default = $true }
    @{ Id = 'DisableDeviceAutoAppDownload';   Name = 'Prevent Windows from auto-installing device companion apps';  Default = $true }
    @{ Id = 'DisableWidgets';                 Name = 'Disable widgets on the taskbar & lock screen';                Default = $true }
    @{ Id = 'HideChat';                       Name = 'Hide Chat (meet now) icon on the taskbar';                    Default = $true }
    # Clears OEM pinned placeholders (Booking.com, Adobe Offers...) that aren't real shortcuts or apps
    @{ Id = 'ClearStartAllUsers';             Name = 'Remove all pinned apps from the start menu (all users)';      Default = $true }
    @{ Id = 'ShowKnownFileExt';               Name = 'Show file extensions for known file types';                   Default = $false }
    @{ Id = 'DisableStartRecommended';        Name = 'Hide recommended section in the start menu';                  Default = $false }
    @{ Id = 'DisableStartPhoneLink';          Name = 'Disable Phone Link integration in the start menu';            Default = $false }
    @{ Id = 'DisableDesktopSpotlight';        Name = 'Disable Windows Spotlight for desktop';                       Default = $false }
    @{ Id = 'DisableSettingsHome';            Name = "Hide Settings 'Home' page";                                   Default = $false }
    @{ Id = 'DisableDeliveryOptimization';    Name = 'Disable sharing downloaded updates with other PCs';           Default = $false }
    @{ Id = 'TaskbarAlignLeft';               Name = 'Align taskbar to the left';                                   Default = $false }
    @{ Id = 'EnableEndTask';                  Name = "Show 'End Task' option in taskbar context menu";              Default = $false }
    @{ Id = 'DisableBitlockerAutoEncryption'; Name = 'Disable BitLocker automatic device encryption';               Default = $false }
)

#endregion

#region ---------- General helpers ----------

function Write-Section {
    param([string]$Title)
    Write-Host ''
    Write-Host "=== $Title ===" -ForegroundColor Cyan
}

# Logs a warning and marks the run as failed
function Set-Failure {
    param([string]$Message)
    if ($script:ActiveStep) { $script:ActiveStep.Message = $Message }
    Write-Warning $Message
    $script:ExitCode = 1
}

function Read-YesNo {
    param([string]$Prompt)
    while ($true) {
        $answer = (Read-Host "$Prompt (Y/N)").Trim()
        if ($answer -match '^(y|yes)$') { return $true }
        if ($answer -match '^(n|no)$')  { return $false }
        Write-Host 'Please enter Y or N.' -ForegroundColor Yellow
    }
}

# Creates the key only if missing. (New-Item -Force on an existing registry key wipes its values.)
function Set-RegistryValue {
    # CmdletBinding: callers can pass -ErrorAction Stop so a failure reaches their catch block
    [CmdletBinding()]
    param(
        [string]$Path,
        [string]$Name,
        $Value,
        [string]$Type = 'DWord'
    )
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}

# Stops the script if it isn't running in a supported context
function Assert-SupportedContext {
    if (-not [Environment]::Is64BitProcess -or $PSVersionTable.PSEdition -ne 'Desktop') {
        Write-Error 'Run this script in 64-bit Windows PowerShell 5.1.'
        exit 1
    }
    if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) {
        Write-Error 'This interactive script cannot run as SYSTEM. Run it elevated from a user session.'
        exit 1
    }
}

# Warns when the script runs as a different account than the signed-in user
function Test-RunningAsConsoleUser {
    $me      = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $console = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName
    if ($console -and $console -ne $me) {
        Write-Warning "Running as '$me' but '$console' is signed in. Taskbar and startup-app changes will apply to '$me' only."
    }
}

function Select-OptionalSoftware {
    param([object[]]$Catalog)

    Write-Host "`nOptional software:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Catalog.Count; $i++) {
        Write-Host ('[{0,2}] {1}' -f ($i + 1), $Catalog[$i].Name)
    }
    Write-Host '[ 0] None'

    while ($true) {
        $raw = Read-Host "`nEnter numbers (comma-separated, e.g. 1,3,5) or 0 for none"
        if ([string]::IsNullOrWhiteSpace($raw) -or $raw.Trim() -eq '0') { return @() }

        $tokens  = $raw -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
        $invalid = @($tokens | Where-Object { $_ -notmatch '^\d+$' -or [int]$_ -lt 1 -or [int]$_ -gt $Catalog.Count })

        if ($invalid.Count -gt 0) {
            Write-Host "Invalid selection: $($invalid -join ', '). Try again." -ForegroundColor Yellow
            continue
        }

        $indexes = $tokens | ForEach-Object { [int]$_ - 1 } | Sort-Object -Unique
        return @($indexes | ForEach-Object { $Catalog[$_] })
    }
}

#endregion

#region ---------- WinGet ----------

# Runs the exact winget.exe verified by Initialize-WinGet (no reliance on PATH or the alias)
function Invoke-WinGet {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    if (-not $script:WinGetPath) { throw 'WinGet has not been verified.' }
    & $script:WinGetPath @Arguments
}

function Invoke-WinGetPreflightCommand {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    Write-Host "  Verifying: winget $($Arguments -join ' ')" -ForegroundColor Cyan
    Invoke-WinGet -Arguments $Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "WinGet check failed (exit $LASTEXITCODE): $($Arguments -join ' ')" }
}

# Deploys the latest stable App Installer/WinGet and its dependencies using Microsoft's
# supported repair cmdlet, without deleting source databases or app data.
# Returns $true when winget is verified and usable.
# https://learn.microsoft.com/windows/package-manager/winget/
function Initialize-WinGet {
    Write-Section 'Updating App Installer and verifying WinGet'

    $previousTls = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousTls -bor [Net.SecurityProtocolType]::Tls12

        $before = Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction Stop |
            Sort-Object Version -Descending | Select-Object -First 1
        if ($before) { Write-Host "  App Installer before: $($before.Version)" }
        else         { Write-Host '  App Installer is missing for this account; installing it.' }

        Write-Host '  Checking PowerShell Gallery and NuGet prerequisites...'
        if (-not (Get-PackageProvider -Name NuGet -ListAvailable -ErrorAction SilentlyContinue |
                Where-Object { [version]$_.Version -ge [version]'2.8.5.201' })) {
            Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force -ErrorAction Stop | Out-Null
        }

        $gallery = Get-PSRepository -Name PSGallery -ErrorAction Stop
        if ($gallery.SourceLocation.TrimEnd('/') -ne 'https://www.powershellgallery.com/api/v2') {
            throw 'PSGallery does not point to the official PowerShell Gallery.'
        }

        $latest    = Find-Module -Name Microsoft.WinGet.Client -Repository PSGallery -ErrorAction Stop
        $available = Get-Module -Name Microsoft.WinGet.Client -ListAvailable |
            Sort-Object Version -Descending | Select-Object -First 1
        if (-not $available -or $available.Version -lt [version]$latest.Version) {
            Write-Host "  Installing Microsoft.WinGet.Client $($latest.Version)..."
            Install-Module -Name Microsoft.WinGet.Client -RequiredVersion $latest.Version -Repository PSGallery -Scope CurrentUser -Force -AllowClobber -ErrorAction Stop
        }
        Import-Module Microsoft.WinGet.Client -MinimumVersion $latest.Version -Force -ErrorAction Stop

        Write-Host '  Installing/repairing the latest stable App Installer and dependencies...'
        $repairResult = @(Repair-WinGetPackageManager -AllUsers -Latest -Force -ErrorAction Stop)
        $repairResult | Out-Host
        foreach ($result in $repairResult) {
            if (($result -is [int] -or $result -is [long]) -and $result -ne 0) {
                throw "App Installer repair returned exit code $result."
            }
        }

        $package = Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction Stop |
            Sort-Object Version -Descending | Select-Object -First 1
        if (-not $package -or $package.Status -ne 'Ok') {
            throw 'App Installer is not registered in a healthy state for the current account.'
        }
        Write-Host "  App Installer after: $($package.Version)" -ForegroundColor Green

        foreach ($dependency in $package.Dependencies) {
            Write-Host "  Dependency: $($dependency.Name) $($dependency.Version) [$($dependency.Status)]"
            if ($dependency.Status -ne 'Ok') { throw "Dependency is unhealthy: $($dependency.Name)" }
        }

        $exe = Join-Path $package.InstallLocation 'winget.exe'
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            throw 'The registered App Installer package does not contain winget.exe.'
        }
        $script:WinGetPath = $exe

        Invoke-WinGetPreflightCommand -Arguments @('--version')
        Invoke-WinGetPreflightCommand -Arguments @('source', 'update', '--name', 'winget', '--disable-interactivity')
        # A real repository query verifies more than just launching the executable
        Invoke-WinGetPreflightCommand -Arguments @('show', '--id', 'Microsoft.PowerShell', '--exact', '--source', 'winget', '--accept-source-agreements', '--disable-interactivity')

        Write-Host '  WinGet executable and community source verified.' -ForegroundColor Green
        return $true
    }
    catch {
        $script:WinGetPath = $null
        Set-Failure "WinGet check failed: $($_.Exception.Message)"
        Write-Warning 'App installs and upgrades will be skipped. The rest of setup will continue.'
        return $false
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousTls
    }
}

function Test-WingetInstalled {
    param([string]$PackageId, [switch]$Record, [string]$Name)
    $inventory = @(Invoke-WinGet -Arguments @('list', '--id', $PackageId, '--exact', '--source','winget','--accept-source-agreements', '--disable-interactivity'))
    $found = ($LASTEXITCODE -eq 0)
    if ($found -and $Record) {
        $evidence = $inventory | Where-Object { $_ -match [regex]::Escape($PackageId) } | Select-Object -Last 1
        $version = Get-BBInstalledVersion -Id $PackageId -Name $Name
        if ($version) { Add-BBDetail "Installed: $Name $version" }
        elseif ($evidence) { Add-BBDetail ("Installed: " + ([string]$evidence).Trim()) }
        else { Add-BBDetail "Installed: $PackageId (version unavailable)" }
    }
    $found
}

function Install-WingetPackage {
    param(
        [string]$Name,
        [string]$Id,
        [switch]$Force
    )

    Write-Host "`n$Name ($Id)" -ForegroundColor Cyan

    if (Test-WingetInstalled -PackageId $Id) {
        Write-Host '  Already installed - skipping.' -ForegroundColor DarkGray
        return 'Present'
    }

    $wingetArgs = @(
        'install', '--id', $Id, '--exact', '--source', 'winget', '--silent',
        '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity'
    )
    if ($Force) { $wingetArgs += '--force' }

    Invoke-WinGet -Arguments $wingetArgs | Out-Host

    switch ($LASTEXITCODE) {
        0                         { Write-Host "  Installed $Name." -ForegroundColor Green; return 'Installed' }
        $WINGET_ALREADY_INSTALLED { Write-Host '  Already installed.' -ForegroundColor DarkGray; return 'Present' }
        default                   { Set-Failure "$Name install returned exit code $LASTEXITCODE."; return 'Failed' }
    }
}

function Install-Application {
    param(
        [object[]]$Required,
        [object[]]$Optional
    )

    Write-Section 'Application installs (winget)'

    if (-not $script:WinGetPath) {
        Set-Failure 'WinGet is not available. Verify WinGet before installing applications.'
        return
    }

    $apps = @((@($Required) + @($Optional)) | Where-Object { $_ })
    $installed = @{}
    $index = 0
    foreach ($app in $apps) {
        $index++
        Write-BBProgress Item "Installing or checking $($app.Name)" $index $apps.Count
        $action = Install-WingetPackage -Name $app.Name -Id $app.Id -Force:([bool]$app.Force)
        if ($action -eq 'Installed') { $installed[$app.Id] = $true }
        if ($action -eq 'Present') { Add-BBDetail "$($app.Name) was already installed." }
    }

    Write-BBProgress Item 'Upgrading installed applications'
    Write-Host "`nUpgrading installed applications..." -ForegroundColor Cyan
    Invoke-WinGet -Arguments @('upgrade', '--all', '--silent', '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') | Out-Host

    if ($LASTEXITCODE -eq 0 -or $LASTEXITCODE -eq $WINGET_NO_UPGRADE) {
        Write-Host 'Application updates complete.' -ForegroundColor Green
    }
    else {
        Set-Failure "winget upgrade returned exit code $LASTEXITCODE (one or more upgrades failed)."
    }
    $index = 0
    foreach ($app in $apps) {
        $index++
        Write-BBProgress Item "Verifying $($app.Name)" $index $apps.Count
        if (-not (Test-WingetInstalled -PackageId $app.Id -Record -Name $app.Name)) {
            Set-Failure "Could not confirm installation of $($app.Name)."
        } elseif ($installed[$app.Id] -and $app.Id -notin $script:Run.Metrics.InstalledIds) {
            $script:Run.Metrics.InstalledIds += $app.Id
        }
    }
}

#endregion

#region ---------- Windows Update ----------

function Invoke-WindowsUpdate {
    param([int]$MaxCycles = 5)

    Write-Section 'Windows Update'

    $service = Get-Service -Name wuauserv -ErrorAction SilentlyContinue
    if (-not $service) { Set-Failure 'Windows Update service not found. Skipping updates.'; return }
    if ($service.StartType -eq 'Disabled') { Set-Service -Name wuauserv -StartupType Manual }
    if ($service.Status -ne 'Running')     { Start-Service -Name wuauserv -ErrorAction SilentlyContinue }

    $session  = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'BloatBlaster'
    $searcher = $session.CreateUpdateSearcher()
    $upToDate = $false
    $interactive = @()
    for ($cycle = 1; $cycle -le $MaxCycles; $cycle++) {
        Write-BBProgress Item "Checking for Windows updates (cycle $cycle of $MaxCycles)"
        Write-Host "`n--- Update cycle $cycle of $MaxCycles ---"
        Write-Host 'Searching for updates...'

        try {
            $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
            if ($result.ResultCode -and $result.ResultCode -ne 2) {
                Set-Failure "Windows Update search returned $($result.ResultCode). Inventory may be incomplete."
                return
            }
        }
        catch {
            Set-Failure "Unable to query Windows Update: $($_.Exception.Message)"
            return
        }

        # Build the list of updates that can install unattended
        $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
        $interactive = @()
        foreach ($update in $result.Updates) {
            if ($update.InstallationBehavior.CanRequestUserInput) {
                $interactive += [string]$update.Title
                Write-Host "  Skipping (needs user input): $($update.Title)" -ForegroundColor Yellow
                continue
            }
            if (-not $update.EulaAccepted) { $update.AcceptEula() }
            Write-Host "  - $($update.Title)"
            [void]$toInstall.Add($update)
        }

        if ($toInstall.Count -eq 0) { $upToDate = $true; break }

        Write-BBProgress Item "Downloading $($toInstall.Count) Windows update(s)"
        Write-Host "Downloading $($toInstall.Count) update(s)..."
        try {
            $downloader = $session.CreateUpdateDownloader()
            $downloader.Updates = $toInstall
            [void]$downloader.Download()
        }
        catch {
            Write-Warning "Some updates could not be downloaded: $($_.Exception.Message)"
        }

        $ready = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($update in $toInstall) {
            if ($update.IsDownloaded) { [void]$ready.Add($update) }
        }
        if ($ready.Count -eq 0) { Set-Failure 'No updates downloaded successfully.'; return }
        if ($ready.Count -lt $toInstall.Count) { Write-Warning 'Some downloads are incomplete. Check Windows Update after setup.' }

        Write-BBProgress Item "Installing $($ready.Count) Windows update(s)"
        Write-Host "Installing $($ready.Count) update(s)..."
        try {
            $installer = $session.CreateUpdateInstaller()
            $installer.Updates = $ready
            $install = $installer.Install()
        }
        catch {
            Set-Failure "Update installation error: $($_.Exception.Message)"
            return
        }

        # 2 = Succeeded, 3 = Succeeded with errors, 4 = Failed, 5 = Aborted
        switch ($install.ResultCode) {
            2       { Write-Host 'Updates installed successfully.' -ForegroundColor Green }
            3       { Set-Failure 'Windows Update completed with one or more installation errors.' }
            default { Set-Failure "Update installation result code: $($install.ResultCode)" }
        }
        for ($i=0; $i -lt $ready.Count; $i++) {
            $detail = $install.GetUpdateResult($i)
            $title = $ready.Item($i).Title
            Add-BBDetail "$title (result $($detail.ResultCode))"
            if ($detail.ResultCode -ne 2) { Set-Failure "Update needs review: $title (HRESULT $($detail.HResult))" }
        }

        if ($install.RebootRequired) {
            $script:RebootRequired = $true
            Write-Warning 'A reboot is required. Restart and resume to check Windows Update again.'
            return
        }
    }

    if ($interactive.Count) {
        foreach ($title in $interactive) { Write-Warning "Manual update required: $title" }
    }
    if ($upToDate -and -not $interactive.Count) {
        Write-Host 'Windows Update is current.' -ForegroundColor Green
        Add-BBDetail 'No outstanding updates in the software scan.'
    }
    elseif (-not $upToDate) {
        Write-Warning "Stopped after $MaxCycles update cycles. Check Windows Update again."
    }
}

#endregion

#region ---------- Bloatware ----------

# Targeted removal by exact package name. The package manager owns WindowsApps and per-user
# package data cleanup: never take ownership of or recursively delete profile/app folders.
# References: learn.microsoft.com/powershell/module/appx/remove-appxpackage
#             learn.microsoft.com/powershell/module/dism/remove-appxprovisionedpackage
function Remove-Bloatware {
    param([string[]]$Apps)

    Write-Section 'Targeted application removal'

    # Validate names: exact package names only, no wildcards
    $targets = foreach ($name in $Apps) {
        $name = $name.Trim()
        if (-not $name) { continue }
        if ($name -match 'McAfee') {
            Write-Warning "Use the dedicated McAfee option to remove $name."
            continue
        }
        if ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]+$') {
            Set-Failure "Rejected invalid package name: $name"
            continue
        }
        $name
    }
    $targets = @($targets | Sort-Object -Unique)

    # Enumerate once (Get-AppxProvisionedPackage is slow)
    try {
        $installedAll   = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle, Framework -ErrorAction Stop)
        $provisionedAll = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)
    }
    catch {
        Set-Failure "Could not list installed apps: $($_.Exception.Message)"
        return
    }

    Assert-BBPackagePlan -Targets $targets -Installed $installedAll -Provisioned $provisionedAll
    $results   = New-Object System.Collections.Generic.List[object]
    $attempted = New-Object System.Collections.Generic.List[string]

    $index = 0
    foreach ($name in $targets) {
        $index++
        Write-BBProgress Item "Checking removal of $name" $index $targets.Count
        $installed   = @($installedAll   | Where-Object { $_.Name -eq $name })
        $provisioned = @($provisionedAll | Where-Object { $_.DisplayName -eq $name })

        if ($installed | Where-Object { $_.IsFramework -or $_.NonRemovable }) {
            $results.Add([pscustomobject]@{ App = $name; Status = 'Protected - kept' })
            continue
        }
        if ($installed.Count -eq 0 -and $provisioned.Count -eq 0) {
            $results.Add([pscustomobject]@{ App = $name; Status = 'Not present' })
            continue
        }

        Write-Host "`n$name" -ForegroundColor Cyan
        $failed = $false

        # Provisioned first so the app isn't reinstalled for new user profiles
        foreach ($package in $provisioned) {
            try {
                Write-Host "  Removing provisioning: $($package.PackageName)"
                $r = Remove-AppxProvisionedPackage -Online -AllUsers -PackageName $package.PackageName -ErrorAction Stop
                if ($r.RestartNeeded) { $script:RebootRequired = $true; Write-Warning '  Reboot required to finish removal.' }
            }
            catch {
                $failed = $true
                Write-Warning "  Provisioning removal failed: $($_.Exception.Message)"
            }
        }

        # Bundles must be removed via their parent, not each child package
        $bundles = @($installed | Where-Object { $_.IsBundle })
        if ($bundles.Count -gt 0) { $installed = $bundles }

        foreach ($package in ($installed | Sort-Object PackageFullName -Unique)) {
            try {
                if ($package.NonRemovable -or $package.IsFramework) {
                    throw 'Windows marks this package protected or shared; leaving it intact.'
                }
                Write-Host "  Removing for all users: $($package.PackageFullName)"
                Remove-AppxPackage -Package $package.PackageFullName -AllUsers -ErrorAction Stop
            }
            catch {
                $failed = $true
                Write-Warning "  Installed-package removal failed: $($_.Exception.Message)"
            }
        }

        if ($failed) {
            $script:ExitCode = 1
            $results.Add([pscustomobject]@{ App = $name; Status = 'Failed - needs review' })
        }
        else {
            $attempted.Add($name)
        }
    }

    # Verify once for everything that was removed without errors
    if ($attempted.Count -gt 0) {
        Write-BBProgress Item 'Verifying app removals'
        try {
            $installedNow   = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle, Framework -ErrorAction Stop)
            $provisionedNow = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop)

            foreach ($name in $attempted) {
                if ($provisionedNow | Where-Object { $_.DisplayName -eq $name }) {
                    Set-Failure "$name is still provisioned."
                    $results.Add([pscustomobject]@{ App = $name; Status = 'Still provisioned - needs review' })
                }
                elseif ($installedNow | Where-Object { $_.Name -eq $name }) {
                    # Removal for other profiles can stay pending until they sign in or the PC reboots
                    $results.Add([pscustomobject]@{ App = $name; Status = 'Removed - pending for some users until reboot/sign-in' })
                    Write-Warning "$name still appears in installed packages. Check after sign-in."
                }
                else {
                    $results.Add([pscustomobject]@{ App = $name; Status = 'Removed and verified' })
                    if ($name -notin $script:Run.Metrics.RemovedNames) {
                        $script:Run.Metrics.RemovedNames += $name
                    }
                }
            }
        }
        catch {
            Set-Failure "Could not verify removals: $($_.Exception.Message)"
            foreach ($name in $attempted) { $results.Add([pscustomobject]@{ App = $name; Status = 'Removed (not verified)' }) }
        }
    }

    Write-BBProgress Item 'Removing promotional shortcuts'
    Remove-DropboxPromotion
    Remove-StartMenuPromo

    foreach ($row in $results) { Add-BBDetail "$($row.App) - $($row.Status)" }
    Write-Host "`nApplication removal summary" -ForegroundColor Cyan
    $results | Sort-Object App | Format-Table -AutoSize | Out-Host
    Write-Host 'Shared Gaming Services, Widgets/Web Experience, Office Copilot, Dropbox sync data and browser profiles are preserved.'
}

function Remove-DropboxPromotion {
    Write-Host "`nChecking native Dropbox promotions..." -ForegroundColor Cyan

    $promoNames = @('Dropbox Promotion', 'Dropbox OEM', 'Dropbox 25 GB', 'Get Dropbox')
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    $found = $false

    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        try {
            $entries = @(Get-ChildItem -LiteralPath $key -ErrorAction Stop |
                Get-ItemProperty -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -in $promoNames })

            foreach ($entry in $entries) {
                $found = $true
                try {
                    Write-Host "  Found: $($entry.DisplayName)"
                    # Only run a recognized MSI uninstall or a Dropbox-signed OEM uninstaller.
                    # Never run arbitrary uninstall commands from the registry.
                    if ($entry.Publisher -notmatch '^Dropbox(?:,? Inc\.?)?$') { throw 'Unexpected publisher for Dropbox promotion.' }
                    if ($entry.WindowsInstaller -eq 1 -and $entry.PSChildName -match '^\{[0-9A-Fa-f-]{36}\}$') {
                        $process = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/x', $entry.PSChildName, '/qn', '/norestart') -Wait -PassThru -ErrorAction Stop
                        if ($process.ExitCode -notin @(0, 1605, 1614, 3010)) { throw "MSI exit code $($process.ExitCode)" }
                        if ($process.ExitCode -eq 3010) { $script:RebootRequired = $true; Write-Warning '  Promotion removal requires reboot.' }
                        if (Test-Path -LiteralPath $entry.PSPath) { throw 'Promotion registration remains; review after reboot.' }
                        Write-Host '  Native promotion removal verified.' -ForegroundColor Green
                    }
                    elseif ($entry.UninstallString -match '^"([^"\r\n]+\\DropboxOEM\.exe)"\s+/(?:uninstall|remove)\s*$') {
                        $exe      = $Matches[1]
                        $argument = ($entry.UninstallString -replace '^"[^"\r\n]+"\s+', '')
                        if (-not [IO.Path]::IsPathRooted($exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
                            throw 'OEM uninstaller path is unavailable.'
                        }
                        $signature = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
                        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?:^|,\s*)O="?Dropbox(?:,? Inc\.?)?"?(?:,|$)') {
                            throw 'OEM uninstaller does not have a valid Dropbox publisher signature.'
                        }
                        $process = Start-Process -FilePath $exe -ArgumentList $argument -Wait -PassThru -ErrorAction Stop
                        if ($process.ExitCode -notin @(0, 3010)) { throw "OEM exit code $($process.ExitCode)" }
                        if ($process.ExitCode -eq 3010) { $script:RebootRequired = $true; Write-Warning '  OEM removal requires reboot.' }
                        if (Test-Path -LiteralPath $entry.PSPath) { throw 'OEM registration remains; review after reboot.' }
                        Write-Host '  Native OEM promotion removal verified.' -ForegroundColor Green
                    }
                    else {
                        throw 'Unrecognized uninstaller; remove this promotion through Installed apps. No command was run.'
                    }
                }
                catch {
                    Set-Failure "  $($entry.DisplayName): $($_.Exception.Message)"
                }
            }
        }
        catch {
            Set-Failure "  Could not inspect ${key}: $($_.Exception.Message)"
        }
    }
    if (-not $found) { Write-Host '  No registered Dropbox promotion found.' -ForegroundColor DarkGray }

    # Only exact promotional shortcut names that point at DropboxOEM.exe. Never touch Dropbox folders or sync shortcuts.
    $roots = @(
        "$env:PUBLIC\Desktop",
        "$env:ProgramData\Microsoft\Windows\Start Menu\Programs",
        "$env:APPDATA\Microsoft\Windows\Start Menu\Programs",
        [Environment]::GetFolderPath('Desktop')
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique

    $shell = $null
    try {
        foreach ($root in $roots) {
            foreach ($leaf in @('Dropbox 25 GB.lnk', 'Get Dropbox.lnk', 'Dropbox Promotion.lnk')) {
                $path = Join-Path $root $leaf
                if (-not (Test-Path -LiteralPath $path)) { continue }
                try {
                    $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
                    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse point skipped.' }
                    if (-not $shell) { $shell = New-Object -ComObject WScript.Shell }
                    $link = $shell.CreateShortcut($path)
                    if ([IO.Path]::GetFileName($link.TargetPath) -ne 'DropboxOEM.exe') {
                        Write-Warning "  Unconfirmed promotional shortcut preserved: $path"
                        continue
                    }
                    Remove-Item -LiteralPath $path -Force -ErrorAction Stop
                    Write-Host "  Removed promotional shortcut: $path" -ForegroundColor Green
                }
                catch {
                    Set-Failure "  Shortcut cleanup failed for ${path}: $($_.Exception.Message)"
                }
            }
        }
    }
    finally {
        if ($shell) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell) }
    }
}

# Folders searched for promo shortcuts: all-users and every profile's Start menu (incl. Default)
# and the public desktop
function Get-StartMenuPromoRoot {
    $roots = New-Object System.Collections.Generic.List[string]
    $roots.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'))
    $roots.Add((Join-Path $env:PUBLIC 'Desktop'))
    $profileRoot = Split-Path -Parent $env:PUBLIC
    Get-ChildItem -LiteralPath $profileRoot -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        ForEach-Object {
            $p = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs'
            if ([IO.Directory]::Exists($p)) { $roots.Add($p) }
        }
    @($roots | Select-Object -Unique)
}

# Deletes OEM promo shortcuts (.lnk / .url) whose name matches $StartMenuPromos, plus folders
# left empty. Then lists any matching Start entries still there, with their AppID, for review.
function Remove-StartMenuPromo {
    param(
        [string[]]$Roots = (Get-StartMenuPromoRoot),
        [string[]]$Patterns = $StartMenuPromos
    )

    Write-Host "`nChecking Start menu promotions..." -ForegroundColor Cyan
    $removed = 0
    foreach ($root in $Roots) {
        if (-not [IO.Directory]::Exists($root)) { continue }
        # (-Include is ignored with -LiteralPath in PS 5.1, so filter the extension here)
        $files = @(Get-BBPromoFiles @($root) $Patterns)
        foreach ($file in $files) {
            if (-not ($script:PackagePlan | Where-Object { $_.Target -eq $file.FullName })) { continue }
            try {
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                $removed++
                Write-Host "  Removed: $($file.FullName)" -ForegroundColor Green
                # Remove the folder too if that left it empty (never the root itself)
                $dir = $file.Directory
                while ($dir -and $dir.FullName.TrimEnd('\') -ine $root.TrimEnd('\') -and
                       $dir.FullName.StartsWith($root.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -and
                       -not (Get-ChildItem -LiteralPath $dir.FullName -Force -ErrorAction SilentlyContinue)) {
                    Remove-Item -LiteralPath $dir.FullName -Force -ErrorAction SilentlyContinue
                    Write-Host "  Removed empty folder: $($dir.FullName)" -ForegroundColor Green
                    $dir = $dir.Parent
                }
            }
            catch { Write-Warning "  Could not remove $($file.FullName): $($_.Exception.Message)" }
        }
    }
    if (-not $removed) { Write-Host '  No promo shortcuts found.' -ForegroundColor DarkGray }

    # Whatever still shows up is probably a pinned placeholder (Win11Debloat's ClearStartAllUsers
    # removes those) or a Store app; the AppID says which.
    if (Get-Command Get-StartApps -ErrorAction SilentlyContinue) {
        $left = @(Get-StartApps -ErrorAction SilentlyContinue | Where-Object { $n = $_.Name; $Patterns | Where-Object { $n -match $_ } })
        foreach ($app in $left) {
            Write-Warning "  Still in Start: '$($app.Name)' (AppID: $($app.AppID))"
        }
    }
}

#endregion

#region ---------- Power ----------

function Invoke-Powercfg {
    param([string[]]$Arguments)
    & powercfg.exe @Arguments
    if ($LASTEXITCODE -ne 0) { Write-Warning "powercfg $($Arguments -join ' ') failed ($LASTEXITCODE)." }
}

function Set-PowerSetting {
    Write-Section 'Power settings'

    # High performance plan if this device has it (Modern Standby devices often only have Balanced)
    $highPerf = '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c'
    if ((powercfg.exe /list | Out-String) -match $highPerf) {
        Invoke-Powercfg '/setactive', $highPerf
    }
    else {
        $dup = powercfg.exe /duplicatescheme $highPerf 2>$null | Out-String
        if ($LASTEXITCODE -eq 0 -and $dup -match '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}') {
            Invoke-Powercfg '/setactive', $Matches[0]
        }
        else {
            Write-Warning 'High performance plan is not available on this device. Applying settings to the current plan.'
        }
    }
    powercfg.exe /getactivescheme | Out-Host

    # Sleep and display: never on AC, 30 minutes on battery
    Write-Host 'Sleep and display off: Never on AC, 30 minutes on battery.'
    Invoke-Powercfg '/change', 'standby-timeout-ac', '0'
    Invoke-Powercfg '/change', 'standby-timeout-dc', '30'
    Invoke-Powercfg '/change', 'monitor-timeout-ac', '0'
    Invoke-Powercfg '/change', 'monitor-timeout-dc', '30'

    # Lid and buttons: 0 = Do nothing, 1 = Sleep, 3 = Shut down
    # Lid closed on battery still sleeps so laptops don't overheat in a bag.
    Write-Host 'Lid: Do nothing on AC, Sleep on battery. Power button: Shut down. Sleep button: Do nothing on AC, Sleep on battery.'
    $buttons = @(
        @{ Setting = 'LIDACTION';     AC = 0; DC = 1 }
        @{ Setting = 'PBUTTONACTION'; AC = 3; DC = 3 }
        @{ Setting = 'SBUTTONACTION'; AC = 0; DC = 1 }
    )
    foreach ($b in $buttons) {
        Invoke-Powercfg '/setacvalueindex', 'SCHEME_CURRENT', 'SUB_BUTTONS', $b.Setting, $b.AC
        Invoke-Powercfg '/setdcvalueindex', 'SCHEME_CURRENT', 'SUB_BUTTONS', $b.Setting, $b.DC
    }
    Invoke-Powercfg '/setactive', 'SCHEME_CURRENT'

    Write-Host 'Disabling Fast Startup...'
    Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -Value 0

    Write-Host 'Power settings applied.' -ForegroundColor Green
}

#endregion

#region ---------- Startup apps ----------

# Marks a startup entry as disabled, the same way Task Manager does (reversible)
function Disable-StartupEntry {
    param(
        [string]$ApprovedKey,
        [string]$Name
    )
    $disabled = [byte[]](0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    Set-RegistryValue -Path $ApprovedKey -Name $Name -Value $disabled -Type Binary
}

function Disable-StartupApp {
    Write-Section 'Disabling startup apps (Teams, Edge, OneDrive, Webex, Copilot)'

    $approvedRoot = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'

    # Match the startup executable, never arbitrary arguments such as a OneDrive output path.
    $targets = Get-BBStartupRules

    $runSources = @(
        @{ Run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run';             Approved = "HKCU:\$approvedRoot\Run" }
        @{ Run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';             Approved = "HKLM:\$approvedRoot\Run" }
        @{ Run = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Approved = "HKLM:\$approvedRoot\Run32" }
    )

    $folderSources = @(
        @{ Folder = [Environment]::GetFolderPath('Startup');       Approved = "HKCU:\$approvedRoot\StartupFolder" }
        @{ Folder = [Environment]::GetFolderPath('CommonStartup'); Approved = "HKLM:\$approvedRoot\StartupFolder" }
    )

    foreach ($target in $targets) {
        Write-Host "`n  $($target.Name)" -ForegroundColor Yellow
        $hits = 0

        # Registry Run keys
        foreach ($src in $runSources) {
            $key = Get-Item -Path $src.Run -ErrorAction SilentlyContinue
            if (-not $key) { continue }

            foreach ($name in $key.GetValueNames()) {
                if (-not $name) { continue }
                $value = [string]$key.GetValue($name)
                if (Test-BBStartupMatch -Target $target -Name $name -CommandLine $value) {
                    try {
                        Disable-StartupEntry -ApprovedKey $src.Approved -Name $name
                        Write-Host "    Disabled: $name ($($src.Run))" -ForegroundColor Green
                        $hits++
                    }
                    catch {
                        Write-Warning "    Could not disable ${name}: $($_.Exception.Message)"
                    }
                }
            }
        }

        # Startup folder shortcuts
        foreach ($src in $folderSources) {
            if (-not $src.Folder -or -not (Test-Path $src.Folder)) { continue }

            Get-ChildItem -Path $src.Folder -Filter *.lnk -File -ErrorAction SilentlyContinue |
                Where-Object { $_.BaseName -in $target.Shortcuts } |
                ForEach-Object {
                    try {
                        Disable-StartupEntry -ApprovedKey $src.Approved -Name $_.Name
                        Write-Host "    Disabled shortcut: $($_.Name)" -ForegroundColor Green
                        $hits++
                    }
                    catch {
                        Write-Warning "    Could not disable $($_.Name): $($_.Exception.Message)"
                    }
                }
        }

        if ($hits -eq 0) { Write-Host '    Not found or already disabled' -ForegroundColor DarkGray }
    }

    # New Teams starts via an app startup task, not a Run key (State 1 = disabled by user)
    Write-Host "`n  Teams / Copilot / Edge policies" -ForegroundColor Yellow
    $settings = @(Get-BBStartupPolicies)

    foreach ($s in $settings) {
        try {
            Set-RegistryValue -Path $s.Path -Name $s.Name -Value $s.Value -ErrorAction Stop
            Write-Host "    $($s.Name) = $($s.Value)" -ForegroundColor Green
        }
        catch {
            Set-Failure "    Could not set $($s.Path)\$($s.Name): $($_.Exception.Message)"
        }
    }

    Write-Host 'Startup configuration finished.'
}

#endregion

#region ---------- Taskbar / time zone ----------

# ---- Settings for every account (local Group Policy) ----
# Per-user settings that have no computer-wide policy go into the local Group Policy's User
# Configuration (%SystemRoot%\System32\GroupPolicy\User\Registry.pol). Windows applies it to every
# account, including ones created later, at each sign-in and policy refresh. A domain GPO that sets
# the same value wins. Shown in gpedit.msc under User Configuration (non-template values appear as
# "Extra Registry Settings").
$LocalGpoRoot = Join-Path $env:SystemRoot 'System32\GroupPolicy'

# Registry.pol format: 'PReg', version 1, then [key;value;type;size;data] entries (UTF-16LE text)
function Read-PolString {
    param([byte[]]$Bytes, [ref]$Pos)
    $start = $Pos.Value
    while ($Pos.Value + 1 -lt $Bytes.Length -and ($Bytes[$Pos.Value] -ne 0 -or $Bytes[$Pos.Value + 1] -ne 0)) { $Pos.Value += 2 }
    $text = [Text.Encoding]::Unicode.GetString($Bytes, $start, $Pos.Value - $start)
    $Pos.Value += 2
    $text
}

function Assert-PolChar {
    param([byte[]]$Bytes, [ref]$Pos, [char]$Char)
    if ($Pos.Value + 1 -ge $Bytes.Length -or [BitConverter]::ToChar($Bytes, $Pos.Value) -ne $Char) {
        throw "Registry.pol is damaged near byte $($Pos.Value)."
    }
    $Pos.Value += 2
}

function Read-RegistryPol {
    param([string]$Path)
    if (-not [IO.File]::Exists($Path)) { return }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -eq 0) { return }
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg' -or [BitConverter]::ToUInt32($b, 4) -ne 1) {
        throw "$Path is not a Registry.pol file."
    }
    $pos = 8
    while ($pos -lt $b.Length) {
        Assert-PolChar $b ([ref]$pos) '['
        $key = Read-PolString $b ([ref]$pos)
        Assert-PolChar $b ([ref]$pos) ';'
        $name = Read-PolString $b ([ref]$pos)
        Assert-PolChar $b ([ref]$pos) ';'
        if ($pos + 10 -gt $b.Length) { throw 'Registry.pol is damaged (entry cut short).' }
        $type = [BitConverter]::ToUInt32($b, $pos); $pos += 4
        Assert-PolChar $b ([ref]$pos) ';'
        $size = [BitConverter]::ToUInt32($b, $pos); $pos += 4
        Assert-PolChar $b ([ref]$pos) ';'
        if ($pos + $size -gt $b.Length) { throw 'Registry.pol is damaged (data cut short).' }
        $data = New-Object byte[] $size
        [Array]::Copy($b, $pos, $data, 0, $size); $pos += $size
        Assert-PolChar $b ([ref]$pos) ']'
        [pscustomobject]@{ Key = $key; Name = $name; Type = $type; Data = $data }
    }
}

function Write-RegistryPol {
    param([string]$Path, [object[]]$Entries)
    $u  = [Text.Encoding]::Unicode
    $ms = New-Object IO.MemoryStream
    $w  = New-Object IO.BinaryWriter $ms
    $w.Write([Text.Encoding]::ASCII.GetBytes('PReg')); $w.Write([uint32]1)
    foreach ($e in $Entries) {
        $w.Write($u.GetBytes('[' + $e.Key + [char]0 + ';' + $e.Name + [char]0 + ';'))
        $w.Write([uint32]$e.Type); $w.Write($u.GetBytes(';'))
        $w.Write([uint32]$e.Data.Length); $w.Write($u.GetBytes(';'))
        $w.Write([byte[]]$e.Data); $w.Write($u.GetBytes(']'))
    }
    $w.Flush()
    $dir = Split-Path -Parent $Path
    if (-not [IO.Directory]::Exists($dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }
    [IO.File]::WriteAllBytes($Path, $ms.ToArray())
}

# Adds a client-side extension pair to a gPC...ExtensionNames value: [{CSE}{tool}][{CSE}{tool}]
function Add-GpoExtensionName {
    param([string]$Current, [string]$Cse, [string]$Tool)
    $groups = @([regex]::Matches($Current, '\[([^\]]*)\]') | ForEach-Object { , @([regex]::Matches($_.Groups[1].Value, '\{[^}]+\}') | ForEach-Object { $_.Value.ToUpper() }) })
    $hit = $false
    $groups = @(foreach ($g in $groups) {
        if ($g.Count -and $g[0] -eq $Cse) {
            $hit = $true
            , @(@($g[0]) + @(@($g | Select-Object -Skip 1) + $Tool | Sort-Object -Unique))
        }
        else { , $g }
    })
    if (-not $hit) { $groups += , @($Cse, $Tool) }
    ($groups | Where-Object { $_.Count } | Sort-Object { $_[0] } | ForEach-Object { '[' + ($_ -join '') + ']' }) -join ''
}

# Bumps the user half of the local GPO version and registers the registry extension, so
# Windows re-reads User\Registry.pol at the next sign-in or refresh
function Update-LocalGpoIni {
    param([string]$Root, [string]$Destination)
    $ini = Join-Path $Root 'gpt.ini'
    $source = @()
    $encoding = [Text.UTF8Encoding]::new($false)
    if ([IO.File]::Exists($ini)) {
        $reader = [IO.StreamReader]::new($ini,[Text.UTF8Encoding]::new($false,$true),$true)
        try {
            $content = $reader.ReadToEnd()
            $encoding = $reader.CurrentEncoding
            $source = @($content.TrimEnd([char[]]"`r`n") -split '\r?\n')
        } finally { $reader.Dispose() }
    }
    $version = [uint32]0
    $ext = ''
    $at = -1
    $general = $false
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($line in $source) {
        if ($line -match '^\s*\[') {
            $general = $line -match '^\s*\[General\]\s*$'
            if ($general) { $at = $lines.Count }
        }
        if ($general -and $line -match '^\s*Version\s*=\s*(.*?)\s*$') { $version = [uint32]$Matches[1]; continue }
        if ($general -and $line -match '^\s*gPCUserExtensionNames\s*=\s*(.*?)\s*$') { $ext = $Matches[1]; continue }
        $lines.Add($line)
    }
    if ($at -lt 0) { $lines.Insert(0,'[General]'); $at=0 }
    $user = (($version -shr 16) + 1) -band 0xFFFF
    $machine = $version -band 0xFFFF
    $ext = Add-GpoExtensionName -Current $ext -Cse '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' -Tool '{D02B1F73-3407-48AE-BA88-E8213C6761F1}'
    $lines.Insert($at+1,"gPCUserExtensionNames=$ext")
    $lines.Insert($at+2,"Version=$($user * 65536 + $machine)")
    if (-not $Destination) { $Destination = $ini }
    [IO.File]::WriteAllLines($Destination,$lines.ToArray(),$encoding)
}

# Sets DWORD values (Key is relative to HKCU) for every account through local Group Policy, and
# right away for the account running setup
function Set-AllUsersSetting {
    param(
        [object[]]$Settings,
        [string]$GpoRoot         = $LocalGpoRoot,
        [string]$CurrentUserRoot = 'HKCU:'
    )
    $polPath = Join-Path $GpoRoot 'User\Registry.pol'
    $entries = @(Read-RegistryPol $polPath)
    $changed = $false
    foreach ($s in $Settings) {
        $existing = @($entries | Where-Object { $_.Key -eq $s.Key -and ($_.Name -eq $s.Name -or $_.Name -eq "**del.$($s.Name)") })
        if ($existing.Count -eq 1 -and $existing[0].Name -eq $s.Name -and $existing[0].Type -eq 4 -and
            $existing[0].Data.Length -eq 4 -and [BitConverter]::ToUInt32($existing[0].Data,0) -eq $s.Value) { continue }
        $changed = $true
        # Replace any earlier entry for the same value, including a "delete this value" entry
        $entries = @($entries | Where-Object { -not ($_.Key -eq $s.Key -and ($_.Name -eq $s.Name -or $_.Name -eq "**del.$($s.Name)")) })
        $entries += [pscustomobject]@{ Key = $s.Key; Name = $s.Name; Type = 4; Data = [BitConverter]::GetBytes([uint32]$s.Value) }
    }
    if ($changed -or -not (Test-BBPolicyIni -Path (Join-Path $GpoRoot 'gpt.ini'))) {
        Save-BBPolicyPair -GpoRoot $GpoRoot -Entries $entries
    }
    foreach ($s in $Settings) {
        Set-RegistryValue -Path "$CurrentUserRoot\$($s.Key)" -Name $s.Name -Value $s.Value -ErrorAction Stop
    }
}

# ---- Start menu ----
# Turns off, for every account (local Group Policy, see above):
#  - recent files in Start's Recommended section (also recent files in File Explorer and Jump
#    Lists: Settings > Personalization > Start > "Show recommended files...")
#  - "Show mobile device in Start" (Phone Link companion pane)
function Set-StartMenuCleanup {
    param(
        [string]$GpoRoot         = $LocalGpoRoot,
        [string]$CurrentUserRoot = 'HKCU:'
    )

    Write-Section 'Start menu'
    $settings = @(Get-BBStartPolicies)
    try {
        Set-AllUsersSetting -Settings $settings -GpoRoot $GpoRoot -CurrentUserRoot $CurrentUserRoot
        foreach ($s in $settings) { Write-Host "  $($s.Label): off" -ForegroundColor Green }
        Write-Host '  Applies to every account through local Group Policy, at each sign-in.'
    }
    catch { Set-Failure "Could not set the Start menu settings: $($_.Exception.Message)" }
}

# ---- Privacy ----
# Turns off, for every account:
#  Privacy & security > Recommendations & offers
#  Privacy & security > Inking & typing personalization: custom inking and typing dictionary
#  Privacy & security > Diagnostics & feedback: optional diagnostic data, improve inking & typing
#  Windows Update > Advanced options > Delivery Optimization: allow downloads from other devices
# Machine = computer policy in HKLM (the toggle shows "managed by your organization").
# User    = no computer policy exists, so it goes to the local Group Policy User Configuration.
function Set-PrivacySetting {
    param(
        [string]$MachineRoot     = 'HKLM:',
        [string]$GpoRoot         = $LocalGpoRoot,
        [string]$CurrentUserRoot = 'HKCU:'
    )

    Write-Section 'Privacy settings'
    $rows = @(Get-BBPrivacyPolicies)

    $failed = @{}
    $userRows = @($rows | Where-Object { $_.Scope -eq 'User' })
    try { Set-AllUsersSetting -Settings $userRows -GpoRoot $GpoRoot -CurrentUserRoot $CurrentUserRoot }
    catch {
        foreach ($r in $userRows) { $failed[$r.Label] = $true }
        Set-Failure "Could not write the all-users privacy settings (local Group Policy): $($_.Exception.Message)"
    }
    foreach ($r in @($rows | Where-Object { $_.Scope -eq 'Machine' })) {
        try {
            $policyPath = "$MachineRoot\$($r.Key)"
            if ($r.Name -eq 'AllowTelemetry' -and (Test-Path -LiteralPath $policyPath -ErrorAction Stop)) {
                $current = Get-ItemProperty -LiteralPath $policyPath -ErrorAction Stop
                if ($null -ne $current.AllowTelemetry -and $current.AllowTelemetry -eq 0) {
                    Add-BBDetail 'Preserved the existing stricter diagnostics policy (0).'
                    continue
                }
            }
            Set-RegistryValue -Path $policyPath -Name $r.Name -Value $r.Value -ErrorAction Stop
        }
        catch {
            $failed[$r.Label] = $true
            Set-Failure "Could not turn off '$($r.Label)' ($($r.Name)): $($_.Exception.Message)"
        }
    }

    foreach ($group in @($rows | ForEach-Object { $_.Group } | Select-Object -Unique)) {
        Write-Host "  $group"
        foreach ($label in @($rows | Where-Object { $_.Group -eq $group } | ForEach-Object { $_.Label } | Select-Object -Unique)) {
            if (-not $failed[$label]) { Write-Host "    $($label): off" -ForegroundColor Green }
        }
    }
    Write-Host '  Applies to every account (computer policies and local Group Policy). Some take effect after a restart.'
}

# ---- Taskbar ----
# Pinned apps in order, left to right. File Explorer and Windows PowerShell have fixed app IDs
# (PowerShell's is the System32 known-folder GUID + its path; its shortcut name differs between
# Windows builds). Firefox is pinned by its Start menu shortcut (installed in the Apps step).
function Get-TaskbarPin {
    param(
        [string]$CommonPrograms = (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'),
        [string]$UserPrograms   = (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs')
    )
    # (a plain array: @() around a generic List of objects throws in PS 5.1)
    $pins = @([pscustomobject]@{ Name = 'File Explorer'; Attr = 'DesktopApplicationID="Microsoft.Windows.Explorer"' })

    # Firefox's installer puts Firefox.lnk in the all-users Start menu (per-user installs: the user's)
    $ff = $null
    foreach ($root in @(@{ Dir = $CommonPrograms; Var = '%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs' },
                        @{ Dir = $UserPrograms;   Var = '%APPDATA%\Microsoft\Windows\Start Menu\Programs' })) {
        if ($ff -or -not [IO.Directory]::Exists($root.Dir)) { continue }
        $hit = Get-ChildItem -LiteralPath $root.Dir -Filter '*Firefox*.lnk' -File -ErrorAction SilentlyContinue |
               Where-Object { $_.Name -notmatch '(?i)private' } | Sort-Object { $_.Name -ne 'Firefox.lnk' }, Name | Select-Object -First 1
        if ($hit) { $ff = $root.Var + '\' + $hit.Name }
    }
    if ($ff) { $pins += [pscustomobject]@{ Name = 'Firefox'; Attr = "DesktopApplicationLinkPath=`"$ff`"" } }
    else     { Write-Warning '  Firefox shortcut not found in the Start menu, so Firefox is not pinned. Is Firefox installed?' }

    $pins += [pscustomobject]@{ Name = 'PowerShell'; Attr = 'DesktopApplicationID="{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"' }
    $pins
}

# Taskbar layout XML (learn.microsoft.com/windows/configuration/taskbar/pinned-apps).
# Replace removes Windows' and the OEM's default pins. PinGeneration="1" lets the user unpin an app
# without the policy pinning it again (Windows 11 23H2/24H2 with the June 2025 update or later).
function New-TaskbarLayoutXml {
    param([object[]]$Pins, [bool]$SupportsGeneration = (Test-BBPinGeneration))
    $generation = if ($SupportsGeneration) { ' PinGeneration="1"' } else { '' }
    $lines = foreach ($p in $Pins) { "        <taskbar:DesktopApp $($p.Attr)$generation/>" }
    @"
<?xml version="1.0" encoding="utf-8"?>
<LayoutModificationTemplate
    xmlns="http://schemas.microsoft.com/Start/2014/LayoutModification"
    xmlns:defaultlayout="http://schemas.microsoft.com/Start/2014/FullDefaultLayout"
    xmlns:start="http://schemas.microsoft.com/Start/2014/StartLayout"
    xmlns:taskbar="http://schemas.microsoft.com/Start/2014/TaskbarLayout"
    Version="1">
  <CustomTaskbarLayoutCollection PinListPlacement="Replace">
    <defaultlayout:TaskbarLayout>
      <taskbar:TaskbarPinList>
$($lines -join "`r`n")
      </taskbar:TaskbarPinList>
    </defaultlayout:TaskbarLayout>
  </CustomTaskbarLayoutCollection>
</LayoutModificationTemplate>
"@
}

# Requests replacement pins on sign-in, preserving the running shell until then.
#  - account running setup: the "Start Layout" policy (StartLayoutFile + LockedStartLayout, the
#    values the Group Policy setting writes), applied by Windows at the next sign-in
#  - new user profiles: LayoutModification.xml in the Default profile
function Set-TaskbarLayout {
    param(
        [string]$XmlPath       = (Join-Path $env:ProgramData 'BloatBlaster\TaskbarLayout.xml'),
        [string]$PolicyKey     = 'HKCU:\Software\Policies\Microsoft\Windows\Explorer',
        [string]$DefaultShell  = (Join-Path (Split-Path -Parent $env:PUBLIC) 'Default\AppData\Local\Microsoft\Windows\Shell'),
        [string]$TaskbandKey   = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Taskband',
        [string]$PinFolder     = (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar'),
        [switch]$NoExplorerRestart
    )

    Write-Section 'Taskbar pins'
    $pins = @(Get-TaskbarPin)
    $xml  = New-TaskbarLayoutXml -Pins $pins
    [void]([xml]$xml)   # throws if the XML is malformed

    try {
        $dir = Split-Path -Parent $XmlPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [IO.File]::WriteAllText($XmlPath, $xml, (New-Object Text.UTF8Encoding $false))

        Set-RegistryValue -Path $PolicyKey -Name 'StartLayoutFile' -Value $XmlPath -Type 'ExpandString' -ErrorAction Stop
        Set-RegistryValue -Path $PolicyKey -Name 'LockedStartLayout' -Value 1 -ErrorAction Stop
        $policy = Get-ItemProperty -LiteralPath $PolicyKey -ErrorAction Stop
        if ($policy.StartLayoutFile -ne $XmlPath -or $policy.LockedStartLayout -ne 1) { throw 'Could not verify the taskbar policy.' }

        if ([IO.Directory]::Exists($DefaultShell)) {
            $target = Join-Path $DefaultShell 'LayoutModification.xml'
            # Keep the OEM's original once
            if ((Test-Path -LiteralPath $target) -and -not (Test-Path -LiteralPath "$target.bak")) { Copy-Item -LiteralPath $target -Destination "$target.bak" }
            [IO.File]::WriteAllText($target, $xml, (New-Object Text.UTF8Encoding $false))
            Write-Host '  New user profiles get the same pins.'
        }
    }
    catch {
        Set-Failure "Could not set the taskbar layout: $($_.Exception.Message)"
        return
    }

    # Leave current shortcuts and Taskband intact until Windows applies the replacement policy.
    Add-BBDetail "Taskbar policy verified. Sign out and back in to apply: $(($pins | ForEach-Object { $_.Name }) -join ', ')."
    Write-Host "  Requested taskbar pins: $(($pins | ForEach-Object { $_.Name }) -join ', ')." -ForegroundColor Green
    Write-Host "  Windows applies them at the next sign-in. Layout file: $XmlPath"
}

function Set-CentralTimeZone {
    Write-Section 'Time zone'

    Set-TimeZone -Id 'Central Standard Time'
    Write-Host 'Time zone set to Central Standard Time.' -ForegroundColor Green

    Write-Host 'Syncing time...'
    Set-Service -Name w32time -StartupType Automatic
    Start-Service -Name w32time -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2

    w32tm /resync /force | Out-Host
    if ($LASTEXITCODE -ne 0) {
        Write-Warning 'Time sync failed. Retrying...'
        Start-Sleep -Seconds 3
        w32tm /resync /force | Out-Host
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Time sync failed again.' }
    }

    w32tm /query /status | Out-Host
}

#endregion

#region ---------- Manufacturer (Dell / HP / Lenovo) ----------

# Detects the PC's brand (or uses -Vendor) and returns the matching $VendorCatalog entry.
function Get-DeviceVendor {
    param([string]$Override = 'Auto')

    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $manufacturer = ([string]$cs.Manufacturer).Trim()
    $model        = ([string]$cs.Model).Trim()

    $key = $null
    if ($Override -and $Override -ne 'Auto') { $key = $Override }
    else {
        foreach ($k in $VendorCatalog.Keys) {
            if ($manufacturer -match $VendorCatalog[$k].Match) { $key = $k; break }
        }
    }

    [pscustomobject]@{
        Manufacturer = $manufacturer
        Model        = $model
        Key          = $key
        Info         = if ($key) { $VendorCatalog[$key] } else { $null }
    }
}

# Runs the brand cleanup script in its own PowerShell process (the scripts call exit
# and set their own preferences, so they're kept out of this session).
function Invoke-VendorBloatRemoval {
    param(
        [Parameter(Mandatory = $true)]$Device,
        [string]$Folder,
        [switch]$KeepTool
    )

    $info = $Device.Info
    Write-Section "Manufacturer bloatware ($($info.Name))"

    $path = Join-Path $Folder $info.Script
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Set-Failure "Cleanup script not found: $path. Skipping $($info.Name) bloatware removal."
        return
    }

    $vendorLog = Join-Path $LogFolder ('{0}_Bloatware_Removal.log' -f $info.Name)
    $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $path, '-LogPath', $vendorLog)
    if ($KeepTool -and $info.KeepToolSwitch) {
        $psArgs += "-$($info.KeepToolSwitch)"
        Write-Host "  Keeping $($info.ToolName) (it is being installed)."
    }

    Write-Host "  Running $($info.Script) (log: $vendorLog)"
    & (Join-Path $PSHOME 'powershell.exe') @psArgs | Out-Host
    $code = $LASTEXITCODE

    if ($code -eq 3010) { $script:RebootRequired = $true; Add-BBDetail 'Manufacturer removal needs a restart.' }
    elseif ($code -eq 0) { Write-Host "  $($info.Name) bloatware removal verified." -ForegroundColor Green }
    else { Set-Failure "$($info.Script) exited with code $code. Check $vendorLog." }
}

#endregion

#region ---------- Driver, firmware and BIOS updates ----------

# Each brand's tool ($VendorCatalog Drivers): HPIA = HP Image Assistant, DCU = Dell Command Update,
# LSU = Lenovo System Update. Two passes: drivers + firmware after the apps step, and BIOS at the
# very end of setup because BIOS updates restart the PC (Lenovo forces it within 5 minutes).

# HP Image Assistant return codes (HP Image Assistant User Guide, ch. 7, 8th ed. July 2022)
$HpiaExitCodes = @{
    0    = 'Updates installed.'
    256  = 'No updates needed.'
    257  = 'No updates were selected.'
    3010 = 'Updates installed; at least one needs a restart.'
    3020 = 'One or more updates failed to install.'
    4096 = 'This model is not supported by HP Image Assistant.'
    4097 = 'The parameters are invalid.'
    4098 = 'There is no Internet connection.'
    8192 = 'The operation failed.'
    8194 = 'The report folder could not be created.'
    8195 = 'The download folder could not be created.'
    8196 = 'The supported platforms list download failed.'
    8197 = 'The KB download failed.'
    8199 = 'A SoftPaq download failed.'
    8200 = 'A SoftPaq extraction failed.'
}

# Dell Command | Update CLI return codes (Dell Command | Update 5.x Reference Guide)
$DcuExitCodes = @{
    0    = 'Updates installed.'
    1    = 'Updates installed; a restart is needed to finish.'
    2    = 'Unknown application error.'
    3    = 'This PC is not a Dell.'
    4    = 'Dell Command Update was not run as administrator.'
    5    = 'A restart from an earlier update is still pending. Restart, then run it again.'
    6    = 'Another Dell Command Update window or CLI is already running.'
    7    = 'This model is not in the Dell Command Update catalog.'
    8    = 'No update types were selected.'
    500  = 'No updates needed.'
    501  = 'Error while checking for updates.'
    502  = 'The update check was cancelled.'
    503  = 'Download error while checking for updates (check the network).'
    1000 = 'Error getting the install result.'
    1001 = 'The install was cancelled.'
    1002 = 'Download error during install (check the network).'
    3000 = 'The Dell Client Management Service is not running.'
    3001 = 'The Dell Client Management Service is not installed.'
    3002 = 'The Dell Client Management Service is disabled.'
    3003 = 'The Dell Client Management Service is busy.'
    3004 = 'Dell Command Update is installing a self-update.'
    3005 = 'Dell Command Update is installing pending updates.'
}

. (Join-Path $PSScriptRoot 'Lib\VendorTools.ps1')

# Starts an update tool and waits. Returns the process, or $null if it couldn't start or timed out
# (a timed-out tool is left running: stopping an update mid-way isn't safe).
function Start-UpdateTool {
    param([string]$Exe, [string]$Arguments, [string]$Name, [double]$TimeoutMinutes)
    try {
        $p = @{ FilePath = $Exe; WindowStyle = 'Hidden'; PassThru = $true; ErrorAction = 'Stop' }
        if ($Arguments) { $p.ArgumentList = $Arguments }
        $proc = Start-Process @p
        if ($script:BiosAttempted) { $script:BiosNoChange = $false }
    }
    catch {
        Set-Failure "Could not start $Name ($Exe): $($_.Exception.Message)"
        return $null
    }
    if (-not $proc.WaitForExit([int]($TimeoutMinutes * 60 * 1000))) {
        $script:UpdateInFlight = $true
        Write-Warning "$Name (PID $($proc.Id)) is still running after $TimeoutMinutes minutes. Leave it running and verify completion before restarting."
        return $null
    }
    $proc
}

# Verify AC independently of battery presence. Unknown is not an affirmative power check.
function Test-BBAcPower {
    Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
    [Windows.Forms.SystemInformation]::PowerStatus.PowerLineStatus -eq 'Online'
}

function Suspend-BitLockerOnce {
    # Returns true only when this process changed protection.
    if (-not (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue)) {
        throw 'Cannot check BitLocker protection. Verify it manually before a BIOS update.'
    }
    $volume = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
    if ($volume.ProtectionStatus -eq 'Off') { return $false }
    if ($volume.ProtectionStatus -ne 'On') { throw 'Unknown BitLocker protection status.' }
    Suspend-BitLocker -MountPoint $env:SystemDrive -RebootCount 1 -ErrorAction Stop | Out-Null
    if ((Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus -ne 'Off') {
        throw 'BitLocker suspension could not be confirmed.'
    }
    Add-BBDetail 'BitLocker suspended for one restart. Confirm protection after reboot.'
    $true
}

# ---- HP ----
function Invoke-HPImageAssistant {
    param(
        [ValidateSet('Drivers,Firmware', 'Drivers', 'Firmware', 'BIOS')][string]$Category,
        [string]$Exe = (Find-HPImageAssistant),
        [string]$ReportFolder = (Join-Path $LogFolder $(if ($Category -eq 'BIOS') { 'HPIA_BIOS' } else { 'HPIA' })),
        [string]$DownloadFolder = 'C:\SWSetup\HPIA_Downloads',
        [double]$TimeoutMinutes = 90
    )

    if (-not $Exe) {
        Set-Failure 'HP Image Assistant not found (expected C:\SWSetup\HPImageAssistant). Install it with the driver tool option.'
        return
    }
    foreach ($d in $ReportFolder, $DownloadFolder) {
        if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
    }

    $hpiaArgs = "/Operation:Analyze /Category:$Category /Selection:All /Action:Install /Silent /AutoCleanup " +
                "/ReportFolder:`"$ReportFolder`" /SoftPaqDownloadFolder:`"$DownloadFolder`""
    Write-Host "  Running HP Image Assistant ($Category), up to $TimeoutMinutes minutes. Report: $ReportFolder"
    $proc = Start-UpdateTool -Exe $Exe -Arguments $hpiaArgs -Name 'HP Image Assistant' -TimeoutMinutes $TimeoutMinutes
    if ($proc -isnot [Diagnostics.Process]) { return }
    Add-BBDetail "HP Image Assistant exit $($proc.ExitCode). Report: $ReportFolder"
    if ($Category -eq 'BIOS') {
        $script:BiosNoChange = ($proc.ExitCode -in 256,257,4096,4097,4098)
        if ($proc.ExitCode -eq 0) { $script:RebootRequired = $true }
    }

    $code = $proc.ExitCode
    $text = if ($HpiaExitCodes.ContainsKey($code)) { $HpiaExitCodes[$code] } else { 'Unknown result.' }
    switch ($code) {
        { $_ -in 0, 256, 257 } { Write-Host "  $text" -ForegroundColor Green }
        3010 { Write-Host "  $text" -ForegroundColor Green; $script:RebootRequired = $true }
        4096 { Write-Warning "  $text It covers HP business PCs; get updates for this model from Windows Update or HP's support site." }
        default { Set-Failure "HP Image Assistant exited with code ${code}: $text See $ReportFolder." }
    }
}

# ---- Dell ----
function Invoke-DellCommandUpdate {
    param(
        [ValidateSet('driver,firmware', 'driver', 'firmware', 'bios')][string]$UpdateType,
        [string]$Exe = (Find-DellCommandUpdate),
        [string]$LogFile = (Join-Path $LogFolder $(if ($UpdateType -eq 'bios') { 'DellCommandUpdate_BIOS.log' } else { 'DellCommandUpdate_Drivers.log' })),
        [double]$TimeoutMinutes = 90
    )

    if (-not $Exe) {
        Set-Failure 'Dell Command Update not found (expected dcu-cli.exe in Program Files\Dell\CommandUpdate). Install it with the driver tool option.'
        return
    }

    # -reboot=disable: prompt the technician to restart. For BIOS, Dell Command Update suspends BitLocker itself
    # (without -autoSuspendBitLocker=enable it skips BIOS updates on BitLocker PCs).
    $dcuArgs = "/applyUpdates -updateType=$UpdateType -silent -reboot=disable -outputLog=`"$LogFile`""
    if ($UpdateType -eq 'bios') { $dcuArgs += ' -autoSuspendBitLocker=enable' }
    Write-Host "  Running Dell Command Update ($UpdateType), up to $TimeoutMinutes minutes. Log: $LogFile"
    $proc = Start-UpdateTool -Exe $Exe -Arguments $dcuArgs -Name 'Dell Command Update' -TimeoutMinutes $TimeoutMinutes
    if ($proc -isnot [Diagnostics.Process]) { return }

    $code = $proc.ExitCode
    Add-BBDetail "Dell Command Update exit $code. Log: $LogFile"
    $text = if ($DcuExitCodes.ContainsKey($code)) { $DcuExitCodes[$code] } else { 'Unknown result.' }
    switch ($code) {
        { $_ -in 0, 500 } { Write-Host "  $text" -ForegroundColor Green }
        1 { Write-Host "  $text" -ForegroundColor Green; $script:RebootRequired = $true }
        5 { Set-Failure "$text"; $script:RebootRequired = $true }
        { $_ -in 3, 7 } { Write-Warning "  $text Get updates for this model from Windows Update or Dell's support site." }
        default { Set-Failure "Dell Command Update exited with code ${code}: $text See $LogFile." }
    }
}

# ---- Lenovo ----
# System Update (5.07.0032 and later) ignores arguments after /CM and reads them from the
# AdminCommandLine policy value, so set it for this run and put back what was there before.
# Reference: docs.lenovocdrt.com System Update Suite Deployment Guide, Command Line Reference.
function Invoke-LenovoSystemUpdate {
    param(
        [ValidateSet('Drivers', 'BIOS')][string]$Kind,
        [ValidateSet('DriversAndFirmware', 'Drivers', 'Firmware')][string]$Scope = 'DriversAndFirmware',
        [switch]$IncludeFirmware,
        [string]$Exe = (Find-LenovoSystemUpdate),
        [string]$PolicyRoot = 'HKLM:\SOFTWARE\Policies',
        [double]$TimeoutMinutes = 90,
        [string[]]$WaitForProcess = @('Tvsukernel', 'tvsu')
    )

    if (-not $Exe) {
        Set-Failure 'Lenovo System Update not found (expected tvsu.exe in Program Files (x86)\Lenovo\System Update). Install it with the driver tool option.'
        return
    }

    # Package types: 2 = driver, 3 = BIOS, 4 = firmware. Reboot types: 3 = needs a restart
    # (held off by -noreboot); 1, 4, 5 = the update or System Update restarts the PC itself (BIOS and
    # most firmware are type 5: a prompt and a forced restart within 5 minutes). Drivers pass
    # takes only updates that don't force a restart. Never add firmware to a BIOS-only pass.
    $cmdLine = if ($Kind -eq 'BIOS') {
        $types = if ($IncludeFirmware) { '3,4' } else { '3' }
        "/CM -search A -action INSTALL -packagetypes $types -includerebootpackages 1,3,4,5 -noicon -nolicense"
    }
    else {
        $types = switch ($Scope) { Drivers { '2' } Firmware { '4' } default { '2,4' } }
        "/CM -search A -action INSTALL -packagetypes $types -includerebootpackages 3 -noreboot -noicon -nolicense"
    }

    # Create only missing keys and restore the one policy value we change
    $segments = 'Lenovo', 'System Update', 'UserSettings', 'General'
    $path = $PolicyRoot
    foreach ($seg in $segments) {
        $path = Join-Path $path $seg
        if (-not (Test-Path -LiteralPath $path)) {
            New-Item -Path $path -Force | Out-Null
        }
    }
    $old = (Get-ItemProperty -LiteralPath $path -Name 'AdminCommandLine' -ErrorAction SilentlyContinue).AdminCommandLine

    try {
        Set-ItemProperty -LiteralPath $path -Name 'AdminCommandLine' -Value $cmdLine -Type String -ErrorAction Stop
        if ((Get-ItemProperty -LiteralPath $path -ErrorAction Stop).AdminCommandLine -ne $cmdLine) { throw 'Could not verify Lenovo policy.' }
        Write-Host "  Running Lenovo System Update ($Kind), up to $TimeoutMinutes minutes."
        Write-Host "  Command line (AdminCommandLine policy): $cmdLine"
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-UpdateTool -Exe $Exe -Arguments '/CM' -Name 'Lenovo System Update' -TimeoutMinutes $TimeoutMinutes
        if ($proc -isnot [Diagnostics.Process]) { return }
        # tvsu.exe can hand the work to another process; wait for those too
        while ((Get-Process -Name $WaitForProcess -ErrorAction SilentlyContinue) -and $sw.Elapsed.TotalMinutes -lt $TimeoutMinutes) {
            Start-Sleep -Seconds 5
        }
        if (Get-Process -Name $WaitForProcess -ErrorAction SilentlyContinue) {
            $script:UpdateInFlight = $true
            Write-Warning "Lenovo System Update is still running after $TimeoutMinutes minutes. Verify completion before restarting."
            return
        }
        # Lenovo doesn't document tvsu.exe exit codes, so only 0 is reported as clean
        if ($proc.ExitCode -eq 0) { Write-Host '  Lenovo System Update finished. Installed updates are listed in System Update > Update history.' -ForegroundColor Green }
        else { Set-Failure "Lenovo System Update exited with code $($proc.ExitCode). Check System Update > Update history." }
        Add-BBDetail "Lenovo System Update exit $($proc.ExitCode). Verify packages in Update history."
        if ($proc.ExitCode -eq 0) { $script:RebootRequired = $true }
    }
    finally {
        # Put the policy back the way it was
        if ($null -ne $old) { Set-ItemProperty -LiteralPath $path -Name 'AdminCommandLine' -Value $old -Type String -ErrorAction Stop }
        elseif (Get-ItemProperty -LiteralPath $path -Name 'AdminCommandLine' -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $path -Name 'AdminCommandLine' -ErrorAction Stop
        }
        # Keep empty keys. Removing a whole subtree could destroy other settings written during setup.
    }
}

# Drivers + firmware (after the apps step)
function Invoke-DriverUpdate {
    param($Device, [ValidateSet('DriversAndFirmware','Drivers','Firmware')][string]$Scope = 'DriversAndFirmware')

    Write-Section "Driver and firmware updates ($($Device.Info.Name) / $Scope)"
    if ($Scope -ne 'Drivers' -and -not (Test-BBAcPower)) {
        Set-Failure 'Firmware deferred. Connect AC power and verify power status.'
        return
    }
    $hp = switch ($Scope) { Drivers { 'Drivers' } Firmware { 'Firmware' } default { 'Drivers,Firmware' } }
    $dell = switch ($Scope) { Drivers { 'driver' } Firmware { 'firmware' } default { 'driver,firmware' } }
    switch ($Device.Info.Drivers) {
        'HPIA'  { Invoke-HPImageAssistant -Category $hp }
        'DCU'   { Invoke-DellCommandUpdate -UpdateType $dell }
        'LSU'   {
            if ($Scope -ne 'Drivers') { Write-Host '  Firmware that forces a restart requires the BIOS option as well.' }
            Invoke-LenovoSystemUpdate -Kind 'Drivers' -Scope $Scope
        }
        default { Write-Warning "  Silent driver updates aren't set up for $($Device.Info.Name). Run $($Device.Info.ToolName) by hand." }
    }
}

# BIOS (last step of setup)
function Invoke-BiosUpdate {
    param($Device, [switch]$IncludeFirmware)

    Write-Section "BIOS update ($($Device.Info.Name))"
    if (-not $Device.Info.Drivers) {
        Write-Warning "  BIOS updates aren't set up for $($Device.Info.Name). Run $($Device.Info.ToolName) by hand."
        return
    }
    $kind = $Device.Info.Drivers
    $tool = switch ($kind) {
        'HPIA' { Find-HPImageAssistant }
        'DCU'  { Find-DellCommandUpdate }
        'LSU'  { Find-LenovoSystemUpdate }
    }
    if (-not $tool) { Set-Failure 'A signed BIOS update tool was not found.'; return }
    if (Get-Process -Name HPImageAssistant,dcu-cli,tvsu,Tvsukernel -ErrorAction SilentlyContinue) {
        Set-Failure 'An update tool is already running. Verify it has finished before retrying BIOS.'
        return
    }
    if (-not (Test-BBAcPower)) { Set-Failure 'BIOS update deferred. Connect AC power and verify power status.'; return }
    $suspended = $false
    $script:BiosNoChange = $true
    try {
        if ($kind -ne 'DCU') {
            $suspended = Suspend-BitLockerOnce
            if ($suspended -and $script:Run) { $script:Run.CheckProtection = $true }
        }
        switch ($kind) {
            'HPIA' { Invoke-HPImageAssistant -Category 'BIOS' -Exe $tool }
            'DCU'  { Invoke-DellCommandUpdate -UpdateType 'bios' -Exe $tool }
            'LSU'  {
                Write-Warning 'Lenovo System Update may restart the PC within 5 minutes.'
                Invoke-LenovoSystemUpdate -Kind 'BIOS' -Exe $tool -IncludeFirmware:$IncludeFirmware
            }
        }
    } finally {
        if ($suspended -and $script:BiosNoChange) {
            Resume-BitLocker -MountPoint $env:SystemDrive -ErrorAction Stop | Out-Null
            if ($script:Run) { $script:Run.CheckProtection = $false }
            Add-BBDetail 'No update staged. BitLocker protection resumed.'
        } elseif ($suspended -and -not $script:RebootRequired) {
            Write-Warning 'Firmware staging is uncertain. Verify update status and restore BitLocker protection when safe.'
        }
    }
}

#endregion

#region ---------- McAfee ----------

$McAfeeScriptName = 'Remove_McAfee_ConsumerExtras.ps1'

# Names of installed McAfee software (uninstall entries and Store packages). Used to decide
# whether to ask; the cleanup script does its own, more thorough, discovery.
function Get-McAfeeSoftware {
    $names = New-Object System.Collections.Generic.List[string]
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($key in $keys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue |
            Get-ItemProperty -ErrorAction SilentlyContinue |
            Where-Object { $_.DisplayName -and ($_.DisplayName -match '(?i)McAfee|\bTrue\s*Key\b' -or $_.Publisher -match '(?i)McAfee') } |
            ForEach-Object { $names.Add([string]$_.DisplayName) }
    }
    try {
        Get-AppxPackage -AllUsers -ErrorAction Stop | Where-Object { $_.Name -match '(?i)McAfee' } |
            ForEach-Object { $names.Add([string]$_.Name) }
    }
    catch { }   # needs admin; the cleanup script checks Store packages itself
    @($names | Sort-Object -Unique)
}

function Test-BrowserRunning {
    [bool](Get-Process -Name chrome, msedge, firefox -ErrorAction SilentlyContinue)
}

# Runs the McAfee cleanup in its own PowerShell process (it calls exit and sets its own preferences)
function Invoke-McAfeeRemoval {
    param(
        [string]$Folder,
        [switch]$CloseBrowsers
    )

    Write-Section 'McAfee removal'

    $path = Join-Path $Folder $McAfeeScriptName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Set-Failure "McAfee cleanup script not found: $path. Skipping McAfee removal."
        return
    }

    $mcafeeLog = Join-Path $LogFolder 'McAfee_Removal.log'
    $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $path, '-LogPath', $mcafeeLog)
    if ($CloseBrowsers) {
        $psArgs += '-CloseBrowsers'
        Write-Host '  Chrome, Edge and Firefox will be closed so extension files can be removed.'
    }

    Write-Host "  Running $McAfeeScriptName (log: $mcafeeLog)"
    & (Join-Path $PSHOME 'powershell.exe') @psArgs | Out-Host
    $code = $LASTEXITCODE

    if ($code -eq 0) { Write-Host '  McAfee removal verified.' -ForegroundColor Green; return }

    # The McAfee suite on new consumer PCs (WPS, "McAfee" in Installed apps) has no silent
    # uninstall, so the cleanup script leaves it and everything it shares. Open McAfee's own
    # uninstaller at the end of setup instead.
    $wps = Get-McAfeeWpsUninstaller
    if ($wps) {
        $script:McAfeeWpsUninstaller = $wps
        Set-Failure (("McAfee {0} (WPS suite) has no silent uninstall, so it is still installed. Its uninstaller opens at the end of setup; " +
                      "finish it, restart, then run Vendors\{1} again to remove the leftovers.") -f $wps.Version, $McAfeeScriptName)
    }
    else {
        Set-Failure "$McAfeeScriptName exited with code $code. Some McAfee items remain or need a restart; see the REMAINING lines above or $mcafeeLog."
    }
}

# Registered uninstaller of the McAfee WPS suite, or $null. Only returns one that lives under
# Program Files\McAfee and is signed by McAfee, since it is started elevated.
function Get-McAfeeWpsUninstaller {
    param(
        [string[]]$UninstallKeys = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'),
        [string]$AllowedRoot = (Join-Path $env:ProgramFiles 'McAfee'),
        [string]$SignerPattern = 'McAfee'
    )

    foreach ($key in $UninstallKeys) {
        if (-not (Test-Path -LiteralPath $key)) { continue }
        foreach ($entry in Get-ChildItem -LiteralPath $key -ErrorAction SilentlyContinue) {
            $p = Get-ItemProperty -LiteralPath $entry.PSPath -ErrorAction SilentlyContinue
            if (-not $p -or -not $p.UninstallString) { continue }
            $cmd = [string]$p.UninstallString
            if ($entry.PSChildName -ine 'McAfee.wps' -and $cmd -notmatch '(?i)\\McAfee\\wps\\') { continue }

            if ($cmd -match '^\s*"([^"]+\.exe)"\s*(.*)$' -or $cmd -match '^\s*(.+?\.exe)(?:\s+(.*))?$') {
                $exe = [Environment]::ExpandEnvironmentVariables($Matches[1])
                $arg = [string]$Matches[2]
            }
            else { Write-Warning "  McAfee uninstall command not recognised: $cmd"; continue }

            $full = try { [IO.Path]::GetFullPath($exe) } catch { '' }
            if (-not $full -or -not $full.StartsWith($AllowedRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
                -not (Test-Path -LiteralPath $full -PathType Leaf)) {
                Write-Warning "  McAfee uninstaller not found or outside $AllowedRoot`: $exe"
                continue
            }
            $sig = Get-AuthenticodeSignature -LiteralPath $full
            if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch $SignerPattern) {
                Write-Warning "  McAfee uninstaller signature could not be verified: $full"
                continue
            }
            return [pscustomobject]@{ Name = [string]$p.DisplayName; Version = [string]$p.DisplayVersion; Exe = $full; Arguments = $arg }
        }
    }
    $null
}

# Opens the McAfee uninstaller found by Invoke-McAfeeRemoval (doesn't wait; the tech clicks through it)
function Start-McAfeeWpsUninstaller {
    param($Uninstaller)

    Write-Section 'McAfee uninstall (manual)'
    Write-Host "  Opening the McAfee uninstaller: `"$($Uninstaller.Exe)`" $($Uninstaller.Arguments)"
    try {
        if ($Uninstaller.Arguments) { Start-Process -FilePath $Uninstaller.Exe -ArgumentList $Uninstaller.Arguments -ErrorAction Stop | Out-Null }
        else                        { Start-Process -FilePath $Uninstaller.Exe -ErrorAction Stop | Out-Null }
        Write-Host '  Finish the McAfee uninstall in its window, restart the PC, then run' -ForegroundColor Yellow
        Write-Host "  Vendors\$McAfeeScriptName again to remove the leftover McAfee services, tasks and folders." -ForegroundColor Yellow
    }
    catch {
        Write-Warning "  Could not open the McAfee uninstaller: $($_.Exception.Message). Uninstall McAfee from Settings > Apps > Installed apps."
    }
}

#endregion

#region ---------- Win11Debloat ----------

# Version and supported parameters of the bundled Win11Debloat.ps1 (read without running it)
function Get-Win11DebloatInfo {
    param([string]$Folder)

    $path = Join-Path (Join-Path $Folder 'Win11Debloat') 'Win11Debloat.ps1'
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }

    $text    = Get-Content -LiteralPath $path -Raw
    $version = if ($text -match '\$script:Version\s*=\s*"([^"]+)"') { $Matches[1] } else { 'unknown' }
    $errors  = $null
    $ast     = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$errors)
    $params  = @(if ($ast.ParamBlock) { $ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath } })

    [pscustomobject]@{ Path = $path; Version = $version; Parameters = $params }
}

# Runs the bundled Win11Debloat silently in its own PowerShell process
function Invoke-Win11Debloat {
    param(
        [string]$Folder,
        [string[]]$Options
    )

    Write-Section 'Win11Debloat'

    $info = Get-Win11DebloatInfo -Folder $Folder
    if (-not $info) {
        Set-Failure "Win11Debloat not found in $(Join-Path $Folder 'Win11Debloat'). Skipping."
        return
    }

    # Only pass tweaks this version of Win11Debloat knows (parameter names change between releases)
    $Options  = @($Options | Where-Object { $_ })
    $known    = @($Options | Where-Object { $_ -in $info.Parameters })
    $unknown  = @($Options | Where-Object { $_ -notin $info.Parameters })
    foreach ($u in $unknown) { Write-Warning "  Win11Debloat $($info.Version) has no '$u' option; skipped." }
    if ($known.Count -eq 0) {
        Write-Host '  No Win11Debloat tweaks selected. Nothing to do.' -ForegroundColor DarkGray
        return
    }

    Write-Host "  Win11Debloat $($info.Version), $($known.Count) tweak(s): $($known -join ', ')"
    Write-Host '  Per-user tweaks apply to the account running setup. Sign in again to apply shell changes.'

    $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $info.Path, '-Silent', '-LogPath', $LogFolder)
    if ('NoRestartExplorer' -in $info.Parameters) { $psArgs += '-NoRestartExplorer' }
    $psArgs += @($known | ForEach-Object { "-$_" })

    & (Join-Path $PSHOME 'powershell.exe') @psArgs | Out-Host
    $code = $LASTEXITCODE

    if ($code -eq 0) { Write-Host "  Win11Debloat finished (log: $(Join-Path $LogFolder 'Win11Debloat.log'))." -ForegroundColor Green }
    else             { Set-Failure "Win11Debloat exited with code $code. See the lines above or $(Join-Path $LogFolder 'Win11Debloat.log')." }
}

#endregion

#region ---------- Smart App Control ----------

# Returns On, Evaluation, Off or NotAvailable (older Windows / no Smart App Control)
function Get-SmartAppControlState {
    try {
        $mp = (Get-MpComputerStatus -ErrorAction Stop).SmartAppControlState
        switch ($mp) {
            'On'   { return 'On' }
            'Eval' { return 'Evaluation' }
            'Off'  { return 'Off' }
        }
    }
    catch { }   # Defender cmdlets missing or another AV is primary; fall back to the registry

    $value = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState' -ErrorAction SilentlyContinue).VerifiedAndReputablePolicyState
    switch ($value) {
        0       { 'Off' }
        1       { 'On' }
        2       { 'Evaluation' }
        default { 'NotAvailable' }
    }
}

# Turns Smart App Control off. SAC blocks many unsigned or less common installers
# (e.g. some admin tools and line-of-business apps).
function Disable-SmartAppControl {
    Write-Section 'Smart App Control'

    $before = Get-SmartAppControlState
    Write-Host "  Current state: $before"
    if ($before -eq 'NotAvailable') { Write-Host '  Smart App Control is not available on this device. Nothing to do.' -ForegroundColor DarkGray; return }
    if ($before -eq 'Off')          { Write-Host '  Smart App Control is already off.' -ForegroundColor DarkGray; return }

    try {
        Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -Name 'VerifiedAndReputablePolicyState' -Value 0
    }
    catch {
        Set-Failure "Could not turn off Smart App Control: $($_.Exception.Message)"
        return
    }

    # Apply the policy change now; otherwise it applies at the next restart
    $ciTool = Join-Path $env:SystemRoot 'System32\CiTool.exe'
    $applied = $false
    if (Test-Path -LiteralPath $ciTool -PathType Leaf) {
        & $ciTool --refresh | Out-Host
        $applied = ($LASTEXITCODE -eq 0)
        if (-not $applied) { Write-Warning "  CiTool refresh returned exit code $LASTEXITCODE." }
    }
    if (-not $applied) {
        $script:RebootRequired = $true
        Write-Warning '  Smart App Control will be fully off after a restart.'
    }

    $after = Get-SmartAppControlState
    if ($after -eq 'Off') { Write-Host '  Smart App Control turned off.' -ForegroundColor Green }
    else                  { Write-Host "  Smart App Control set to off (reports '$after' until the policy refreshes or the PC restarts)." -ForegroundColor Yellow }
}

#endregion

#region ---------- Disk Cleanup / restore point ----------

# Disk Cleanup is done directly instead of with cleanmgr /sagerun, which can sit at 100%
# until someone moves the mouse (it hit the old 30-minute limit on real PCs).
# Never touches Downloads, Documents or other user files.

# Folders whose contents are deleted: Windows temp, every profile's temp, Windows Error Reporting queues
function Get-DiskCleanupFolder {
    $folders = New-Object System.Collections.Generic.List[string]
    $folders.Add((Join-Path $env:SystemRoot 'Temp'))
    $profileRoot = Split-Path -Parent $env:PUBLIC   # C:\Users
    Get-ChildItem -LiteralPath $profileRoot -Directory -Force -ErrorAction SilentlyContinue |
        Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
        ForEach-Object {
            $t = Join-Path $_.FullName 'AppData\Local\Temp'
            # (Test-Path ignores -ErrorAction on access-denied profiles in PS 5.1)
            if ([IO.Directory]::Exists($t)) { $folders.Add($t) }
        }
    foreach ($w in 'ReportArchive', 'ReportQueue') {
        $folders.Add((Join-Path $env:ProgramData "Microsoft\Windows\WER\$w"))
    }
    @($folders)
}

# Deletes what it can inside a folder (files in use are skipped). Returns bytes freed.
function Clear-FolderContent {
    param([string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return [long]0 }
    $sizeOf = {
        $sum = (Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue |
                Measure-Object -Property Length -Sum).Sum
        if ($sum) { [long]$sum } else { [long]0 }
    }
    $before = & $sizeOf
    Get-ChildItem -LiteralPath $Path -Force -ErrorAction SilentlyContinue | ForEach-Object {
        # Don't follow junctions out of the folder
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            try { [IO.Directory]::Delete($_.FullName) } catch { }   # removes the link only
        }
        else {
            Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
        }
    } 2>$null
    $freed = $before - (& $sizeOf)
    if ($freed -lt 0) { [long]0 } else { [long]$freed }
}

# Windows Update component cleanup (what Disk Cleanup calls "Windows Update Cleanup").
# Waits up to TimeoutMinutes; DISM is left running if it takes longer (stopping it mid-way isn't safe).
function Invoke-ComponentCleanup {
    param(
        [double]$TimeoutMinutes = 20,
        [string]$FilePath = (Join-Path $env:SystemRoot 'System32\Dism.exe'),
        [string]$Arguments = '/Online /Cleanup-Image /StartComponentCleanup /Quiet /NoRestart'
    )

    Write-Host "  Windows Update cleanup (DISM, up to $TimeoutMinutes minutes)..."
    $proc = Start-Process -FilePath $FilePath -ArgumentList $Arguments -WindowStyle Hidden -PassThru
    if (-not $proc.WaitForExit([int]($TimeoutMinutes * 60 * 1000))) {
        $script:UpdateInFlight = $true
        Write-Warning "DISM (PID $($proc.Id)) is still running. Verify completion before rebooting."
        return
    }
    switch ($proc.ExitCode) {
        0       { Write-Host '  Windows Update cleanup done.' }
        3010    { Write-Host '  Windows Update cleanup done (finishes after a restart).'; $script:RebootRequired = $true }
        default { Write-Warning "  DISM component cleanup exited with code $($proc.ExitCode). Not critical; setup continues." }
    }
}

function Invoke-DiskCleanup {
    param([double]$DismTimeoutMinutes = 20)

    Write-Section 'Disk Cleanup'

    $drive = Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':')) -ErrorAction SilentlyContinue
    $freeBefore = if ($drive) { $drive.Free } else { 0 }

    $total = [long]0
    foreach ($folder in Get-DiskCleanupFolder) {
        $freed = Clear-FolderContent -Path $folder
        $total += $freed
        if ($freed -gt 0) { Write-Host ('  {0}: {1:N0} MB' -f $folder, ($freed / 1MB)) }
    }
    Write-Host ('  Temp and error-report files: {0:N0} MB freed (files in use are skipped).' -f ($total / 1MB))

    if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) {
        try {
            Delete-DeliveryOptimizationCache -Force -ErrorAction Stop | Out-Null
            Write-Host '  Delivery Optimization cache cleared.'
        }
        catch { Write-Host "  Delivery Optimization cache not cleared: $($_.Exception.Message)" -ForegroundColor DarkGray }
    }

    try {
        Clear-RecycleBin -Force -ErrorAction Stop
        Write-Host '  Recycle Bin emptied.'
    }
    catch { Write-Host '  Recycle Bin already empty.' -ForegroundColor DarkGray }

    # Count only the measured decrease in temp and error-report files. Free
    # space on the system drive can change independently of this deployment.
    $script:Run.Metrics.FreedBytes = [long]$script:Run.Metrics.FreedBytes + $total
    Write-BBProgress Item 'Cleaning Windows Update components'
    Invoke-ComponentCleanup -TimeoutMinutes $DismTimeoutMinutes

    $drive = Get-PSDrive -Name ($env:SystemDrive.TrimEnd(':')) -ErrorAction SilentlyContinue
    Add-BBDetail ('Temp and error-report files freed: {0:N1} MB' -f ($total / 1MB))
    if ($drive -and $freeBefore) {
        Write-Host ('Disk Cleanup complete. Free space on {0}: {1:N1} GB (was {2:N1} GB).' -f $env:SystemDrive, ($drive.Free / 1GB), ($freeBefore / 1GB)) -ForegroundColor Green
    }
    else {
        Write-Host 'Disk Cleanup complete.' -ForegroundColor Green
    }
}

function New-SetupRestorePoint {
    Write-Section 'System Restore point'

    $srKey    = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $freqName = 'SystemRestorePointCreationFrequency'
    $previous = (Get-ItemProperty -Path $srKey -Name $freqName -ErrorAction SilentlyContinue).$freqName

    try {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction Stop
        $before = (Get-ComputerRestorePoint -ErrorAction Stop | Measure-Object SequenceNumber -Maximum).Maximum

        # Windows skips restore points made within 24 hours of the last one unless this is 0
        Set-RegistryValue -Path $srKey -Name $freqName -Value 0

        $description = 'BloatBlaster before setup'
        Checkpoint-Computer -Description $description -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        $point = Get-ComputerRestorePoint -ErrorAction Stop | Where-Object { $_.Description -eq $description -and $_.SequenceNumber -gt $before } |
            Sort-Object SequenceNumber -Descending | Select-Object -First 1
        if (-not $point) { throw 'A new checkpoint could not be verified.' }
        Add-BBDetail "Pre-setup restore point verified (#$($point.SequenceNumber))."
        Write-Host 'Pre-setup restore point created.' -ForegroundColor Green
    }
    catch {
        Set-Failure "Restore point not created: $($_.Exception.Message)"
    }
    finally {
        if ($null -ne $previous) {
            Set-RegistryValue -Path $srKey -Name $freqName -Value $previous
        }
        else {
            Remove-ItemProperty -Path $srKey -Name $freqName -ErrorAction SilentlyContinue
        }
    }
}

#endregion

#region ---------- Management agents ----------

# Reads the ProductCode from an MSI without installing it
function Get-MsiProductCode {
    param([string]$Path)

    $installer = $database = $view = $record = $null
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $database  = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($Path, 0))
        $view      = $database.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $database, @("SELECT Value FROM Property WHERE Property='ProductCode'"))
        $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
        $record    = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
        $code      = $record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @(1))
        $view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null) | Out-Null
        return $code
    }
    catch {
        Write-Warning "Could not read ProductCode from ${Path}: $($_.Exception.Message)"
        return $null
    }
    finally {
        # Release COM handles so the MSI file isn't left locked
        foreach ($obj in $record, $view, $database, $installer) {
            if ($obj) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($obj) }
        }
        [GC]::Collect()
    }
}

function Test-MsiProductInstalled {
    param([string]$ProductCode)
    $uninstallKeys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
    )
    foreach ($key in $uninstallKeys) {
        if (Test-Path (Join-Path $key $ProductCode)) { return $true }
    }
    return $false
}

# Places an agents folder is looked for when -AgentsFolder isn't given, in order:
# next to the script, the folder above it (C:\Installs\agents when the GitHub download is
# extracted to C:\Installs\BloatBlaster-main), then C:\Installs\agents.
function Get-AgentsFolderCandidate {
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    $list = New-Object System.Collections.Generic.List[string]
    $paths = @(
        (Join-Path $base 'agents'),
        $(if (Split-Path $base -Parent) { Join-Path (Split-Path $base -Parent) 'agents' }),
        'C:\Installs\agents'
    )
    foreach ($p in $paths) {
        if (-not $p) { continue }
        $full = [IO.Path]::GetFullPath($p).TrimEnd('\')
        if (-not ($list | Where-Object { $_ -ieq $full })) { $list.Add($full) }
    }
    @($list)
}

# First candidate that exists; the first candidate otherwise (Install-Agent then lists all of them)
function Resolve-AgentsFolder {
    $candidates = @(Get-AgentsFolderCandidate)
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c -PathType Container) { return $c }
    }
    $candidates[0]
}

function Install-Agent {
    param([string]$Folder)

    Write-Section 'Management agents'

    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) {
        if ($script:AgentsFolderGiven) {
            Set-Failure "Agents folder not found at $Folder. Skipping agent installation."
        }
        else {
            Write-Warning "No agents folder found. Looked in: $((Get-AgentsFolderCandidate) -join '; '). Skipping agent installation."
        }
        return
    }
    Write-Host "  Agents folder: $Folder"

    $msiFiles = @(Get-ChildItem -LiteralPath $Folder -Filter *.msi -File -ErrorAction Stop)
    if ($msiFiles.Count -eq 0) {
        Write-Warning "No MSI files found in $Folder."
        return
    }

    $index = 0
    foreach ($msi in $msiFiles) {
        $index++
        Write-BBProgress Item "Installing or checking $($msi.Name)" $index $msiFiles.Count
        $approved = @($script:AgentPlan | Where-Object { $_.Target -eq $msi.FullName })
        if ($approved.Count -ne 1 -or (Get-FileHash -LiteralPath $msi.FullName -Algorithm SHA256).Hash -ne $approved[0].Identity) {
            Set-Failure "Installer changed since inventory: $($msi.Name). Start a new preview."
            continue
        }
        $code = Get-MsiProductCode -Path $msi.FullName
        if (-not $code) { Set-Failure "Cannot verify MSI product code for $($msi.Name)."; continue }
        if ($code -and (Test-MsiProductInstalled -ProductCode $code)) {
            Add-BBDetail "$($msi.Name) already registered ($code)."
            Write-Host "  $($msi.Name) is already installed. Skipping." -ForegroundColor DarkGray
            continue
        }

        $msiLog = Join-Path $LogFolder ("Agent_{0}.log" -f $msi.BaseName)
        Write-Host "  Installing $($msi.Name)..."

        $proc = Start-Process msiexec.exe -Wait -PassThru `
            -ArgumentList "/i `"$($msi.FullName)`" /qn /norestart /l*v `"$msiLog`""

        switch ($proc.ExitCode) {
            0                       { Write-Host "  Installed $($msi.Name)." -ForegroundColor Green }
            { $_ -in 1641, 3010 }   { Write-Host "  Installed $($msi.Name) (reboot required)." -ForegroundColor Green; $script:RebootRequired = $true }
            default                 { Set-Failure "$($msi.Name) failed with exit code $($proc.ExitCode). See $msiLog" }
        }
        if ($proc.ExitCode -eq 0 -and -not (Test-MsiProductInstalled -ProductCode $code)) {
            Set-Failure "Installer returned success but $($msi.Name) is not registered."
        } elseif ($proc.ExitCode -in 0,1641,3010) {
            Add-BBDetail "$($msi.Name) installer exit $($proc.ExitCode), product $code."
        }
    }
}

#endregion

#region ---------- Microsoft 365 ----------

function Install-Office {
    param(
        [string]$Folder,
        [string]$ConfigFile
    )

    Write-Section 'Microsoft 365'

    $setupExe = Join-Path $Folder 'setup.exe'
    $xmlFile  = Join-Path $Folder $ConfigFile

    foreach ($file in $setupExe, $xmlFile) {
        if (-not (Test-Path $file)) { Set-Failure "Not found: $file. Skipping Microsoft 365."; return }
    }

    Write-Host "Using config: $xmlFile"

    # A separate download step is only needed when the XML installs from a local SourcePath
    $config = [xml](Get-Content -Path $xmlFile -Raw)
    if ($config.Configuration.Add.SourcePath) {
        Write-BBProgress Item 'Downloading Microsoft 365'
        Write-Host 'Downloading Office source files...'
        $proc = Start-Process -FilePath $setupExe -ArgumentList "/download `"$xmlFile`"" -WorkingDirectory $Folder -Wait -PassThru -NoNewWindow
        if ($proc.ExitCode -ne 0) { Set-Failure "Office download failed with exit code $($proc.ExitCode)."; return }
    }

    Write-BBProgress Item 'Installing Microsoft 365'
    Write-Host 'Installing Microsoft 365...'
    $proc = Start-Process -FilePath $setupExe -ArgumentList "/configure `"$xmlFile`"" -WorkingDirectory $Folder -Wait -PassThru -NoNewWindow
    if ($proc.ExitCode -eq 0) {
        $version = Get-BBOfficeVersion
        if (-not $version) { Write-Warning 'Office setup returned success but Microsoft 365 could not be verified.' }
        else { Add-BBDetail "Microsoft 365 version $version verified." }
        Write-Host 'Microsoft 365 installed.' -ForegroundColor Green
    }
    else {
        Set-Failure "Office install failed with exit code $($proc.ExitCode)."
    }
}

#endregion

#region ---------- Main ----------

$script:Run = $null
$script:ProgressSession = if ($PSBoundParameters.ContainsKey('SessionId')) { $SessionId.ToString('D') }
$transcribing = $false
$lock = $null
$ownsLock = $false
$outcome = 'Failed'
$message = 'Setup did not complete.'
$hash = ''
$code = 1
try {
    $ErrorActionPreference = 'Stop'
    Assert-SupportedContext
    if (([int][bool]$PlanOnly + [int][bool]$Resume + [int][bool]$RetryFailed) -gt 1) {
        throw 'Choose one of -PlanOnly, -Resume and -RetryFailed.'
    }
    if (-not $PlanOnly) {
        $lock = [Threading.Mutex]::new($false,'Global\BloatBlaster.TechnicianSetup')
        try { $ownsLock = $lock.WaitOne(0) } catch [Threading.AbandonedMutexException] { $ownsLock = $true }
        if (-not $ownsLock) { throw 'Another BloatBlaster setup is running.' }
    }
    if ($Resume -or $RetryFailed) {
        $extra = @($PSBoundParameters.Keys | Where-Object { $_ -notin 'Unattended','SessionId','Resume','RetryFailed','Verbose','Debug','ErrorAction','WarningAction','InformationAction' })
        if ($extra.Count) { throw 'Resume and Retry use the saved choices. Remove other setup parameters.' }
        $script:Run = Get-BBLastRun
        if (-not $script:Run) { throw 'No saved run was found for this account on this PC.' }
        if ($script:Run.Version -ne (Get-BBScriptVersion)) { throw 'Setup code changed. Start a new preview and run.' }
        if ($RetryFailed -and -not $script:Run.CanRetry) { throw 'No failed steps to retry.' }
        if ($Resume -and -not $script:Run.CanResume) { throw 'No pending work. Use Retry failed steps for failures.' }
        $settings = $script:Run.Settings
        $LogFolder = $settings.LogFolder
        $device = Get-DeviceVendor -Override $settings.Vendor
        if ($device.Key -ne $settings.DeviceKey) { throw 'Manufacturer changed. Start a new preview.' }
        if ($script:Run.PendingUpdate) {
            if (Get-Process -Name HPImageAssistant,dcu-cli,tvsu,Tvsukernel,dism -ErrorAction SilentlyContinue) {
                throw 'Update or servicing work is still running. Wait for it to finish.'
            }
            $script:Run.PendingUpdate=''
        }
        $work = @(Get-BBWork -Run $script:Run -Retry:$RetryFailed -BootId (Get-BBBootId))
    }
    else {
        if ($PlanOnly) { $Unattended = $true }
        $script:AgentsFolderGiven = [bool]$AgentsFolder
        if (-not $AgentsFolder) { $AgentsFolder = Resolve-AgentsFolder }
        if (-not $VendorScriptsFolder) { $VendorScriptsFolder = Join-Path $PSScriptRoot 'Vendors' }
        $LogFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LogFolder)
        $AgentsFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($AgentsFolder)
        $OfficeFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OfficeFolder)
        $VendorScriptsFolder = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($VendorScriptsFolder)
        $device = Get-DeviceVendor -Override $Vendor
        $doVendorBloat = [bool]$RemoveVendorBloat
        $doVendorTool  = [bool]$InstallVendorTool
        $doDrivers     = [bool]$InstallDriverUpdates
        $doBios        = [bool]$InstallBiosUpdate
        $doMcAfee      = [bool]$RemoveMcAfee
        $mcafeeClose   = [bool]$McAfeeCloseBrowsers
        $doWin11Debloat = [bool]$RunWin11Debloat
        # Explicit -Win11DebloatOptions (even empty) wins; otherwise the catalog defaults
        # (@() around the if: an empty result would otherwise become $null)
        $debloatOptions = @(if ($PSBoundParameters.ContainsKey('Win11DebloatOptions')) { $Win11DebloatOptions | Where-Object { $_ } }
                            else { $Win11DebloatCatalog | Where-Object { $_.Default } | ForEach-Object { $_.Id } })
        foreach ($id in $debloatOptions) {
            if ($id -notin $Win11DebloatCatalog.Id) { throw "Unknown Win11Debloat option '$id'." }
        }

        if ($Unattended) {
            # Answers come from parameters (e.g. BloatBlaster_GUI.ps1)
            Write-Section 'Setup options (unattended)'
            $selectedOptional = @($OptionalSoftware | Where-Object { $_.Id -in $OptionalAppIds })
            foreach ($id in $OptionalAppIds) {
                if ($id -notin $OptionalSoftware.Id) { Write-Warning "Unknown optional app ID ignored: $id" }
            }
            $doTaskbar  = [bool]$ResetTaskbar
            $doStart    = [bool]$CleanStartMenu
            $doPrivacy  = [bool]$SetPrivacy
            $doTimeZone = [bool]$SetTimeZone
            $doOffice   = [bool]$InstallOffice
            $doSac      = [bool]$DisableSmartAppControl
        }
        else {
            # Ask everything up front so the rest runs unattended
            Write-Section 'Setup questions'
            $selectedOptional = @(Select-OptionalSoftware -Catalog $OptionalSoftware)
            $doTaskbar        = Read-YesNo "`nSet a taskbar layout with File Explorer, Firefox and PowerShell on next sign-in?"
            $doStart          = Read-YesNo "Turn off recent files and 'Show mobile device' in the Start menu?"
            $doPrivacy        = Read-YesNo 'Turn off personalized offers, advertising ID, optional diagnostic data, inking/typing personalization and update sharing with other devices?'
            $doTimeZone       = Read-YesNo 'Set the time zone to Central Standard Time?'
            $doOffice         = Read-YesNo 'Install Microsoft 365?'

            # Only ask when Smart App Control is actually on (or evaluating)
            $doSac   = [bool]$DisableSmartAppControl
            $sacNow  = Get-SmartAppControlState
            if (-not $doSac -and $sacNow -in 'On', 'Evaluation') {
                $doSac = Read-YesNo "Smart App Control is '$sacNow'. Turn it off? (It usually can't be turned back on without reinstalling Windows.)"
            }

            # Brand-specific cleanup and driver tool
            if ($device.Key) {
                $info = $device.Info
                Write-Host "`nThis PC: $($device.Manufacturer) $($device.Model) (using $($info.Name) options)" -ForegroundColor Cyan
                if (-not $doVendorBloat) {
                    $doVendorBloat = Read-YesNo "Remove $($info.Name) bloatware with $($info.Script)?"
                }
                if (-not $doVendorTool) {
                    $doVendorTool = Read-YesNo "Install $($info.ToolName)?"
                }
                if (-not $doDrivers -and $info.Drivers) {
                    $doDrivers = Read-YesNo "Install $($info.Name) $UpdateScope updates silently with $($info.ToolName)? (BIOS not included)"
                }
                if (-not $doBios -and $info.Drivers) {
                    $restart = if ($info.Drivers -eq 'LSU') { 'Lenovo System Update restarts the PC within 5 minutes' } else { 'it finishes on the next restart' }
                    $doBios = Read-YesNo "Install BIOS updates with $($info.ToolName) at the end of setup? (Needs AC power; BitLocker is suspended for one restart; $restart)"
                }
            }
            else {
                Write-Host "`nThis PC: '$($device.Manufacturer)'. No Dell/HP/Lenovo cleanup or driver tool applies (use -Vendor to force one)."
            }

            # McAfee: only ask when some is installed
            if (-not $doMcAfee) {
                $mcafeeFound = @(Get-McAfeeSoftware)
                if ($mcafeeFound.Count) {
                    Write-Host "`nMcAfee software found: $($mcafeeFound -join ', ')" -ForegroundColor Cyan
                    $doMcAfee = Read-YesNo "Remove McAfee software and browser extensions with $McAfeeScriptName?"
                }
                else { Write-Host "`nNo McAfee software found." }
            }
            # Win11Debloat with the default tweak list (use -Win11DebloatOptions for a custom list)
            if (-not $doWin11Debloat) {
                $w11 = Get-Win11DebloatInfo -Folder $VendorScriptsFolder
                if ($w11 -and $debloatOptions.Count) {
                    $labels = @($debloatOptions | ForEach-Object { $id = $_; $hit = $Win11DebloatCatalog | Where-Object { $_.Id -eq $id }; if ($hit) { $hit.Name } else { $id } })
                    Write-Host "`nWin11Debloat $($w11.Version) tweaks:" -ForegroundColor Cyan
                    foreach ($l in $labels) { Write-Host "  - $l" }
                    $doWin11Debloat = Read-YesNo 'Run Win11Debloat with these tweaks?'
                }
            }

            if ($doMcAfee -and -not $mcafeeClose -and (Test-BrowserRunning)) {
                $mcafeeClose = Read-YesNo 'A browser is open. Close Chrome/Edge/Firefox during McAfee removal so its extensions can be removed now? (Unsaved browser work is lost.)'
            }
        }

        # Brand options only apply to a recognised brand
        if (-not $device.Key -and ($doVendorBloat -or $doVendorTool -or $doDrivers -or $doBios)) {
            Write-Warning "Manufacturer '$($device.Manufacturer)' is not Dell, HP or Lenovo. Skipping brand cleanup, driver tool and driver/BIOS updates (use -Vendor to force one)."
            $doVendorBloat = $false
            $doVendorTool  = $false
            $doDrivers     = $false
            $doBios        = $false
        }
        if (($doDrivers -or $doBios) -and -not $device.Info.Drivers) {
            Write-Warning "Silent driver/BIOS updates aren't set up for $($device.Info.Name). Skipping them."
            $doDrivers = $false
            $doBios    = $false
        }
        # Driver and BIOS updates need the brand tool, so install it too (winget skips it if already there)
        if ($doDrivers -or $doBios) { $doVendorTool = $true }

        # The driver tool installs with the other apps (it's offered for the detected brand only,
        # not in the optional apps list)
        if ($doVendorTool -and $device.Info.ToolId -notin @($selectedOptional | ForEach-Object { $_.Id })) {
            $selectedOptional += @{ Name = $device.Info.ToolName; Id = $device.Info.ToolId }
        }
        if ($doVendorTool -and 'Apps' -in $SkipStep) {
            Write-Warning "$($device.Info.ToolName) will not be installed because the Apps step is skipped."
        }

        Write-Host "`nOptional apps:  $(if ($selectedOptional.Count) { ($selectedOptional | ForEach-Object { $_.Name }) -join ', ' } else { 'None' })"
        Write-Host "Taskbar pins:   $(if ($doTaskbar) { 'File Explorer, Firefox, PowerShell' } else { 'Not changed' })"
        Write-Host "Start cleanup:  $doStart"
        Write-Host "Privacy:        $doPrivacy"
        Write-Host "Set time zone:  $doTimeZone"
        Write-Host "Install M365:   $doOffice"
        Write-Host "Disable SAC:    $doSac"
        if ($device.Key) {
            Write-Host "Manufacturer:   $($device.Info.Name) ($($device.Manufacturer) $($device.Model))"
            Write-Host "Brand cleanup:  $doVendorBloat"
            Write-Host "Driver tool:    $(if ($doVendorTool) { $device.Info.ToolName } else { 'False' })"
            Write-Host "Driver updates: $(if ($doDrivers) { "True ($UpdateScope)" } else { 'False' })"
            Write-Host "BIOS update:    $(if ($doBios) { 'True (last step)' } else { 'False' })"
        }
        else {
            Write-Host "Manufacturer:   $($device.Manufacturer) (no brand options)"
        }
        Write-Host "Remove McAfee:  $doMcAfee$(if ($doMcAfee -and $mcafeeClose) { ' (closing browsers)' })"
        # DisableCopilot in the bundled utility also uninstalls the Copilot AppX.
        if ('Bloatware' -in $SkipStep -or 'Microsoft.Copilot' -notin $AppsToRemove) {
            $debloatOptions = @($debloatOptions | Where-Object { $_ -ne 'DisableCopilot' })
        }
        if ($doWin11Debloat -and $debloatOptions.Count -eq 0) {
            Write-Host "`nWin11Debloat: no tweaks selected, so it won't run."
            $doWin11Debloat = $false
        }
        Write-Host "Win11Debloat:   $doWin11Debloat$(if ($doWin11Debloat) { " ($($debloatOptions.Count) tweak(s))" })"
        if ($SkipStep.Count) { Write-Host "Skipping:       $($SkipStep -join ', ')" }
        $settings = [pscustomobject][ordered]@{
            Vendor=$Vendor; DeviceKey=$device.Key; VendorScriptsFolder=$VendorScriptsFolder
            AgentsFolder=$AgentsFolder; AgentsFolderGiven=$script:AgentsFolderGiven
            LogFolder=$LogFolder; OfficeFolder=$OfficeFolder; OfficeConfigFile=$OfficeConfigFile
            doVendorBloat=$doVendorBloat; doVendorTool=$doVendorTool; doDrivers=$doDrivers; doBios=$doBios
            UpdateScope=$UpdateScope
            doMcAfee=$doMcAfee; mcafeeClose=$mcafeeClose; doWin11Debloat=$doWin11Debloat; debloatOptions=$debloatOptions
            doSac=$doSac; doStart=$doStart; doPrivacy=$doPrivacy; doOffice=$doOffice; doTaskbar=$doTaskbar; doTimeZone=$doTimeZone
            MaxUpdateCycles=$MaxUpdateCycles; SkipStep=@($SkipStep); AppsToRemove=@($AppsToRemove)
            selectedOptional=@($selectedOptional | ForEach-Object { [pscustomobject]@{Name=$_.Name;Id=$_.Id} })
        }
        $work = @(Get-BBSelectedSteps $settings)
        if (-not $work.Count) { throw 'Select at least one setup step.' }
        $items = @(Get-BBPlan $work $settings $device)
        $hash = Get-BBHash @($settings, $items, (Get-BBScriptVersion))
        if ($PlanHash -and $hash -ne $PlanHash) { throw 'Setup choices or inventory changed. Scan and preview again before running.' }
        if ($PlanOnly) {
            Show-BBPlan $work $items
            $message = "Preview ready. $($work.Count) selected steps. No changes made."
            $outcome = 'Preview'
            $code = 0
        }
        else { $script:Run = New-BBRun $settings $work $items }
    }

    if (-not $PlanOnly) {
        [void][IO.Directory]::CreateDirectory($LogFolder)
        $script:Run.LogPath = Join-Path $LogFolder ('BloatBlaster_{0}_{1:yyyyMMdd_HHmmss}_{2}.log' -f $env:COMPUTERNAME,(Get-Date),$SessionId.ToString('N').Substring(0,8))
        Start-Transcript -LiteralPath $script:Run.LogPath | Out-Null
        $transcribing = $true
        $script:Run.Status='Running'
        $script:Run | Add-Member -NotePropertyName SessionId -NotePropertyValue $SessionId.ToString('D') -Force
        $script:Run.ReportPath=''
        Save-BBRun $script:Run
        Write-Host "Run $($script:Run.RunId) - $($work.Count) steps this pass."
        Test-RunningAsConsoleUser
        Invoke-BBWorkflow -Run $script:Run -Work $work -Device $device
        Write-BBProgress Finalize 'Checking device status and writing the report'
        $script:Run.Device = Get-BBDeviceInfo
        if ($script:Run.CheckProtection -and -not $script:Run.RebootRequired) {
            if ($script:Run.Device.BitLocker -eq 'Protection on') { $script:Run.CheckProtection = $false }
            else {
                if ($script:Run.Status -eq 'Completed') { $script:Run.Status = 'Attention' }
                $script:Run.Message += ' Check BitLocker. Protection could not be confirmed after the firmware step.'
            }
        }
        $reportFolder = Join-Path $LogFolder 'Reports'
        $script:Run.ReportPath = Write-BBDeliveryReport -Run $script:Run -Folder $reportFolder
        Save-BBRun $script:Run
        $outcome=$script:Run.Status
        $message=$script:Run.Message
        $code = if ($script:Run.CanRetry) { 1 } elseif ($outcome -eq 'RebootRequired') { 3010 } elseif ($outcome -eq 'Stopped') { 2 } elseif ($outcome -eq 'Attention') { 3 } else { 0 }
        Write-Section 'Summary'
        if ($outcome -eq 'Completed') { Write-Host $message -ForegroundColor Green }
        else { Write-Warning $message }
        Write-Host "Report: $($script:Run.ReportPath)"
        Write-Host "Log: $($script:Run.LogPath)"
    }
}
catch {
    $outcome='Failed'
    $message=$_.Exception.Message
    $code=1
    Write-Warning "Setup stopped: $message"
    Write-Verbose $_.ScriptStackTrace
}
finally {
    if ($transcribing) { Stop-Transcript -ErrorAction SilentlyContinue | Out-Null }
    if ($ownsLock) { $lock.ReleaseMutex() }
    if ($lock) { $lock.Dispose() }
    if (-not $PlanOnly -and [IO.File]::Exists($script:CancelPath)) {
        Remove-Item -LiteralPath $script:CancelPath -Force -ErrorAction SilentlyContinue
    }
    Write-BBResult -Id $SessionId -Status $outcome -Message $message -Run $script:Run -Hash $hash
}
exit $code

#endregion
