#requires -Version 5.1
#requires -RunAsAdministrator
<#
.SYNOPSIS
Removes McAfee products and McAfee extensions from Chrome, Edge, and Firefox.
.DESCRIPTION
Run as SYSTEM in Ninja. Includes offline local user registry hives, silent
uninstall attempts, targeted cleanup, and a remaining-items summary.
Targets McAfee-named/published Win32 products and Store packages. Attempts MSI
and registered silent uninstall commands. Unsupported/protected products remain
visible in the summary; drivers are never forcibly deleted. Optional signed
vendor removal tool can be supplied with its documented silent arguments.
Removes confirmed extension files when browsers are closed and configures
targeted removal policies (Chrome/Edge removed; Firefox blocked). Preserves
unrelated extension settings. Never rewrites browser Preferences databases.
Shared McAfee folders and vendor keys are deleted only after application,
service, process, and driver checks confirm no remaining native components.
-CloseBrowsers closes Chrome, Edge, and Firefox and can lose unsaved browser work.
Exit 0: no remaining products/files/extensions; stale browser metadata may need
a browser restart. Exit 1: remaining components, deferred work, or incomplete checks.
Exit 1: remaining items or checks/cleanup incomplete. No forced restart.
#>
[CmdletBinding()]
param(
    [string]$LogPath = "$env:ProgramData\McAfee_ConsumerExtras_Removal.log",
    [ValidateRange(30, 900)][int]$UninstallTimeoutSeconds = 300,
    [switch]$CloseBrowsers,
    [string]$McAfeeRemovalToolPath,
    [string]$McAfeeRemovalToolArguments
)

$ErrorActionPreference = 'Stop'
$issues = [Collections.Generic.List[string]]::new()
$remaining = [Collections.Generic.List[string]]::new()
$chromeFindings = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$browserFindings = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$extensionTargets = [Collections.Generic.List[object]]::new()
$browserNotes = [Collections.Generic.List[string]]::new()
$backupFolder = Join-Path $env:ProgramData ('McAfee_Removal_Backups\' + [Guid]::NewGuid().ToString('N'))
$script:NativeCleanupAllowed = $false
$script:SafeConnectUninstallSucceeded = $false
$profiles = [Collections.Generic.List[object]]::new()
$roots = [Collections.Generic.List[object]]::new()
$mounted = [Collections.Generic.List[string]]::new()
$pendingProducts = [Collections.Generic.HashSet[string]]::new()
$productFolders = [Collections.Generic.List[object]]::new()
$shortcutRoots = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$webAdvisorIds = @('fheoggkfdfchfphceeifdbepaooicaho', 'fheoggkfdfchfphceiefdbepaooicaho')
$edgeWebAdvisorIds = @('fdhgeoginicibhagdmblfikbgbkahibd') + $webAdvisorIds
$firefoxWebAdvisorIds = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$native = if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { "$env:SystemRoot\Sysnative" } else { "$env:SystemRoot\System32" }
$view = if ([Environment]::Is64BitOperatingSystem) { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }

function Write-Log([string]$Message) {
    $line = '[{0}] {1}' -f [DateTime]::Now.ToString('yyyy-MM-dd HH:mm:ss'), $Message
    [Console]::Out.WriteLine($line)
    try { [IO.File]::AppendAllText($script:LogPath, $line + [Environment]::NewLine) }
    catch {
        $fallback = Join-Path ([IO.Path]::GetTempPath()) 'McAfee_ConsumerExtras_Removal.log'
        if ($script:LogPath -ne $fallback) {
            $script:LogPath = $fallback
            [Console]::Out.WriteLine(('Log fallback: {0}' -f $fallback))
            try { [IO.File]::AppendAllText($fallback, $line + [Environment]::NewLine) } catch {}
        }
    }
}
function Add-Issue([string]$Message) { $issues.Add($Message); Write-Log ('ERROR: ' + $Message) }
function Get-Product([string]$Text) {
    if ($Text -match '(?i)(?:McAfee[\\/\s-]*)?(?:WebAdvisor|SiteAdvisor)') { return 'WebAdvisor' }
    if ($Text -match '(?i)McAfee[\\/\s-]*Security\s*Scan(?:\s*Plus)?') { return 'SecurityScan' }
    if ($Text -match '(?i)McAfee[\\/\s-]*Safe\s*Connect') { return 'SafeConnect' }
    if ($Text -match '(?i)McAfee|\bTrue\s*Key\b') { return 'OtherMcAfee' }
    return ''
}
function Test-ProductPath([string]$Text) {
    return $Text -match '(?i)[\\/]McAfee(?:[\\/]|[ ,])|[\\/]McAfee(?: Security Scan(?: Plus)?| Safe Connect)(?:[\\/]|$)|[\\/]True Key(?:[\\/]|$)'
}
function Assert-LocalTree([string]$Path) {
    $current = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($current.StartsWith('\\') -or $current.Length -le 3) { throw "Unsafe target: $Path" }
    while ($current) {
        if ((Test-Path -LiteralPath $current) -and
            ((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Reparse path skipped: $current" }
        $parent = [IO.Directory]::GetParent($current)
        if (-not $parent) { break }
        $current = $parent.FullName
    }
    if (Test-Path -LiteralPath $Path -PathType Container) {
        foreach ($item in @(Get-ChildItem -LiteralPath $Path -Force)) {
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Reparse item skipped: $($item.FullName)" }
            if ($item.PSIsContainer) { Assert-LocalTree $item.FullName }
        }
    }
}
function Get-Base($Root) { [Microsoft.Win32.RegistryKey]::OpenBaseKey($Root.Hive, $view) }
function Get-Entries {
    foreach ($root in $roots) {
        $base = Get-Base $root
        try {
            foreach ($prefix in @('Software', 'Software\WOW6432Node')) {
                $path = $root.Prefix + $prefix + '\Microsoft\Windows\CurrentVersion\Uninstall'
                $key = $base.OpenSubKey($path)
                if (-not $key) { continue }
                try {
                    foreach ($name in $key.GetSubKeyNames()) {
                        $app = $key.OpenSubKey($name)
                        if (-not $app) { continue }
                        try {
                            $product = Get-Product ([string]$app.GetValue('DisplayName'))
                            if (-not $product -and [string]$app.GetValue('Publisher') -match '(?i)McAfee') { $product = 'OtherMcAfee' }
                            if (-not $product) { continue }
                            [pscustomobject]@{Root=$root; Path="$path\$name"; Code=$name; Product=$product
                                Name=[string]$app.GetValue('DisplayName'); Msi=($app.GetValue('WindowsInstaller') -eq 1)
                                Command=[string]$app.GetValue('UninstallString'); Quiet=[string]$app.GetValue('QuietUninstallString')
                                Version=[string]$app.GetValue('DisplayVersion')
                                Location=[string]$app.GetValue('InstallLocation'); BundleCachePath=[string]$app.GetValue('BundleCachePath')}
                        } finally { $app.Dispose() }
                    }
                } finally { $key.Dispose() }
            }
        } finally { $base.Dispose() }
    }
}
function Split-ExeCommand([string]$Command) {
    if ($Command -match '^\s*"([^"]+\.exe)"\s*(.*)$' -or $Command -match '^\s*(.+?\.exe)(?:\s+(.*))?$') {
        return @{File=$Matches[1]; Arguments=[string]$Matches[2]}
    }
    return $null
}
function Invoke-Uninstall($Entry) {
    Write-Log ('Found: ' + $Entry.Name + ' [' + $Entry.Root.Label + '\' + $Entry.Path + ']')
    $exe = ''; $arguments = ''; $code = ''
    if ($Entry.Msi -and $Entry.Code -match '^\{[0-9a-fA-F-]{36}\}$') { $code = $Entry.Code }
    elseif ($Entry.Command -match '(?i)^\s*"?(?:[^"\r\n]*[\\/])?msiexec(?:\.exe)?"?\s' -and $Entry.Command -match '\{[0-9a-fA-F-]{36}\}') { $code = $Matches[0] }
    if ($code) {
        if ($Entry.Root.Hive -ne [Microsoft.Win32.RegistryHive]::LocalMachine) {
            Write-Log 'Per-user MSI requires its owning user context; registration retained.'; return
        }
        $exe = "$native\msiexec.exe"
        $arguments = '/x {0} /qn /norestart /L*v "{1}.{2}.{3}.msi.log"' -f $code, $LogPath, $Entry.Product, $code.Trim('{}')
    } else {
        # Avoid launching user-writable EXEs as SYSTEM or using the wrong HKCU.
        if ($Entry.Root.Hive -ne [Microsoft.Win32.RegistryHive]::LocalMachine) {
            Write-Log 'Per-user EXE install: using targeted cleanup instead.'; return
        }
        $command = if ($Entry.Quiet) { $Entry.Quiet } else { $Entry.Command }
        $parsed = Split-ExeCommand $command
        if (-not $parsed) { Write-Log 'No recognized uninstaller; cleanup continues.'; return }
        $exe = [Environment]::ExpandEnvironmentVariables($parsed.File)
        $arguments = $parsed.Arguments
        # Safe Connect's MSI may have a separate cached bootstrapper. Its
        # registered quiet command can live outside the product directory.
        $isSafeConnectBundle = $false
        if ($Entry.Product -eq 'SafeConnect' -and $Entry.Quiet -and $Entry.BundleCachePath -and
            $arguments -match '(?i)(?:^|\s)/uninstall(?:\s|$)' -and $arguments -match '(?i)(?:^|\s)/quiet(?:\s|$)') {
            $bundle = [Environment]::ExpandEnvironmentVariables($Entry.BundleCachePath)
            $cache = (Join-Path $env:ProgramData 'Package Cache').TrimEnd('\') + '\'
            $isSafeConnectBundle = ([IO.Path]::GetFullPath($exe) -eq [IO.Path]::GetFullPath($bundle)) -and
                [IO.Path]::GetFullPath($exe).StartsWith($cache, [StringComparison]::OrdinalIgnoreCase)
        }
        if ((-not (Test-ProductPath $exe) -and -not $isSafeConnectBundle) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
            Write-Log ('Product uninstaller missing/unrecognized: ' + $exe + '; cleanup continues.'); return
        }
        $inProgramFiles = $false
        foreach ($base in @($env:ProgramW6432, $env:ProgramFiles, ${env:ProgramFiles(x86)})) {
            if ($base -and [IO.Path]::GetFullPath($exe).StartsWith($base.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { $inProgramFiles = $true }
        }
        if (-not $inProgramFiles -and -not $isSafeConnectBundle) { Write-Log 'Uninstaller outside Program Files or registered Safe Connect package cache; skipped.'; return }
        Assert-LocalTree $exe
        $signature = Get-AuthenticodeSignature -LiteralPath $exe
        if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?i)McAfee') {
            Write-Log 'McAfee uninstaller signature could not be verified; skipped.'; return
        }
        if ($exe -match '(?i)\\(?:mcuihost|mcclnui|mcpr)\.exe$') { Write-Log 'Interactive consumer UI uninstaller skipped.'; return }
        if (-not $Entry.Quiet) {
            if ($Entry.Product -in @('WebAdvisor', 'SecurityScan') -and [IO.Path]::GetFileName($exe) -match '(?i)^uninstall(?:er)?\.exe$') {
                $arguments = if ($Entry.Product -eq 'SecurityScan') { '/S' } else { '/s' }
            } else {
                if ($Entry.Code -ieq 'McAfee.wps' -or $exe -match '(?i)\\McAfee\\wps\\') {
                    Write-Log ('WPS UNINSTALL NOT ATTEMPTED: version=' + $Entry.Version + '; executable=' + $exe + '; no registered quiet command.')
                    Write-Log 'The installed Total Protection/WPS suite must be uninstalled before shared McAfee data can be deleted. Collect Get-McAfeeWpsDiagnostics.ps1 output for this build.'
                } else { Write-Log 'No supported silent command advertised; registration retained.' }
                return
            }
        }
    }
    $process = $null
    try {
        Write-Log ('Running silent uninstall: ' + $exe)
        $process = Start-Process -FilePath $exe -ArgumentList $arguments -WindowStyle Hidden -PassThru
        if (-not $process.WaitForExit($UninstallTimeoutSeconds * 1000)) {
            # Do not kill an in-progress MSI transaction; report it as incomplete.
            [void]$pendingProducts.Add($Entry.Product)
            Add-Issue ('Uninstaller timed out; direct cleanup deferred for ' + $Entry.Name); return
        }
        Write-Log ('Uninstaller exit: ' + $process.ExitCode)
        if ($Entry.Product -eq 'SafeConnect' -and $process.ExitCode -in @(0,3010)) { $script:SafeConnectUninstallSucceeded = $true }
        if ($process.ExitCode -eq 3010) { Write-Log 'Uninstaller requests a restart; no restart forced.' }
        elseif ($process.ExitCode -notin @(0,1605,1614)) { Write-Log 'Uninstaller failed; targeted checks/cleanup follow.' }
    } finally { if ($process) { $process.Dispose() } }
}
function Get-Services {
    @(Get-CimInstance Win32_Service -OperationTimeoutSec 20 | Where-Object {
        (Test-ProductPath $_.PathName) -or (Get-Product $_.DisplayName) -or $_.Name -in @('McAfee WebAdvisor','McAfee SiteAdvisor')
    })
}
function Get-Processes {
    @(Get-CimInstance Win32_Process -OperationTimeoutSec 20 | Where-Object { Test-ProductPath $_.ExecutablePath })
}
function Get-Tasks {
    @(Get-ScheduledTask | Where-Object {
        $match = [bool](Get-Product ($_.TaskPath + $_.TaskName))
        foreach ($action in $_.Actions) { if (Test-ProductPath ($action.Execute + ' ' + $action.Arguments)) { $match = $true } }
        $match
    })
}
function Stop-Extras {
    foreach ($svc in @(Get-Services)) {
        $product = Get-Product ($svc.DisplayName + ' ' + $svc.PathName)
        if ($product -notin @('WebAdvisor','SecurityScan') -or $pendingProducts.Contains($product)) { continue }
        try {
            $controller = Get-Service -Name $svc.Name
            try {
                if ($controller.Status -ne 'Stopped') {
                    & "$native\sc.exe" stop $svc.Name 2>&1 | Out-Null
                    $controller.WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(20))
                }
            } finally { $controller.Dispose() }
        } catch { Write-Log ('Service stop failed; final checks will report: ' + $svc.Name) }
    }
    foreach ($proc in @(Get-Processes)) {
        $product = Get-Product $proc.ExecutablePath
        if ($product -notin @('WebAdvisor','SecurityScan') -or $pendingProducts.Contains($product)) { continue }
        try { Stop-Process -Id $proc.ProcessId -Force }
        catch { if (Get-Process -Id $proc.ProcessId -ErrorAction SilentlyContinue) { Write-Log ('Process stop failed: ' + $proc.Name) } }
    }
}
function Read-Json([string]$Path) {
    Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
}
function Get-ExtensionLabel($Manifest, [string]$VersionFolder) {
    $label = [string]$Manifest.name
    if ($label -match '^__MSG_(.+)__$' -and $Manifest.default_locale) {
        $messageKey = $Matches[1]
        if ([string]$Manifest.default_locale -notmatch '^[a-zA-Z0-9_@-]+$') { return $label }
        $messagesFile = Join-Path $VersionFolder ('_locales\' + $Manifest.default_locale + '\messages.json')
        if (Test-Path -LiteralPath $messagesFile) {
            $messages = Read-Json $messagesFile
            $property = $messages.PSObject.Properties[$messageKey]
            if ($property) { $label = [string]$property.Value.message }
        }
    }
    return $label
}
function Add-ChromeFinding([string]$Text, [string]$Browser = 'Chrome', [string]$ExtensionPath = '', [string]$Id = '') {
    if ($Browser -eq 'Chrome') { [void]$chromeFindings.Add($Text) }
    [void]$browserFindings.Add($Browser + ': ' + $Text)
    if ($Id -or $ExtensionPath) { $extensionTargets.Add([pscustomobject]@{Browser=$Browser;Path=$ExtensionPath;Id=$Id}) }
}
function Check-ChromiumProfiles {
    param(
        [string]$Browser = 'Chrome',
        [string[]]$DataRelativePaths = @('Google\Chrome\User Data','Google\Chrome Beta\User Data','Google\Chrome Dev\User Data','Google\Chrome SxS\User Data'),
        [string[]]$KnownIds = $webAdvisorIds
    )
    foreach ($profile in $profiles) {
        foreach ($relative in $DataRelativePaths) {
            $data = Join-Path $profile.Path ('AppData\Local\' + $relative)
            if (-not (Test-Path -LiteralPath $data)) { continue }
            try {
                foreach ($browserProfile in @(Get-ChildItem -LiteralPath $data -Directory -Force)) {
                    if ($browserProfile.Name -notmatch '^(Default|Profile \d+|Guest Profile|System Profile)$' -and
                        -not (Test-Path -LiteralPath (Join-Path $browserProfile.FullName 'Preferences')) -and
                        -not (Test-Path -LiteralPath (Join-Path $browserProfile.FullName 'Extensions'))) { continue }
                    if ($browserProfile.Attributes -band [IO.FileAttributes]::ReparsePoint) { Add-Issue ($Browser + ' linked profile not scanned: ' + $browserProfile.FullName); continue }
                    $extensions = Join-Path $browserProfile.FullName 'Extensions'
                    if (Test-Path -LiteralPath $extensions) {
                        foreach ($extension in @(Get-ChildItem -LiteralPath $extensions -Directory)) {
                            if ($extension.Name -notmatch '^[a-p]{32}$') { continue }
                            if ($extension.Name -in $KnownIds) {
                                Add-ChromeFinding ('Extension files: ' + $extension.FullName) $Browser $extension.FullName $extension.Name
                                continue
                            }
                            if ($extension.Attributes -band [IO.FileAttributes]::ReparsePoint) { Add-Issue ($Browser + ' linked extension not scanned: ' + $extension.FullName); continue }
                            foreach ($version in @(Get-ChildItem -LiteralPath $extension.FullName -Directory)) {
                                if ($version.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                                $manifestFile = Join-Path $version.FullName 'manifest.json'
                                if (-not (Test-Path -LiteralPath $manifestFile)) { continue }
                                try {
                                    $manifest = Read-Json $manifestFile
                                    $label = Get-ExtensionLabel $manifest $version.FullName
                                    if ($label -match '(?i)McAfee|WebAdvisor|SiteAdvisor|True\s*Key') {
                                        Add-ChromeFinding ('Extension files: ' + $extension.FullName + ' [' + $label + ']') $Browser $extension.FullName $extension.Name
                                    }
                                } catch { Add-Issue ($Browser + ' manifest scan ' + $manifestFile + ': ' + $_.Exception.Message) }
                            }
                        }
                    }
                    foreach ($name in @('Preferences','Secure Preferences')) {
                        $file = Join-Path $browserProfile.FullName $name
                        if (-not (Test-Path -LiteralPath $file)) { continue }
                        try {
                            $prefs = Read-Json $file
                            if ($prefs.extensions.settings) {
                                foreach ($property in $prefs.extensions.settings.PSObject.Properties) {
                                    $label = [string]$property.Value.manifest.name
                                    if ($property.Name -in $KnownIds -or $label -match '(?i)McAfee|WebAdvisor|SiteAdvisor|True\s*Key') {
                                        Add-ChromeFinding ('Profile registration: ' + $file + ' [' + $property.Name + '; state=' + $property.Value.state + ']') $Browser '' $property.Name
                                    }
                                }
                            }
                        } catch { Add-Issue ($Browser + ' preferences scan ' + $file + ': ' + $_.Exception.Message) }
                    }
                }
            } catch { Add-Issue ($Browser + ' profile scan ' + $data + ': ' + $_.Exception.Message) }
        }
    }
}
function Check-ChromiumRegistry {
    param([string]$Browser = 'Chrome', [string]$Branch = 'Google\Chrome', [string[]]$KnownIds = $webAdvisorIds)
    foreach ($root in $roots) {
        $base = Get-Base $root
        try {
            foreach ($prefix in @('Software','Software\WOW6432Node')) {
                $policyPath = $root.Prefix + $prefix + '\Policies\' + $Branch
                $policy = $base.OpenSubKey($policyPath)
                if ($policy) {
                    try {
                        $settings = [string]$policy.GetValue('ExtensionSettings')
                        if ($settings) {
                            $json = $settings | ConvertFrom-Json
                            foreach ($id in $KnownIds) {
                                $entry = $json.PSObject.Properties[$id]
                                if ($entry -and $entry.Value.installation_mode -ne 'removed') {
                                    Add-ChromeFinding ('Policy: ' + $root.Label + '\' + $policyPath + '\ExtensionSettings [' + $id + '; mode=' + $entry.Value.installation_mode + ']') $Browser
                                }
                            }
                        }
                        $force = $policy.OpenSubKey('ExtensionInstallForcelist')
                        if ($force) {
                            try {
                                foreach ($name in $force.GetValueNames()) {
                                    $value = [string]$force.GetValue($name)
                                    if (($value -split ';',2)[0].Trim() -in $KnownIds) {
                                        Add-ChromeFinding ('Force-install policy: ' + $root.Label + '\' + $policyPath + '\ExtensionInstallForcelist\' + $name + ' [' + $value + ']') $Browser
                                    }
                                }
                            } finally { $force.Dispose() }
                        }
                    } finally { $policy.Dispose() }
                }
                foreach ($id in $KnownIds) {
                    foreach ($suffix in @("$Branch\Extensions\$id", "Policies\$Branch\ExtensionSettings\$id")) {
                        $path = $root.Prefix + $prefix + '\' + $suffix
                        $key = $base.OpenSubKey($path)
                        if ($key) {
                            try {
                                if ($suffix -notlike 'Policies\*' -or [string]$key.GetValue('installation_mode') -ne 'removed') {
                                    Add-ChromeFinding ('Extension registry configuration: ' + $root.Label + '\' + $path) $Browser
                                }
                            }
                            finally { $key.Dispose() }
                        }
                    }
                }
            }
        } catch { Add-Issue ($Browser + ' registry check ' + $root.Label + ': ' + $_.Exception.Message) }
        finally { $base.Dispose() }
    }
}
function Check-ChromeProfiles { Check-ChromiumProfiles -KnownIds @(Get-RemovalIds 'Chrome') }
function Check-ChromeRegistry { Check-ChromiumRegistry }
function Check-EdgeProfiles {
    Check-ChromiumProfiles -Browser 'Edge' -KnownIds @(Get-RemovalIds 'Edge') -DataRelativePaths @(
        'Microsoft\Edge\User Data','Microsoft\Edge Beta\User Data','Microsoft\Edge Dev\User Data','Microsoft\Edge SxS\User Data')
}
function Check-EdgeRegistry { Check-ChromiumRegistry -Browser 'Edge' -Branch 'Microsoft\Edge' -KnownIds $edgeWebAdvisorIds }

function Test-FirefoxAdvisor([string]$Text) {
    if ($Text -match '(?i)McAfee|WebAdvisor|SiteAdvisor|True\s*Key') { return $true }
    foreach ($id in $firefoxWebAdvisorIds) { if ($Text.IndexOf($id, [StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true } }
    return $false
}
function Get-FirefoxProfilePaths([string]$UserPath) {
    $firefoxHome = Join-Path $UserPath 'AppData\Roaming\Mozilla\Firefox'
    $found = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $standard = Join-Path $firefoxHome 'Profiles'
    if (Test-Path -LiteralPath $standard) {
        foreach ($folder in @(Get-ChildItem -LiteralPath $standard -Directory -Force)) { [void]$found.Add($folder.FullName) }
    }
    $ini = Join-Path $firefoxHome 'profiles.ini'
    if (Test-Path -LiteralPath $ini) {
        # Windows PowerShell has no INI parser; read only Profile sections and
        # their Path/IsRelative fields, without interpreting any other content.
        $sections = [Collections.Generic.List[object]]::new()
        $section = $null
        foreach ($line in @(Get-Content -LiteralPath $ini)) {
            if ($line -match '^\s*\[([^\]]+)\]\s*$') {
                $section = $null
                if ($Matches[1] -match '^Profile\d+$') { $section = @{}; $sections.Add($section) }
            } elseif ($null -ne $section -and $line -match '^\s*(Path|IsRelative)\s*=\s*(.*?)\s*$') { $section[$Matches[1]] = $Matches[2] }
        }
        foreach ($section in $sections) {
            if (-not $section.Path) { continue }
            $path = [string]$section.Path
            if ($section.IsRelative -eq '1') { $path = Join-Path $firefoxHome $path.Replace('/', '\') }
            if ([IO.Path]::IsPathRooted($path)) { [void]$found.Add([IO.Path]::GetFullPath($path)) }
        }
    }
    foreach ($path in $found) { $path }
}
function Get-XpiLabel([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $entry = $archive.GetEntry('manifest.json')
        if (-not $entry) { return '' }
        if ($entry.Length -gt 1048576) { throw 'Extension manifest exceeds scan limit.' }
        $reader = [IO.StreamReader]::new($entry.Open())
        try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json }
        finally { $reader.Dispose() }
        $label = [string]$manifest.name
        if ($label -match '^__MSG_(.+)__$' -and [string]$manifest.default_locale -match '^[a-zA-Z0-9_@-]+$') {
            $messageName = ([string]$manifest.name -replace '^__MSG_', '' -replace '__$', '')
            $locale = $archive.GetEntry('_locales/' + $manifest.default_locale + '/messages.json')
            if ($locale) {
                if ($locale.Length -gt 1048576) { throw 'Extension localization exceeds scan limit.' }
                $reader = [IO.StreamReader]::new($locale.Open())
                try { $messages = $reader.ReadToEnd() | ConvertFrom-Json }
                finally { $reader.Dispose() }
                $property = $messages.PSObject.Properties[$messageName]
                if ($property) { $label = [string]$property.Value.message }
            }
        }
        return $label
    } finally { $archive.Dispose() }
}
function Check-FirefoxProfiles {
    foreach ($profile in $profiles) {
        try {
            foreach ($path in @(Get-FirefoxProfilePaths $profile.Path)) {
                if (-not (Test-Path -LiteralPath $path)) { Add-Issue ('Firefox registered profile unavailable: ' + $path); continue }
                $jsonFile = Join-Path $path 'extensions.json'
                if (Test-Path -LiteralPath $jsonFile) {
                    try {
                        $json = Read-Json $jsonFile
                        foreach ($addon in @($json.addons)) {
                            if (-not $addon) { continue }
                            $text = [string]$addon.id + ' ' + $addon.defaultLocale.name + ' ' + $addon.name + ' ' + $addon.path
                            if (Test-FirefoxAdvisor $text) {
                                if ($addon.id) { [void]$firefoxWebAdvisorIds.Add([string]$addon.id) }
                                Add-ChromeFinding ('Profile registration: ' + $jsonFile + ' [' + $addon.id + '; active=' + $addon.active + '; userDisabled=' + $addon.userDisabled + ']') 'Firefox' '' $addon.id
                            }
                        }
                    } catch { Add-Issue ('Firefox extensions scan ' + $jsonFile + ': ' + $_.Exception.Message) }
                }
                $extensions = Join-Path $path 'extensions'
                if (-not (Test-Path -LiteralPath $extensions)) { continue }
                foreach ($extension in @(Get-ChildItem -LiteralPath $extensions -Force)) {
                    if (Test-FirefoxAdvisor $extension.Name) { Add-ChromeFinding ('Extension files: ' + $extension.FullName) 'Firefox' $extension.FullName $extension.BaseName; continue }
                    if (-not $extension.PSIsContainer -and $extension.Extension -eq '.xpi') {
                        try {
                            $label = Get-XpiLabel $extension.FullName
                            if (Test-FirefoxAdvisor $label) { Add-ChromeFinding ('Extension files: ' + $extension.FullName + ' [' + $label + ']') 'Firefox' $extension.FullName $extension.BaseName }
                        } catch { Add-Issue ('Firefox XPI scan ' + $extension.FullName + ': ' + $_.Exception.Message) }
                    } elseif ($extension.PSIsContainer) {
                        $manifest = Join-Path $extension.FullName 'manifest.json'
                        if (Test-Path -LiteralPath $manifest) {
                            try {
                                $json = Read-Json $manifest
                                $label = Get-ExtensionLabel $json $extension.FullName
                                if (Test-FirefoxAdvisor $label) { Add-ChromeFinding ('Extension files: ' + $extension.FullName + ' [' + $label + ']') 'Firefox' $extension.FullName $extension.Name }
                            } catch { Add-Issue ('Firefox manifest ' + $manifest + ': ' + $_.Exception.Message) }
                        }
                    }
                }
            }
        } catch { Add-Issue ('Firefox profile discovery ' + $profile.Path + ': ' + $_.Exception.Message) }
    }
}
function Check-FirefoxRegistryNode($Key, [string]$Location, [int]$Depth = 0) {
    foreach ($name in $Key.GetValueNames()) {
        $value = [string]($Key.GetValue($name) -join ' ')
        if (Test-FirefoxAdvisor ($name + ' ' + $value)) { Add-ChromeFinding ('Registry/policy: ' + $Location + '\' + $name + ' [' + $value + ']') 'Firefox' }
    }
    if ($Depth -ge 5) { return }
    foreach ($name in $Key.GetSubKeyNames()) {
        $child = $Key.OpenSubKey($name)
        if (-not $child) { continue }
        try {
            if (Test-FirefoxAdvisor $name) { Add-ChromeFinding ('Registry/policy key: ' + $Location + '\' + $name) 'Firefox' }
            Check-FirefoxRegistryNode $child ($Location + '\' + $name) ($Depth + 1)
        } finally { $child.Dispose() }
    }
}
function Check-FirefoxPolicies {
    foreach ($root in $roots) {
        $base = Get-Base $root
        try {
            foreach ($relative in @('Software\Policies\Mozilla\Firefox', 'Software\Mozilla\Firefox\Extensions',
                'Software\WOW6432Node\Policies\Mozilla\Firefox', 'Software\WOW6432Node\Mozilla\Firefox\Extensions')) {
                $path = $root.Prefix + $relative
                $key = $base.OpenSubKey($path)
                if (-not $key) { continue }
                try { Check-FirefoxRegistryNode $key ($root.Label + '\' + $path) }
                finally { $key.Dispose() }
            }
        } catch { Add-Issue ('Firefox registry check ' + $root.Label + ': ' + $_.Exception.Message) }
        finally { $base.Dispose() }
    }
    $installBases = @($env:ProgramW6432,$env:ProgramFiles,${env:ProgramFiles(x86)})
    foreach ($profile in $profiles) { $installBases += Join-Path $profile.Path 'AppData\Local' }
    foreach ($base in @($installBases | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($relative in @('Mozilla Firefox\distribution\policies.json','Firefox Developer Edition\distribution\policies.json','Firefox Nightly\distribution\policies.json')) {
            $file = Join-Path $base $relative
            if (Test-Path -LiteralPath $file) {
                try {
                    $policy = Read-Json $file
                    if (Test-FirefoxAdvisor ($policy | ConvertTo-Json -Depth 30 -Compress)) { Add-ChromeFinding ('Policy file references WebAdvisor: ' + $file) 'Firefox' }
                } catch { Add-Issue ('Firefox policy file ' + $file + ': ' + $_.Exception.Message) }
            }
        }
    }
}
function Invoke-BrowserChecks {
    foreach ($browser in @('Chrome','Edge','Firefox')) {
        $before = $browserFindings.Count
        $beforeIssues = $issues.Count
        Write-Log ('Checking ' + $browser + ' profiles and extension policies.')
        try {
            switch ($browser) {
                'Chrome' { Check-ChromeProfiles; Check-ChromeRegistry }
                'Edge' { Check-EdgeProfiles; Check-EdgeRegistry }
                'Firefox' { Check-FirefoxProfiles; Check-FirefoxPolicies }
            }
        } catch { Add-Issue ($browser + ' scan incomplete: ' + $_.Exception.Message) }
        Write-Log ('Checked {0}: {1} WebAdvisor evidence item(s); {2} scan error(s).' -f $browser, ($browserFindings.Count - $before), ($issues.Count - $beforeIssues))
    }
}

function Get-SafeConnectDrivers {
    @(Get-CimInstance Win32_SystemDriver -OperationTimeoutSec 20 | Where-Object {
        (Get-Product ($_.Name + ' ' + $_.DisplayName + ' ' + $_.PathName)) -eq 'SafeConnect'
    })
}
function Test-SafeConnectRuntimePresent {
    if (@(Get-Services | Where-Object { (Get-Product ($_.DisplayName + ' ' + $_.PathName)) -eq 'SafeConnect' }).Count) { return $true }
    if (@(Get-Processes | Where-Object { (Get-Product $_.ExecutablePath) -eq 'SafeConnect' }).Count) { return $true }
    return @(Get-SafeConnectDrivers).Count -gt 0
}
function Test-StaleExeEntry($Entry, [array]$Services, [array]$Processes) {
    if ($Entry.Msi -or $Entry.Command -match '(?i)\bmsiexec(?:\.exe)?\b' -or $pendingProducts.Contains($Entry.Product)) { return $false }
    if ($Entry.Product -eq 'SafeConnect' -and (Test-SafeConnectRuntimePresent)) { return $false }
    foreach ($folder in $productFolders) {
        if ($folder.Product -eq $Entry.Product -and (Test-Path -LiteralPath $folder.Path)) { return $false }
    }
    if ($Entry.Location -and (Test-Path -LiteralPath $Entry.Location)) { return $false }
    $parsed = Split-ExeCommand $Entry.Command
    if (-not $parsed) { return $false }
    if (Test-Path -LiteralPath ([Environment]::ExpandEnvironmentVariables($parsed.File))) { return $false }
    foreach ($service in $Services) {
        if ((Get-Product ($service.DisplayName + ' ' + $service.PathName)) -eq $Entry.Product) { return $false }
    }
    foreach ($process in $Processes) {
        if ((Get-Product $process.ExecutablePath) -eq $Entry.Product) { return $false }
    }
    return $true
}
function Update-StartupEntries([switch]$Verify) {
    foreach ($root in $roots) {
        $base = Get-Base $root
        try {
            foreach ($prefix in @('Software','Software\WOW6432Node')) {
                foreach ($suffix in @('Run','RunOnce')) {
                    $path = $root.Prefix + $prefix + '\Microsoft\Windows\CurrentVersion\' + $suffix
                    $key = $base.OpenSubKey($path, (-not $Verify))
                    if (-not $key) { continue }
                    try {
                        foreach ($name in $key.GetValueNames()) {
                            $command = [string]$key.GetValue($name)
                            $product = Get-Product ($name + ' ' + $command)
                            if ($product -or (Test-ProductPath $command)) {
                                if ($Verify) { $remaining.Add('Startup value: ' + $root.Label + '\' + $path + '\' + $name) }
                                elseif (-not $pendingProducts.Contains($product) -and ($product -ne 'OtherMcAfee' -or $script:NativeCleanupAllowed)) {
                                    if ($product -eq 'SafeConnect') {
                                        $target = Split-ExeCommand $command
                                        if (-not $target -or (Test-Path -LiteralPath $target.File) -or (Test-SafeConnectRuntimePresent)) { continue }
                                    }
                                    $key.DeleteValue($name, $false)
                                    Write-Log ('Removed startup value: ' + $name)
                                }
                            }
                        }
                    } finally { $key.Dispose() }
                }
            }
        } finally { $base.Dispose() }
    }
}
function Update-Shortcuts([string]$Folder, [switch]$Verify, [int]$Depth = 0) {
    if (-not (Test-Path -LiteralPath $Folder)) { return }
    if ($Depth -gt 16) { throw 'Shortcut nesting limit reached.' }
    foreach ($item in @(Get-ChildItem -LiteralPath $Folder -Force)) {
        if ($item.PSIsContainer) {
            if ($item.LinkType -notin @('Junction','SymbolicLink')) { Update-Shortcuts $item.FullName -Verify:$Verify -Depth ($Depth + 1) }
        } elseif ($item.Extension -in @('.lnk','.url','.website','.appref-ms') -and (Get-Product $item.BaseName)) {
            if ($Verify) { $remaining.Add('Shortcut: ' + $item.FullName) }
            else { Remove-Item -LiteralPath $item.FullName -Force; Write-Log ('Removed shortcut: ' + $item.FullName) }
        }
    }
}

function Get-McAfeeDrivers {
    @(Get-CimInstance Win32_SystemDriver -OperationTimeoutSec 20 | Where-Object {
        $_.Name -match '(?i)McAfee|^mfe' -or $_.DisplayName -match '(?i)McAfee' -or (Test-ProductPath $_.PathName)
    })
}
function Test-McAfeePackage([string]$Name) { return $Name -match '(?i)McAfee|^5A894077\..*McAfee' }
function Get-RemainingPackages {
    if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
        Get-AppxPackage -AllUsers | Where-Object { Test-McAfeePackage $_.Name }
    }
    if (Get-Command Get-AppxProvisionedPackage -ErrorAction SilentlyContinue) {
        Get-AppxProvisionedPackage -Online | Where-Object { Test-McAfeePackage $_.DisplayName }
    }
}
function Test-CanCleanSharedData([int]$Entries, [int]$Services, [int]$Processes, [int]$Drivers, [int]$Packages, [int]$Pending) {
    return ($Entries -eq 0 -and $Services -eq 0 -and $Processes -eq 0 -and $Drivers -eq 0 -and $Packages -eq 0 -and $Pending -eq 0)
}
function Update-VendorRegistryRoots([switch]$Verify) {
    foreach ($root in $roots) {
        $base = Get-Base $root
        try {
            foreach ($prefix in @('Software','Software\WOW6432Node')) {
                foreach ($name in @('McAfee','McAfee, LLC','McAfee, LLC.')) {
                    $path = $root.Prefix + $prefix + '\' + $name
                    $key = $base.OpenSubKey($path)
                    if (-not $key) { continue }
                    try { $empty = (@($key.GetSubKeyNames()).Count -eq 0 -and @($key.GetValueNames()).Count -eq 0) }
                    finally { $key.Dispose() }
                    if ($Verify) { $remaining.Add('Vendor registry tree: ' + $root.Label + '\' + $path) }
                    elseif ($script:NativeCleanupAllowed) {
                        $base.DeleteSubKeyTree($path, $false)
                        Write-Log ('Removed vendor registry tree: ' + $root.Label + '\' + $path)
                    } elseif ($empty) {
                        $base.DeleteSubKey($path, $false)
                        Write-Log ('Removed empty vendor registry key: ' + $root.Label + '\' + $path)
                    }
                }
            }
        } catch { Add-Issue ('Vendor registry cleanup/check ' + $root.Label + ': ' + $_.Exception.Message) }
        finally { $base.Dispose() }
    }
}
function Remove-McAfeePackages {
    if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
        foreach ($package in @(Get-AppxPackage -AllUsers | Where-Object { Test-McAfeePackage $_.Name })) {
            try { Remove-AppxPackage -AllUsers -Package $package.PackageFullName; Write-Log ('Removed Store package: ' + $package.Name) }
            catch { Write-Log ('Store removal failed; final verification will report: ' + $package.Name) }
        }
    }
    if (Get-Command Get-AppxProvisionedPackage -ErrorAction SilentlyContinue) {
        foreach ($package in @(Get-AppxProvisionedPackage -Online | Where-Object { Test-McAfeePackage $_.DisplayName })) {
            try { Remove-AppxProvisionedPackage -Online -PackageName $package.PackageName | Out-Null; Write-Log ('Removed provisioning: ' + $package.DisplayName) }
            catch { Write-Log ('Provisioning removal failed; final verification will report: ' + $package.DisplayName) }
        }
    }
}
function Invoke-VendorRemovalTool {
    if (-not $McAfeeRemovalToolPath) { return }
    if (-not $McAfeeRemovalToolArguments) { throw 'Supply the vendor-documented silent arguments with -McAfeeRemovalToolArguments.' }
    $tool = [IO.Path]::GetFullPath($McAfeeRemovalToolPath)
    Assert-LocalTree $tool
    $signature = Get-AuthenticodeSignature -LiteralPath $tool
    if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '(?i)McAfee|Trellix') { throw 'Vendor removal tool signature is not valid McAfee/Trellix.' }
    if ([IO.Path]::GetFileName($tool) -ieq 'MCPR.exe') { throw 'The interactive MCPR wrapper is not accepted as a silent tool. Supply a vendor-supported command-line package.' }
    $process = Start-Process -FilePath $tool -ArgumentList $McAfeeRemovalToolArguments -WindowStyle Hidden -PassThru
    try {
        if (-not $process.WaitForExit($UninstallTimeoutSeconds * 1000)) { throw 'Vendor removal tool is still running; cleanup deferred.' }
        if ($process.ExitCode -notin @(0,1605,1614,3010)) { throw ('Vendor removal exit: ' + $process.ExitCode) }
        Write-Log ('Vendor removal exit: ' + $process.ExitCode)
    } finally { $process.Dispose() }
}
function Save-PolicyBackup([string]$Location, $Value) {
    [void][IO.Directory]::CreateDirectory($backupFolder)
    $record = [pscustomobject]@{Location=$Location;Value=$Value;Time=[DateTime]::Now.ToString('o')}
    [IO.File]::WriteAllText((Join-Path $backupFolder ([Guid]::NewGuid().ToString('N') + '.json')), ($record | ConvertTo-Json -Depth 100))
}
function Merge-RemovalPolicy([string]$Json, [string[]]$Ids, [string]$Mode) {
    $settings = if ($Json) { $Json | ConvertFrom-Json -ErrorAction Stop } else { [pscustomobject]@{} }
    if ($settings -isnot [pscustomobject]) { throw 'ExtensionSettings must be a JSON object; existing policy preserved.' }
    foreach ($id in $Ids) {
        if (-not $id -or $id -eq '*' -or $id -match '[\\/\r\n]') { throw 'Invalid targeted extension ID.' }
        foreach ($property in @($settings.PSObject.Properties)) {
            if ($property.Name -notmatch ',') { continue }
            $group = @($property.Name.Split(',') | ForEach-Object { $_.Trim() })
            if ($group -contains $id) {
                $otherIds = @($group | Where-Object { $_ -ne $id })
                $settings.PSObject.Properties.Remove($property.Name)
                if ($otherIds.Count) { $settings | Add-Member NoteProperty ($otherIds -join ',') $property.Value -Force }
            }
        }
        $settings | Add-Member NoteProperty $id ([pscustomobject]@{installation_mode=$Mode}) -Force
    }
    return ($settings | ConvertTo-Json -Depth 100 -Compress)
}
function Get-RemovalIds([string]$Browser) {
    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if ($Browser -eq 'Chrome') { foreach ($id in $webAdvisorIds) { [void]$ids.Add($id) } }
    if ($Browser -eq 'Edge') { foreach ($id in $edgeWebAdvisorIds) { [void]$ids.Add($id) } }
    if ($Browser -eq 'Firefox') { foreach ($id in $firefoxWebAdvisorIds) { [void]$ids.Add($id) } }
    foreach ($target in $extensionTargets) { if ($target.Browser -eq $Browser -and $target.Id) { [void]$ids.Add($target.Id) } }
    foreach ($id in $ids) { $id }
}
function Set-BrowserRemovalPolicies {
    foreach ($browser in @('Chrome','Edge','Firefox')) {
        $ids = @(Get-RemovalIds $browser)
        $branch = switch ($browser) { 'Chrome' {'Google\Chrome'} 'Edge' {'Microsoft\Edge'} 'Firefox' {'Mozilla\Firefox'} }
        $mode = if ($browser -eq 'Firefox') { 'blocked' } else { 'removed' }
        foreach ($root in $roots) {
            $base = Get-Base $root
            try {
                foreach ($prefix in @('Software','Software\WOW6432Node')) {
                    $policyPath = $root.Prefix + $prefix + '\Policies\' + $branch
                    $policy = $base.OpenSubKey($policyPath, $true)
                    if (-not $policy -and $ids.Count) { $policy = $base.CreateSubKey($policyPath) }
                    if (-not $policy) { continue }
                    try {
                        $raw = $policy.GetValue('ExtensionSettings')
                        $old = [string]($raw -join "`n")
                        # Discover targeted entries that exist only in installation policy.
                        if ($old) {
                            $object = $old | ConvertFrom-Json
                            foreach ($property in $object.PSObject.Properties) {
                                if ($property.Name -ne '*' -and (Test-FirefoxAdvisor ($property.Name + ' ' + ($property.Value | ConvertTo-Json -Compress)))) {
                                    if ($ids -notcontains $property.Name) {
                                        $ids += $property.Name
                                        if ($property.Name -notmatch ',') { $extensionTargets.Add([pscustomobject]@{Browser=$browser;Path='';Id=$property.Name}) }
                                    }
                                }
                            }
                        }
                        $externalPath = $root.Prefix + $prefix + '\' + $branch + '\Extensions'
                        if ($browser -ne 'Firefox') {
                            $external = $base.OpenSubKey($externalPath)
                            if ($external) {
                                try {
                                    foreach ($name in $external.GetSubKeyNames()) {
                                        if ($name -notmatch '^[a-p]{32}$') { continue }
                                        $entry = $external.OpenSubKey($name)
                                        try {
                                            $text = ([string]$entry.GetValue('path') + ' ' + [string]$entry.GetValue('update_url'))
                                            if ((Test-ProductPath $text) -or (Test-FirefoxAdvisor $text)) {
                                                if ($ids -notcontains $name) {
                                                    $ids += $name
                                                    $extensionTargets.Add([pscustomobject]@{Browser=$browser;Path='';Id=$name})
                                                }
                                            }
                                        } finally { if ($entry) { $entry.Dispose() } }
                                    }
                                } finally { $external.Dispose() }
                            }
                        }
                        if ($browser -eq 'Firefox') { foreach ($id in $ids) { [void]$firefoxWebAdvisorIds.Add($id) } }
                        if ($ids.Count) {
                            $new = Merge-RemovalPolicy $old $ids $mode
                            if ($new -ne $old) {
                                Save-PolicyBackup ($root.Label + '\' + $policyPath + '\ExtensionSettings') $raw
                                if ($browser -eq 'Firefox') { $policy.SetValue('ExtensionSettings', [string[]]@($new), [Microsoft.Win32.RegistryValueKind]::MultiString) }
                                else { $policy.SetValue('ExtensionSettings', $new, [Microsoft.Win32.RegistryValueKind]::String) }
                            }
                            $check = [string]($policy.GetValue('ExtensionSettings') -join "`n") | ConvertFrom-Json
                            foreach ($id in $ids) { if ($check.PSObject.Properties[$id].Value.installation_mode -ne $mode) { throw 'Removal policy verification failed.' } }
                        }
                        $lists = if ($browser -eq 'Firefox') { @('Extensions\Install','Extensions\Locked') } else { @('ExtensionInstallForcelist','ExtensionInstallAllowlist') }
                        foreach ($list in $lists) {
                            $key = $policy.OpenSubKey($list, $true)
                            if (-not $key) { continue }
                            try {
                                foreach ($name in $key.GetValueNames()) {
                                    $value = [string]$key.GetValue($name)
                                    if (($value -split ';',2)[0] -in $ids -or ($browser -eq 'Firefox' -and (Test-FirefoxAdvisor $value))) {
                                        Save-PolicyBackup ($policyPath + '\' + $list + '\' + $name) $value
                                        $key.DeleteValue($name, $false)
                                    }
                                }
                            } finally { $key.Dispose() }
                        }
                        foreach ($id in $ids) { $policy.DeleteSubKeyTree(('ExtensionSettings\' + $id), $false) }
                    } finally { $policy.Dispose() }
                    if ($browser -ne 'Firefox') {
                        foreach ($id in $ids) { $base.DeleteSubKeyTree(($root.Prefix + $prefix + '\' + $branch + '\Extensions\' + $id), $false) }
                    } else {
                        $key = $base.OpenSubKey($root.Prefix + $prefix + '\Mozilla\Firefox\Extensions', $true)
                        if ($key) {
                            try {
                                foreach ($name in $key.GetValueNames()) {
                                    if ($name -in $ids -or (Test-FirefoxAdvisor ([string]$key.GetValue($name)))) { $key.DeleteValue($name, $false) }
                                }
                            } finally { $key.Dispose() }
                        }
                    }
                }
            } catch { Add-Issue ('Browser removal policy ' + $browser + ' / ' + $root.Label + ': ' + $_.Exception.Message) }
            finally { $base.Dispose() }
        }
        Write-Log ('Processed targeted ' + $browser + ' extension removal policies; any failures appear in the summary.')
    }
}
function Update-FirefoxPolicyFiles {
    $ids = @(Get-RemovalIds 'Firefox')
    $bases = @($env:ProgramW6432,$env:ProgramFiles,${env:ProgramFiles(x86)})
    foreach ($profile in $profiles) { $bases += Join-Path $profile.Path 'AppData\Local' }
    foreach ($base in @($bases | Where-Object { $_ } | Select-Object -Unique)) {
        foreach ($relative in @('Mozilla Firefox\distribution\policies.json','Firefox Developer Edition\distribution\policies.json','Firefox Nightly\distribution\policies.json')) {
            $file = Join-Path $base $relative
            if (-not (Test-Path -LiteralPath $file)) { continue }
            try {
                $document = Read-Json $file
                if (-not $document.policies) { continue }
                $originalDocument = $document | ConvertTo-Json -Depth 100 -Compress
                if ($document.policies.ExtensionSettings) {
                    foreach ($property in $document.policies.ExtensionSettings.PSObject.Properties) {
                        if ($property.Name -ne '*' -and (Test-FirefoxAdvisor ($property.Name + ' ' + ($property.Value | ConvertTo-Json -Compress)))) {
                            if ($ids -notcontains $property.Name) { $ids += $property.Name; [void]$firefoxWebAdvisorIds.Add($property.Name) }
                        }
                    }
                }
                $old = $document.policies.ExtensionSettings | ConvertTo-Json -Depth 100 -Compress
                if (-not $document.policies.ExtensionSettings) { $old = '' }
                if ($ids.Count) {
                    $new = Merge-RemovalPolicy $old $ids 'blocked' | ConvertFrom-Json
                    $document.policies | Add-Member NoteProperty ExtensionSettings $new -Force
                }
                foreach ($list in @('Install','Locked')) {
                    if ($document.policies.Extensions -and $document.policies.Extensions.PSObject.Properties[$list]) {
                        $kept = @($document.policies.Extensions.$list | Where-Object { $_ -notin $ids -and -not (Test-FirefoxAdvisor ([string]$_)) })
                        $document.policies.Extensions | Add-Member NoteProperty $list $kept -Force
                    }
                }
                if (($document | ConvertTo-Json -Depth 100 -Compress) -eq $originalDocument) { continue }
                Save-PolicyBackup $file (Get-Content -LiteralPath $file -Raw)
                [IO.File]::WriteAllText($file, ($document | ConvertTo-Json -Depth 100))
                [void](Read-Json $file)
            } catch { Add-Issue ('Firefox policy update ' + $file + ': ' + $_.Exception.Message) }
        }
    }
}
function Remove-BrowserExtensions {
    $processNames = @{Chrome='chrome';Edge='msedge';Firefox='firefox'}
    foreach ($browser in @('Chrome','Edge','Firefox')) {
        $running = @(Get-Process -Name $processNames[$browser] -ErrorAction SilentlyContinue)
        if ($CloseBrowsers -and $running.Count) {
            foreach ($process in $running) { try { Stop-Process -Id $process.Id -Force } catch { Add-Issue ('Cannot close ' + $browser + ': ' + $_.Exception.Message) } }
            [Threading.Thread]::Sleep(1000)
            $running = @(Get-Process -Name $processNames[$browser] -ErrorAction SilentlyContinue)
        }
        $browserTargets = @($extensionTargets | Where-Object { $_.Browser -eq $browser })
        if ($running.Count -and $browserTargets.Count) {
            $remaining.Add($browser + ' extension removal deferred until browser restart; rerun with browsers closed or -CloseBrowsers.')
            continue
        }
        $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($target in $browserTargets) {
            if (-not $target.Path -or -not $visited.Add($target.Path) -or -not (Test-Path -LiteralPath $target.Path)) { continue }
            try {
                if ($target.Path -notmatch '(?i)[\\/]Extensions[\\/][^\\/]+$') { throw 'Extension target is outside an extension directory.' }
                Assert-LocalTree $target.Path
                Remove-Item -LiteralPath $target.Path -Recurse -Force
                Write-Log ('Removed ' + $browser + ' McAfee extension files: ' + $target.Path)
            } catch { Add-Issue ('Extension files ' + $target.Path + ': ' + $_.Exception.Message) }
        }
        if ($browserTargets.Count) { $browserNotes.Add($browser + ': removal policy applied; browser will reconcile stale extension registrations on next launch.') }
    }
}
function Close-TargetBrowsers {
    if (-not $CloseBrowsers) { return }
    foreach ($name in @('chrome','msedge','firefox')) {
        foreach ($process in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            try { Stop-Process -Id $process.Id -Force }
            catch { Add-Issue ('Cannot close browser ' + $name + ': ' + $_.Exception.Message) }
        }
    }
    [Threading.Thread]::Sleep(1000)
}

Write-Log 'Starting ALL McAfee product and browser-extension removal (revision 3).'
Write-Log 'Targeted extension removal policies will be applied. Browser profile databases will not be rewritten.'
try {
    $roots.Add([pscustomobject]@{Hive=[Microsoft.Win32.RegistryHive]::LocalMachine; Prefix=''; Label='HKLM'})
    foreach ($profile in @(Get-CimInstance Win32_UserProfile -OperationTimeoutSec 20 | Where-Object { -not $_.Special -and $_.SID -and $_.LocalPath })) {
        if (-not (Test-Path -LiteralPath $profile.LocalPath -PathType Container)) { continue }
        $profiles.Add([pscustomobject]@{Sid=$profile.SID; Path=$profile.LocalPath})
        $mount = $profile.SID
        $users = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users, $view)
        try { $key = $users.OpenSubKey($mount); $loaded = $null -ne $key; if ($key) { $key.Dispose() } }
        finally { $users.Dispose() }
        if (-not $loaded) {
            $ntuser = Join-Path $profile.LocalPath 'NTUSER.DAT'
            if (-not (Test-Path -LiteralPath $ntuser)) { continue }
            $mount = 'McAfeeExtras_' + [Guid]::NewGuid().ToString('N')
            & "$native\reg.exe" load "HKU\$mount" $ntuser 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { Add-Issue ('Could not load user registry: ' + $profile.LocalPath); continue }
            $mounted.Add($mount)
        }
        $roots.Add([pscustomobject]@{Hive=[Microsoft.Win32.RegistryHive]::Users; Prefix="$mount\"; Label=$profile.LocalPath})
    }
    $relativeFolders = @('McAfee\WebAdvisor','McAfee\SiteAdvisor','McAfee Security Scan','McAfee Security Scan Plus',
        'McAfee\Security Scan','McAfee\Security Scan Plus','McAfee Safe Connect','McAfee\Safe Connect','McAfee\SafeConnect','McAfee\McAfee Safe Connect')
    $bases = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($base in @($env:ProgramW6432,$env:ProgramFiles,${env:ProgramFiles(x86)},$env:ProgramData)) { if ($base) { [void]$bases.Add($base) } }
    [void]$shortcutRoots.Add((Join-Path $env:PUBLIC 'Desktop'))
    [void]$shortcutRoots.Add((Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs'))
    foreach ($profile in $profiles) {
        foreach ($area in @('AppData\Local','AppData\Roaming','AppData\Local\Programs')) { [void]$bases.Add((Join-Path $profile.Path $area)) }
        foreach ($area in @('Desktop','OneDrive\Desktop','AppData\Roaming\Microsoft\Windows\Start Menu\Programs')) { [void]$shortcutRoots.Add((Join-Path $profile.Path $area)) }
        foreach ($drive in @(Get-ChildItem -LiteralPath $profile.Path -Directory -Force | Where-Object { $_.Name -like 'OneDrive - *' })) { [void]$shortcutRoots.Add((Join-Path $drive.FullName 'Desktop')) }
    }
    foreach ($base in $bases) {
        foreach ($relative in $relativeFolders) { $productFolders.Add([pscustomobject]@{Path=(Join-Path $base $relative); Product=(Get-Product $relative)}) }
    }
    Close-TargetBrowsers
    Stop-Extras
    foreach ($entry in @(Get-Entries)) {
        try { Invoke-Uninstall $entry }
        catch { Write-Log ('Uninstaller unavailable/blocked: ' + $entry.Name + ': ' + $_.Exception.Message) }
    }
    try { Invoke-VendorRemovalTool }
    catch { [void]$pendingProducts.Add('OtherMcAfee'); Add-Issue ('Vendor tool: ' + $_.Exception.Message) }
    try { Remove-McAfeePackages }
    catch { Add-Issue ('McAfee Store/provisioning removal: ' + $_.Exception.Message) }
    Stop-Extras
    $safeConnectRuntimePresent = Test-SafeConnectRuntimePresent
    foreach ($task in @(Get-Tasks)) {
        # Safe Connect cleanup belongs to its supported uninstaller (VPN drivers).
        $text = $task.TaskPath + $task.TaskName + ' ' + (($task.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ')
        $product = Get-Product $text
        if ($product -notin @('WebAdvisor','SecurityScan') -or $pendingProducts.Contains($product)) { continue }
        try {
            Stop-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false
            Write-Log ('Removed task: ' + $task.TaskPath + $task.TaskName)
        } catch { Add-Issue ('Task ' + $task.TaskName + ': ' + $_.Exception.Message) }
    }
    foreach ($svc in @(Get-Services)) {
        $product = Get-Product ($svc.DisplayName + ' ' + $svc.PathName)
        if ($product -notin @('WebAdvisor','SecurityScan') -or $pendingProducts.Contains($product)) { continue }
        try {
            $controller = Get-Service -Name $svc.Name
            try { if ($controller.Status -ne 'Stopped') { throw 'Service is still running.' } }
            finally { $controller.Dispose() }
            & "$native\sc.exe" delete $svc.Name 2>&1 | Out-Null
            if ($LASTEXITCODE -notin @(0,1072)) { throw ('sc.exe exit ' + $LASTEXITCODE) }
            Write-Log ('Requested service deletion: ' + $svc.Name)
        } catch { Add-Issue ('Service ' + $svc.Name + ': ' + $_.Exception.Message) }
    }
    foreach ($folder in $productFolders) {
        if ($pendingProducts.Contains($folder.Product) -or -not (Test-Path -LiteralPath $folder.Path)) { continue }
        if ($folder.Product -eq 'SafeConnect' -and (-not $script:SafeConnectUninstallSucceeded -or $safeConnectRuntimePresent)) { continue }
        try { Assert-LocalTree $folder.Path; Remove-Item -LiteralPath $folder.Path -Recurse -Force; Write-Log ('Removed folder: ' + $folder.Path) }
        catch { Add-Issue ('Folder ' + $folder.Path + ': ' + $_.Exception.Message) }
    }
    Update-StartupEntries
    foreach ($folder in $shortcutRoots) {
        try { Update-Shortcuts $folder }
        catch { Add-Issue ('Shortcuts ' + $folder + ': ' + $_.Exception.Message) }
    }
    # Remove EXE uninstall records only when known files and components are gone.
    $services = @(Get-Services); $processes = @(Get-Processes)
    foreach ($entry in @(Get-Entries)) {
        if ($entry.Product -eq 'OtherMcAfee' -and @(Get-McAfeeDrivers).Count) { continue }
        if (-not (Test-StaleExeEntry $entry $services $processes)) { continue }
        $base = Get-Base $entry.Root
        try { $base.DeleteSubKeyTree($entry.Path, $false); Write-Log ('Removed stale EXE uninstall entry: ' + $entry.Name) }
        finally { $base.Dispose() }
    }
    # Shared roots must not be deleted beneath an installed antivirus/VPN driver.
    $nativeEntries = @(Get-Entries)
    $nativeServices = @(Get-Services)
    $nativeProcesses = @(Get-Processes)
    $nativeDrivers = @(Get-McAfeeDrivers)
    $nativePackages = @(Get-RemainingPackages)
    $script:NativeCleanupAllowed = Test-CanCleanSharedData $nativeEntries.Count $nativeServices.Count $nativeProcesses.Count $nativeDrivers.Count $nativePackages.Count $pendingProducts.Count
    $sharedFolders = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($base in $bases) {
        foreach ($name in @('McAfee','McAfee, LLC','McAfee, LLC.')) { [void]$sharedFolders.Add((Join-Path $base $name)) }
    }
    if ($script:NativeCleanupAllowed) {
        foreach ($task in @(Get-Tasks)) {
            try { Unregister-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Confirm:$false }
            catch { Add-Issue ('Remaining McAfee task ' + $task.TaskName + ': ' + $_.Exception.Message) }
        }
        Update-StartupEntries
        foreach ($folder in $sharedFolders) {
            if (-not (Test-Path -LiteralPath $folder)) { continue }
            try {
                Assert-LocalTree $folder
                Remove-Item -LiteralPath $folder -Recurse -Force
                Write-Log ('Removed McAfee data/container folder: ' + $folder)
            } catch { Add-Issue ('Shared McAfee folder ' + $folder + ': ' + $_.Exception.Message) }
        }
    } else {
        Write-Log 'Shared McAfee data/vendor keys preserved because installed, pending, or runtime components remain. A restart/vendor uninstaller may be needed.'
        # Empty containers have no configuration to protect and can be pruned
        # without recursively touching any installed product's files.
        foreach ($folder in $sharedFolders) {
            if (-not (Test-Path -LiteralPath $folder)) { continue }
            try {
                if (@(Get-ChildItem -LiteralPath $folder -Force).Count -eq 0) {
                    Assert-LocalTree $folder
                    [IO.Directory]::Delete($folder, $false)
                    Write-Log ('Removed empty McAfee container: ' + $folder)
                }
            } catch { Add-Issue ('Empty container ' + $folder + ': ' + $_.Exception.Message) }
        }
    }
    Update-VendorRegistryRoots
    foreach ($driver in $nativeDrivers) { $remaining.Add('McAfee driver: ' + $driver.Name + ' (restart or supported vendor removal may be required)') }
    foreach ($entry in @(Get-Entries)) { $remaining.Add('Installed application: ' + $entry.Name + ' [' + $entry.Root.Label + ']') }
    foreach ($svc in @(Get-Services)) { $remaining.Add('Service: ' + $svc.Name + ' (pending deletion can require restart)') }
    foreach ($proc in @(Get-Processes)) { $remaining.Add('Process: ' + $proc.Name) }
    foreach ($task in @(Get-Tasks)) { $remaining.Add('Task: ' + $task.TaskPath + $task.TaskName) }
    foreach ($folder in $productFolders) { if (Test-Path -LiteralPath $folder.Path) { $remaining.Add('Folder: ' + $folder.Path) } }
    foreach ($folder in $sharedFolders) { if (Test-Path -LiteralPath $folder) { $remaining.Add('McAfee shared/data folder: ' + $folder) } }
    Update-VendorRegistryRoots -Verify
    if (Get-Command Get-AppxPackage -ErrorAction SilentlyContinue) {
        foreach ($package in @(Get-AppxPackage -AllUsers | Where-Object { Test-McAfeePackage $_.Name })) { $remaining.Add('Store package: ' + $package.Name) }
    }
    if (Get-Command Get-AppxProvisionedPackage -ErrorAction SilentlyContinue) {
        foreach ($package in @(Get-AppxProvisionedPackage -Online | Where-Object { Test-McAfeePackage $_.DisplayName })) { $remaining.Add('Provisioned package: ' + $package.DisplayName) }
    }
    Update-StartupEntries -Verify
    foreach ($folder in $shortcutRoots) {
        try { Update-Shortcuts $folder -Verify }
        catch { Add-Issue ('Shortcut verification ' + $folder + ': ' + $_.Exception.Message) }
    }
} catch { Add-Issue ('Removal/check incomplete: ' + $_.Exception.Message) }
finally {
    # Browser checks still run if product cleanup failed earlier.
    try {
        Invoke-BrowserChecks
        Set-BrowserRemovalPolicies
        $previousFirefoxIdCount = $firefoxWebAdvisorIds.Count
        Update-FirefoxPolicyFiles
        if ($firefoxWebAdvisorIds.Count -ne $previousFirefoxIdCount) { Set-BrowserRemovalPolicies }
        # IDs discovered only in external registration/policy are now known;
        # scan again so their profile files can also be removed in this run.
        Check-ChromeProfiles
        Check-EdgeProfiles
        Check-FirefoxProfiles
        Remove-BrowserExtensions
        foreach ($target in $extensionTargets) {
            if ($target.Path -and (Test-Path -LiteralPath $target.Path)) { $remaining.Add($target.Browser + ' McAfee extension files: ' + $target.Path) }
        }
    } catch { Add-Issue ('Browser remediation incomplete: ' + $_.Exception.Message) }
    foreach ($mount in $mounted) {
        try {
            & "$native\reg.exe" unload "HKU\$mount" 2>&1 | Out-Null
            if ($LASTEXITCODE -ne 0) { throw ('reg.exe exit ' + $LASTEXITCODE) }
        } catch { Add-Issue ('Unload user hive ' + $mount + ': ' + $_.Exception.Message) }
    }
}
Write-Log '=== ALL McAfee products and browser-extension removal summary ==='
foreach ($item in $remaining) { Write-Log ('REMAINING: ' + $item) }
foreach ($item in $browserFindings) { Write-Log ('DETECTED BEFORE BROWSER CLEANUP: ' + $item) }
foreach ($item in $browserNotes) { Write-Log ('BROWSER NOTE: ' + $item) }
Write-Log ('Browser policy backups (if changed): ' + $backupFolder)
Write-Log 'A domain/cloud policy can override local extension settings; check chrome://policy, edge://policy, or Firefox about:policies if an extension returns.'
foreach ($item in $issues) { Write-Log ('NOT COMPLETED: ' + $item) }
if ($remaining.Count -or $issues.Count) { Write-Log 'RESULT: INCOMPLETE. Review remaining items and deferred browser work above.'; exit 1 }
Write-Log 'RESULT: Native McAfee removal verified; confirmed extension files removed and targeted browser removal policies configured.'
exit 0
