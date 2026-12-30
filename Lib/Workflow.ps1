# The GUI and CLI both use these step and checkpoint boundaries.
function Write-BBProgress {
    param(
        [string]$Kind, [string]$Text, [int]$Index, [int]$Total,
        $Step = $script:ActiveStep
    )
    # An explicit session is the GUI's opt-in to the line protocol. Never let a
    # display/serialization failure affect checkpointing or the installer exit code.
    if (-not $script:ProgressSession) { return }
    try {
        $payload = [ordered]@{
            SessionId=$script:ProgressSession; Kind=$Kind; Key=[string]$Step.Key
            Name=[string]$Step.Name; Status=[string]$Step.Status
            Started=[string]$Step.Started; Finished=[string]$Step.Finished
            Text=$Text; Index=$Index; Total=$Total
        }
        Write-Host ('BBPROGRESS ' + (ConvertTo-Json -InputObject $payload -Compress -ErrorAction Stop))
    } catch { }
}

function Add-BBDetail {
    param([string]$Text)
    if ($script:ActiveStep -and $Text) {
        $script:ActiveStep.Details += $Text
        Write-BBProgress Detail $Text
    }
}

function Test-BBPinGeneration {
    param($Version = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop))
    $build = [int]$Version.CurrentBuildNumber
    # KB5060826 on 23H2 and KB5060829 on 24H2.
    $build -gt 26100 -or ($build -eq 26100 -and [int]$Version.UBR -ge 4484) -or
        ($build -eq 22631 -and [int]$Version.UBR -ge 5549)
}

function Get-BBScriptVersion {
    $files = @((Join-Path $script:SetupRoot 'BloatBlaster.ps1'))
    $files += @(Get-ChildItem -LiteralPath (Join-Path $script:SetupRoot 'Lib') -Filter '*.ps1' -File |
        Sort-Object Name | ForEach-Object { $_.FullName })
    $files += @(Get-ChildItem -LiteralPath (Join-Path $script:SetupRoot 'Vendors') -Filter '*.ps1' -File |
        Sort-Object Name | ForEach-Object { $_.FullName })
    Get-BBHash @($files | ForEach-Object { (Get-FileHash -LiteralPath $_ -Algorithm SHA256 -ErrorAction Stop).Hash })
}

function New-BBRun {
    param($Settings,$Steps,$Items)
    $now = [DateTime]::Now.ToString('o')
    $user = [Security.Principal.WindowsIdentity]::GetCurrent()
    [pscustomobject]@{
        Schema=1; RunId=[guid]::NewGuid().ToString('D'); Started=$now; Updated=$now
        Machine=$env:COMPUTERNAME; UserSid=$user.User.Value; Technician=$user.Name
        Version=(Get-BBScriptVersion); BootId=(Get-BBBootId)
        Device=$null; Settings=$Settings; Steps=@($Steps); Items=@($Items)
        Status='Running'; Message='Setup started.'; RebootRequired=$false
        CanResume=$true; CanRetry=$false; ReportPath=''; LogPath=''
        UpdateReview=$false; PendingUpdate=''; ManualMcAfee=$false; CheckProtection=$false
        Metrics=[pscustomobject]@{ InstalledIds=@(); RemovedNames=@(); FreedBytes=$null; StepSeconds=0.0 }
    }
}

function Test-BBStopRequested {
    [IO.File]::Exists($script:CancelPath)
}

function Confirm-BBInventory {
    param([string]$Key, $Run, $Device)
    if ($Key -notin 'VendorBloat','Agents','Office') { return }
    $previous = @($Run.Items | Where-Object { $_.Key -eq $Key })
    $current = @(Get-BBPlanItems $Key $Run.Settings $Device | Sort-Object Action,Target,Identity)
    if ($Key -eq 'VendorBloat') {
        # A previous attempt may already have removed part of the selection.
        foreach ($item in $current) {
            if (-not ($previous | Where-Object { $_.Action -eq $item.Action -and $_.Target -eq $item.Target })) {
                throw "Manufacturer cleanup targets changed ($($item.Target)). Start a new preview."
            }
        }
    } elseif ((Get-BBHash $previous) -ne (Get-BBHash $current)) {
        throw "$Key inventory changed. Start a new preview before installing."
    }
}

function Invoke-BBStepAction {
    param([string]$Key, $Run, $Device)
    $cfg = $Run.Settings
    Confirm-BBInventory -Key $Key -Run $Run -Device $Device
    switch ($Key) {
        'RestorePoint' { New-SetupRestorePoint }
        'WinGet' { [void](Initialize-WinGet) }
        'WindowsUpdate' { Invoke-WindowsUpdate -MaxCycles $cfg.MaxUpdateCycles }
        'Bloatware' {
            $script:PackagePlan = @($Run.Items | Where-Object { $_.Key -eq 'Bloatware' })
            Remove-Bloatware -Apps $cfg.AppsToRemove
        }
        'McAfee' {
            $Run.ManualMcAfee = $false
            Invoke-McAfeeRemoval -Folder $cfg.VendorScriptsFolder -CloseBrowsers:([bool]$cfg.mcafeeClose)
            if ($script:McAfeeWpsUninstaller) { $Run.ManualMcAfee = $true }
        }
        'VendorBloat' {
            Invoke-VendorBloatRemoval -Device $Device -Folder $cfg.VendorScriptsFolder -KeepTool:([bool]$cfg.doVendorTool)
        }
        'SmartAppControl' { Disable-SmartAppControl }
        'Apps' {
            if (-not $script:WinGetPath) {
                # The executable handle is process-local. Resolve it again after a reboot, without repairing twice.
                $package = Get-AppxPackage -Name Microsoft.DesktopAppInstaller -ErrorAction Stop |
                    Sort-Object Version -Descending | Select-Object -First 1
                if ($package -and $package.Status -eq 'Ok') {
                    $exe = Join-Path $package.InstallLocation 'winget.exe'
                    if (Test-Path -LiteralPath $exe -PathType Leaf) {
                        $script:WinGetPath = $exe
                        Invoke-WinGetPreflightCommand -Arguments @('--version')
                        Invoke-WinGetPreflightCommand -Arguments @('show','--id','Microsoft.PowerShell','--exact','--source','winget','--accept-source-agreements','--disable-interactivity')
                    }
                }
            }
            Install-Application -Required $RequiredApps -Optional $cfg.selectedOptional
        }
        'Drivers' {
            if ($Run.UpdateReview) { throw 'An earlier update needs manual review. Check the vendor history first.' }
            $scope = if ($cfg.UpdateScope) { $cfg.UpdateScope } else { 'DriversAndFirmware' }
            Invoke-DriverUpdate -Device $Device -Scope $scope
        }
        'Power' { Set-PowerSetting }
        'Startup' { Disable-StartupApp }
        'Win11Debloat' {
            $tweaks = @($cfg.debloatOptions)
            # Older checkpoints may predate the keep choice taking precedence.
            if ('Bloatware' -in $cfg.SkipStep -or 'Microsoft.Copilot' -notin $cfg.AppsToRemove) {
                $tweaks = @($tweaks | Where-Object { $_ -ne 'DisableCopilot' })
            }
            if ($tweaks.Count) { Invoke-Win11Debloat -Folder $cfg.VendorScriptsFolder -Options $tweaks }
        }
        'StartMenu' { Set-StartMenuCleanup }
        'Privacy' { Set-PrivacySetting }
        'Taskbar' { Set-TaskbarLayout }
        'TimeZone' { Set-CentralTimeZone }
        'DiskCleanup' { Invoke-DiskCleanup }
        'Agents' {
            $script:AgentPlan = @($Run.Items | Where-Object { $_.Key -eq 'Agents' })
            $script:AgentsFolderGiven = $cfg.AgentsFolderGiven
            Install-Agent -Folder $cfg.AgentsFolder
        }
        'Office' { Install-Office -Folder $cfg.OfficeFolder -ConfigFile $cfg.OfficeConfigFile }
        'Bios' {
            if ($Run.UpdateReview) { throw 'A previous firmware or servicing operation requires manual review. Do not start another update.' }
            $pending = Get-BBPendingReboot
            if ($pending -eq 'Unknown') { throw 'Unable to verify pending restart status. Check Windows before retrying BIOS.' }
            if ($pending -eq 'Yes') {
                $script:RebootRequired = $true
                Write-Warning 'Windows has a pending reboot. Restart before attempting BIOS.'
                return
            }
            $script:BiosAttempted = $true
            $firmware = $cfg.doDrivers -and $cfg.UpdateScope -ne 'Drivers'
            Invoke-BiosUpdate -Device $Device -IncludeFirmware:$firmware
        }
        default { throw "Unrecognized step $Key." }
    }
}

function Invoke-BBStep {
    param($Step, $Run, $Device)
    $script:ActiveStep = $Step
    $script:ExitCode = 0
    $script:RebootRequired = $false
    $script:UpdateInFlight = $false
    $script:BiosAttempted = $false
    $Step.Status='Running'
    $Step.Started=[DateTime]::Now.ToString('o')
    $Step.Attempts++
    $Step.Finished=''
    $Step.Message=''
    $Step.Details=@()
    $Step.Warnings=@()
    Save-BBRun $Run
    Write-BBProgress Step -Step $Step
    $stepTimer = [Diagnostics.Stopwatch]::StartNew()
    try {
        # Escalate unexpected cmdlet errors only within this step. Vendor processes still have their own exit codes.
        & {
            $ErrorActionPreference='Stop'
            Invoke-BBStepAction -Key $Step.Key -Run $Run -Device $Device
        } 3>&1 | ForEach-Object {
            if ($_ -is [Management.Automation.WarningRecord]) {
                $Step.Warnings += $_.Message
                Write-BBProgress Warning $_.Message -Step $Step
                Write-Warning $_.Message
            } else { $_ | Out-Host }
        }
    } catch {
        $failure = "$($Step.Name): $($_.Exception.Message)"
        $Step.Warnings += $failure
        Write-BBProgress Warning $failure -Step $Step
        Set-Failure $failure
    }
    if ($script:RebootRequired) { $Run.RebootRequired = $true }
    if ($script:UpdateInFlight) {
        $Step.Status = 'Review'
        $Run.UpdateReview = $true
        $Run.PendingUpdate = $Step.Key
        $Step.Message = 'Tool is still running. Verify completion before restarting or resuming.'
    } elseif ($script:ExitCode -ne 0) {
        $Step.Status='Failed'
    } elseif ($script:RebootRequired -and ($Step.Key -eq 'WindowsUpdate' -or
                ($Step.Key -eq 'Bios' -and -not $script:BiosAttempted))) {
        $Step.Status='RebootPending'
        $Step.Message='Resume after restarting Windows.'
    } elseif ($Step.Warnings.Count) {
        $Step.Status='Warning'
        $Step.Message='Check the warnings for this step.'
    } else {
        $Step.Status='Completed'
        $Step.Message='Finished.'
    }
    if ($Step.Status -eq 'Failed' -and -not $Step.Message) { $Step.Message='Check the setup log.' }
    $Step.Finished=[DateTime]::Now.ToString('o')
    $Run.Metrics.StepSeconds += $stepTimer.Elapsed.TotalSeconds
    $script:ActiveStep=$null
    Save-BBRun $Run
    Write-BBProgress Step $Step.Message -Step $Step
}

function Invoke-BBWorkflow {
    param($Run,$Work,$Device)
    $stopped = $false
    foreach ($step in $Work) {
        if (Test-BBStopRequested) { $stopped = $true; break }
        if ($Run.RebootRequired) { break }
        if ($step.Key -ne 'RestorePoint' -and ($Run.Steps | Where-Object { $_.Key -eq 'RestorePoint' -and $_.Status -eq 'Failed' })) {
            throw 'Retry the failed restore point before resuming setup.'
        }
        if ($step.Key -eq 'Apps' -and ($Run.Steps | Where-Object { $_.Key -eq 'WinGet' -and $_.Status -eq 'Failed' })) { continue }
        if ($step.Key -eq 'Bios' -and ($Run.UpdateReview -or ($Run.Steps | Where-Object { $_.Key -eq 'Drivers' -and $_.Status -eq 'Failed' }))) {
            $step.Status = 'Review'
            $step.Message = 'BIOS was not started. Review the previous update before scheduling a new BIOS pass.'
            Write-BBProgress Step $step.Message -Step $step
            Write-Warning $step.Message
            continue
        }
        Invoke-BBStep -Step $step -Run $Run -Device $Device
        if ($Run.PendingUpdate) { break }
        if (Test-BBStopRequested) { $stopped = $true; break }
        # A requested pre-change checkpoint must exist before changes begin.
        if ($step.Key -eq 'RestorePoint' -and $step.Status -eq 'Failed') { break }
        if ($step.Key -eq 'WinGet' -and $step.Status -eq 'Failed') {
            $apps = $Run.Steps | Where-Object { $_.Key -eq 'Apps' -and $_.Status -eq 'Pending' }
            if ($apps) {
                $apps.Status='Failed'
                $apps.Message='WinGet preflight failed. Retry failed steps.'
                Write-BBProgress Step $apps.Message -Step $apps
            }
        }
    }
    if ($Run.ManualMcAfee -and -not ($stopped -or $Run.RebootRequired -or $Run.PendingUpdate)) {
        $wps = Get-McAfeeWpsUninstaller
        if ($wps) { Start-McAfeeWpsUninstaller -Uninstaller $wps }
    }
    $Run.Status = Get-BBOutcome $Run $stopped
    $Run.Message = switch ($Run.Status) {
        'Completed' { 'All selected steps completed.' }
        'Failed' { 'One or more steps failed. Review the report and retry failed steps.' }
        'RebootRequired' { 'A reboot is required. Restart Windows, then choose Resume.' }
        'Stopped' { 'Stopped at a safe step boundary. Resume to continue pending work.' }
        default { 'Review outstanding steps and warnings in the delivery report.' }
    }
    if ($Run.PendingUpdate) { $Run.Message = 'An update or servicing tool may still be active. Verify completion before restarting or resuming.' }
    if ($Run.ManualMcAfee) { $Run.Message += ' Complete the McAfee uninstall manually and retry the McAfee step.' }
    if ($Run.CanRetry -and $Run.Status -ne 'Failed') { $Run.Message += ' Failed steps need a separate retry.' }
    Save-BBRun $Run
}

function Write-BBResult {
    param([guid]$Id,[string]$Status,[string]$Message,$Run,[string]$Hash)
    $data = [ordered]@{
        SessionId=$Id.ToString('D'); RunId=[string]$Run.RunId; Status=$Status; Message=$Message
        ReportPath=[string]$Run.ReportPath; LogPath=[string]$Run.LogPath
        CanResume=[bool]$Run.CanResume; CanRetry=[bool]$Run.CanRetry; PlanHash=$Hash
    }
    Write-Host ('BBRESULT ' + ($data | ConvertTo-Json -Depth 3 -Compress))
}
