# The controller fixture includes the real CLI parameter block and scheduling logic.
# It has no setup implementations. TestDrive holds the simulated state, transcript and reports.
Describe 'Technician workflow' {
    It 'joins preview, setup, restart, resume and retry without calling Windows management tools' {
        $root = Split-Path -Parent $PSScriptRoot
        $entry = Join-Path $root 'BloatBlaster.ps1'
        $source = [IO.File]::ReadAllText($entry)
        $ast = [Management.Automation.Language.Parser]::ParseFile($entry,[ref]$null,[ref]$null)
        $params = $ast.ParamBlock.Extent.Text
        $main = $source.Substring($source.IndexOf('#region ---------- Main ----------'))
        $fixture = Join-Path $TestDrive 'Mock-Controller.ps1'
        $stateFile = Join-Path $TestDrive 'run.json'
        $stub = @'
$script:SetupRoot = '__ROOT__'
. (Join-Path $script:SetupRoot 'Lib\Preview.ps1')
. (Join-Path $script:SetupRoot 'Lib\RunState.ps1')
. (Join-Path $script:SetupRoot 'Lib\Workflow.ps1')
. (Join-Path $script:SetupRoot 'Lib\Delivery.ps1')
$state = Join-Path $PSScriptRoot 'run.json'
$script:CancelPath = Join-Path $PSScriptRoot 'test-stop'
$script:MockBoot = if (Test-Path (Join-Path $PSScriptRoot 'restarted')) { 'after' } else { 'before' }
$MockMarker = Join-Path $PSScriptRoot 'retry'
$RequiredApps = @(@{Name='Sample';Id='Sample.App'})
$OptionalSoftware = @(@{Name='Demo';Id='Demo.App'})
. (Join-Path $script:SetupRoot 'Lib\Tweaks.ps1')
function Write-Section {}
function Set-Failure {param($Message) $script:ExitCode=1; $script:ActiveStep.Message=$Message }
function Test-RunningAsConsoleUser {}
function Assert-SupportedContext {
    if ($PlanOnly -or $Resume -or $RetryFailed) { return }
    if (-not $Unattended -or $LogFolder -ne $PSScriptRoot) { throw 'Only simulated test runs are allowed.' }
}
function Resolve-AgentsFolder { $PSScriptRoot }
function Get-DeviceVendor { [pscustomobject]@{Manufacturer='Demo';Key=$null;Info=$null} }
function Get-BBDeviceInfo { [pscustomobject]@{ComputerName='Demo';BitLocker='Protection on'} }
function Get-BBBootId { $script:MockBoot }
function Get-BBLastRun { [IO.File]::ReadAllText($state) | ConvertFrom-Json }
function Save-BBRun { param($Run)
    Update-BBRunFlags $Run
    [IO.File]::WriteAllText($state,($Run | ConvertTo-Json -Depth 12))
}
function Invoke-BBStepAction { param($Key,$Run,$Device)
    if ($Key -eq 'WindowsUpdate' -and $script:MockBoot -eq 'before') { $script:RebootRequired=$true }
    if ($Key -eq 'Power' -and -not (Test-Path -LiteralPath $MockMarker)) { throw 'Simulated failure' }
    Add-BBDetail "Mock $Key"
}
'@
        $stub = $stub.Replace('__ROOT__', $root.Replace("'","''"))
        $fileBody = ($params,$stub,$main) -join [Environment]::NewLine
        [IO.File]::WriteAllText($fixture,$fileBody)
        function Invoke-Fixture {
            param([hashtable]$Options,[int]$Code)
            $opts = @{SessionId = [guid]::NewGuid().ToString('D');Unattended = $true}
            foreach ($k in $Options.Keys) { $opts[$k]=$Options[$k] }
            $messages = @(& $fixture @opts 6>&1 3>&1 | ForEach-Object { "$_" })
            $actual = $LASTEXITCODE
            $line = @($messages | Where-Object { $_ -like 'BBRESULT *' })
            if ($actual -ne $Code -or $line.Count -ne 1) { throw "Expected $Code, got $actual. $($messages -join ' ')" }
            $result = ConvertFrom-Json -InputObject $line[0].Substring(9)
            if ($result.SessionId -ne $opts.SessionId) { throw 'Wrong session' }
            $result
        }
        $plan = @{ PlanOnly=$true; LogFolder=$TestDrive; OptionalAppIds=@('Demo.App'); AppsToRemove=@()
            SetPrivacy=$true; CleanStartMenu=$true; SkipStep=@('Bloatware','Startup','DiskCleanup','Agents') }
        $preview = Invoke-Fixture $plan 0
        if ($preview.Status -ne 'Preview' -or $preview.PlanHash.Length -ne 64 -or (Test-Path -LiteralPath $stateFile)) { throw 'Unexpected preview writes or digest.' }
        $plan.Remove('PlanOnly')
        $plan.PlanHash = $preview.PlanHash
        $plan.SetPrivacy = $false
        $changed = Invoke-Fixture $plan 1
        if ($changed.Message -notmatch 'changed' -or (Test-Path -LiteralPath $stateFile)) { throw 'Plan mismatch was not blocked.' }
        $plan.SetPrivacy = $true
        $first = Invoke-Fixture $plan 3010
        if ($first.Status -ne 'RebootRequired' -or -not $first.CanResume -or -not (Test-Path $first.ReportPath)) { throw 'Missing restart checkpoint or HTML report' }
        $sameBoot = Invoke-Fixture @{ Resume=$true } 1
        if ($sameBoot.Message -notmatch 'Restart Windows') { throw 'Missing boot guard.' }
        [IO.File]::WriteAllText((Join-Path $TestDrive 'restarted'),'1')
        $continued = Invoke-Fixture @{ Resume=$true } 1
        if ($continued.Status -ne 'Failed' -or -not $continued.CanRetry) { throw 'The simulated failed step was not retryable.' }
        [IO.File]::WriteAllText((Join-Path $TestDrive 'retry'),'1')
        $final = Invoke-Fixture @{ RetryFailed=$true } 0
        if ($final.Status -ne 'Completed' -or $final.ReportPath -ne $first.ReportPath) { throw 'The retry did not complete the same run.' }
        $saved = [IO.File]::ReadAllText($stateFile) | ConvertFrom-Json
        $report = [IO.File]::ReadAllText([IO.Path]::ChangeExtension($final.ReportPath,'json')) | ConvertFrom-Json
        if ($report.Status -ne 'Completed' -or $report.RunId -ne $saved.RunId) { throw 'Wrong delivery report.' }
        foreach ($item in $saved.Steps) {
            $expected = if ($item.Key -in 'WindowsUpdate','Power') { 2 } else { 1 }
            if ($item.Attempts -ne $expected) { throw "Unexpected replay of $($item.Key)." }
        }
    }
}
