#Requires -Version 5.1
# Shared by Remove-{Dell,HP,Lenovo}-Bloatware.ps1. Dot-sourcing defines functions only.
# The OEM's uninstaller owns its files, services, shortcuts, tasks and registrations.
# Never run user-context uninstall commands in this elevated process.

function Get-VendorMachineEntries {
    foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
        if (-not (Test-Path -LiteralPath $root -ErrorAction Stop)) { continue }
        foreach ($key in (Get-ChildItem -LiteralPath $root -ErrorAction Stop)) {
            Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction Stop
        }
    }
}

function Assert-VendorLocalPath {
    param([string]$Path)
    if ($Path -notmatch '^[a-z]:\\' -or $Path.Length -le 3) { throw "Expected a local path: $Path" }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Skipped reparse point: $($item.FullName)"
        }
        if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
    }
}

function New-VendorAction {
    param([string]$Kind, [string]$Target, [string]$Action, [string]$Operation, $Details)
    [pscustomobject]@{
        Kind = $Kind
        Target = $Target
        Action = $Action
        Operation = $Operation
        Details = $Details
    }
}

function Get-VendorWin32Action {
    param($Entry, $Catalog)

    $name = $Entry.DisplayName
    if ($name -notin $Catalog.Apps) { return }
    if (([string]$Entry.Publisher).Trim() -notin $Catalog.Publishers) {
        return New-VendorAction Win32 $name 'Manual review - unexpected or missing publisher' Review
    }

    # A GUID in a command or registry key alone does not identify an MSI product.
    if ($Entry.WindowsInstaller -eq 1) {
        $product = [guid]::Empty
        if (-not [guid]::TryParseExact($Entry.PSChildName, 'B', [ref]$product) -or $product -eq [guid]::Empty) {
            return New-VendorAction Win32 $name 'Manual review - invalid MSI product code' Review
        }
        $details = @{
            FilePath = Join-Path $env:SystemRoot 'System32\msiexec.exe'
            Arguments = '/x {0:B} /qn /norestart' -f $product
        }
        return New-VendorAction Win32 $name 'Uninstall registered MSI' Uninstall $details
    }

    # Run only the publisher's registered quiet command. No guessed switches.
    $command = ([string]$Entry.QuietUninstallString).Trim()
    if ($command -notmatch '^(?:"([^"]+\.exe)"|([^\s"]+\.exe))\s+(.+)$') {
        return New-VendorAction Win32 $name 'Manual review - no supported quiet uninstaller' Review
    }
    $exe = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
    $arguments = $Matches[3]
    if ($arguments -notmatch '(?:^|\s)(?:[/-](?:s|quiet|silent|verysilent|qn)|--silent)(?:\s|$)') {
        return New-VendorAction Win32 $name 'Manual review - no explicit silent switch' Review
    }

    try {
        if ($exe -notmatch '^[a-z]:\\') { throw 'Expected an absolute executable path' }
        $exe = [IO.Path]::GetFullPath($exe)
        $allowed = $false
        foreach ($root in @($env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'))) {
            if ($root -and $exe.StartsWith(($root.TrimEnd('\') + '\'), [StringComparison]::OrdinalIgnoreCase)) {
                $allowed = $true
            }
        }
        if (-not $allowed) { throw 'Uninstaller outside Program Files' }
        Assert-VendorLocalPath $exe
        $signature = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
        if ($signature.Status -ne 'Valid' -or
            $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -notin $Catalog.Publishers) {
            throw 'Unverified OEM signature'
        }
    }
    catch {
        return New-VendorAction Win32 $name "Manual review - $($_.Exception.Message)" Review
    }
    New-VendorAction Win32 $name 'Run signed OEM quiet uninstaller' Uninstall @{ FilePath = $exe; Arguments = $arguments }
}

function Get-VendorApplications {
    param($Catalog)

    # Complete both inventories before deciding whether provisioning can be changed.
    $installed = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle, Framework -ErrorAction Stop |
        Where-Object { $_.Name -in $Catalog.Packages })
    $provisioned = @(Get-AppxProvisionedPackage -Online -ErrorAction Stop |
        Where-Object { $_.DisplayName -in $Catalog.Packages })

    foreach ($name in $Catalog.Packages) {
        $packages = @($installed | Where-Object { $_.Name -eq $name })
        if ($packages | Where-Object { $_.NonRemovable -or $_.IsFramework }) {
            New-VendorAction AppX $name 'Manual review - protected or shared package' Review
            continue
        }

        $bundles = @($packages | Where-Object { $_.IsBundle })
        if ($bundles.Count) { $packages = $bundles }
        foreach ($package in ($packages | Sort-Object PackageFullName -Unique)) {
            New-VendorAction AppX $package.PackageFullName 'Remove for all users' RemoveAppx
        }
        foreach ($package in ($provisioned | Where-Object { $_.DisplayName -eq $name })) {
            New-VendorAction ProvisionedAppX $package.PackageName 'Remove provisioning for new users' Deprovision
        }
    }
    foreach ($entry in (Get-VendorMachineEntries)) {
        Get-VendorWin32Action -Entry $entry -Catalog $Catalog
    }
}

function Assert-VendorDataTree {
    param([string]$Path)
    Assert-VendorLocalPath $Path
    foreach ($item in (Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop)) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "Skipped reparse point: $($item.FullName)" }
        if ($item.PSIsContainer) { Assert-VendorDataTree $item.FullName }
    }
}

function Get-VendorCleanupPlan {
    param($Catalog, [switch]$RemoveUserData)
    Get-VendorApplications -Catalog $Catalog
    if (-not $RemoveUserData) { return }

    foreach ($profile in (Get-CimInstance -ClassName Win32_UserProfile -ErrorAction Stop)) {
        if ($profile.Special -or -not $profile.LocalPath) { continue }
        foreach ($area in @('AppData\Local', 'AppData\Roaming')) {
            $base = Join-Path $profile.LocalPath $area
            foreach ($relative in $Catalog.Data) {
                $path = Join-Path $base $relative
                if (Test-Path -LiteralPath $path -PathType Container -ErrorAction Stop) {
                    Assert-VendorDataTree $path
                    New-VendorAction UserData $path 'Delete only after verified application removal' DeleteData
                }
            }
        }
    }
}

function Write-VendorLog {
    param([string]$Message, [string]$LogPath)
    $line = '[{0:yyyy-MM-dd HH:mm:ss}] {1}' -f (Get-Date), $Message
    Write-Host $line
    Add-Content -LiteralPath $LogPath -Value $line -ErrorAction Stop
}

function Start-VendorUninstall {
    param($Command, [int]$TimeoutSeconds)
    $process = Start-Process -FilePath $Command.FilePath -ArgumentList $Command.Arguments -PassThru -WindowStyle Hidden -ErrorAction Stop
    try {
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            throw 'Uninstaller still running. Further cleanup cancelled. Check its status before retrying.'
        }
        return $process.ExitCode
    }
    finally { $process.Dispose() }
}

function Invoke-VendorCleanup {
    param($Catalog, [switch]$RemoveUserData, [string]$LogPath, [int]$TimeoutSeconds)
    $ErrorActionPreference = 'Stop'
    $restart = $false
    $failed = $false
    try {
        $parent = Split-Path -Path $LogPath -Parent
        if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
        Write-VendorLog "Starting $($Catalog.Brand) cleanup of registered machine applications and AppX packages." $LogPath
        $plan = @(Get-VendorCleanupPlan -Catalog $Catalog -RemoveUserData:$RemoveUserData)

        foreach ($item in $plan) {
            if ($item.Operation -eq 'DeleteData') { continue }
            Write-VendorLog "$($item.Action) - $($item.Target)" $LogPath
            switch ($item.Operation) {
                Review { $failed = $true }
                RemoveAppx { Remove-AppxPackage -Package $item.Target -AllUsers -ErrorAction Stop }
                Deprovision {
                    $result = Remove-AppxProvisionedPackage -Online -PackageName $item.Target -ErrorAction Stop
                    if ($result.RestartNeeded) { $restart = $true }
                }
                Uninstall {
                    $code = Start-VendorUninstall -Command $item.Details -TimeoutSeconds $TimeoutSeconds
                    Write-VendorLog "$($item.Target) exit code $code" $LogPath
                    if ($code -eq 3010) { $restart = $true }
                    elseif ($code -ne 0) { $failed = $true }
                }
                default { throw "Unknown cleanup action: $($item.Operation)" }
            }
        }

        # Re-read registrations AND both AppX inventories. Never erase registrations
        # to make a failed or unsupported uninstall look successful.
        foreach ($item in (Get-VendorApplications -Catalog $Catalog)) {
            Write-VendorLog "REMAINING $($item.Kind) - $($item.Target)" $LogPath
            $failed = $true
        }
        if ($failed) {
            Write-VendorLog 'Manual review required. No additional user data cleanup performed.' $LogPath
            return 1
        }
        foreach ($item in ($plan | Where-Object { $_.Operation -eq 'DeleteData' })) {
            if (Test-Path -LiteralPath $item.Target -ErrorAction Stop) {
                Assert-VendorDataTree $item.Target
                Remove-Item -LiteralPath $item.Target -Recurse -Force -ErrorAction Stop
                Write-VendorLog "Removed application settings - $($item.Target)" $LogPath
            }
        }
        Write-VendorLog "$($Catalog.Brand) cleanup verified. Restart required: $restart" $LogPath
        if ($restart) { return 3010 }
        return 0
    }
    catch {
        try { Write-VendorLog "ERROR - $($_.Exception.Message)" $LogPath }
        catch { Write-Host "Could not write cleanup log: $($_.Exception.Message)" }
        return 1
    }
}
