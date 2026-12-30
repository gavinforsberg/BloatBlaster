#Requires -Version 5.1
# Run directly in Windows PowerShell. All inventory and mutation commands are mocked.
function Invoke-VendorChecks {
    $ErrorActionPreference = 'Stop'
    $vendors = Join-Path (Split-Path $PSScriptRoot -Parent) 'Vendors'
    . (Join-Path $vendors 'VendorCleanup.ps1')
    function Assert-Check($Condition, $Message) {
        if (-not $Condition) { throw "Vendor test failed - $Message" }
        $fixture.Checks++
    }

    $fixture = @{
        Checks = 0
        Apps = @()
        Packages = @()
        Provisioned = @()
        Writes = 0
        ProfileQueries = 0
        ProvisionQueries = 0
        DataDeleted = 0
    }

    # Wrapper calls re-load the common helper. Mock commands below the helper boundary.
    function Get-AppxPackage { $fixture.Packages }
    function Get-AppxProvisionedPackage {
        $fixture.ProvisionQueries++
        if ($fixture.FailQuery) { throw 'Mock inventory failure' }
        $fixture.Provisioned
    }
    function Test-Path {
        param($LiteralPath)
        $LiteralPath -like 'HKLM:\SOFTWARE\Microsoft\*' -or $LiteralPath -like 'C:\MockProfile\*'
    }
    function Get-ChildItem {
        param($LiteralPath)
        if ($LiteralPath -like 'HKLM:\*') { [pscustomobject]@{ PSPath = 'mock registration' } }
    }
    function Get-ItemProperty { $fixture.Apps }
    function Get-Item { [pscustomobject]@{ Attributes = 0; Directory = $null } }
    function Get-CimInstance {
        $fixture.ProfileQueries++
        [pscustomobject]@{ LocalPath = 'C:\MockProfile'; Special = $false }
    }
    function Get-AuthenticodeSignature {
        $cert = New-Object psobject
        $cert | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { 'Dell Inc.' }
        [pscustomobject]@{ Status = $fixture.Signature; SignerCertificate = $cert }
    }
    function Start-Process { $fixture.Writes++; throw 'Unexpected process launch' }
    function Add-Content { $fixture.Writes++; throw 'Unexpected log write' }
    function Remove-AppxPackage { $fixture.Writes++; throw 'Unexpected installed package removal' }
    function Remove-AppxProvisionedPackage {
        $fixture.Writes++
        [pscustomobject]@{ RestartNeeded = $false }
    }
    function Remove-Item { $fixture.DataDeleted++ }

    function New-TestRegistration($Name, $Publisher) {
        [pscustomobject]@{
            DisplayName = $Name
            Publisher = $Publisher
            PSChildName = '{00000000-0000-0000-0000-000000000001}'
            WindowsInstaller = 1
            QuietUninstallString = ''
        }
    }

    $dell = Join-Path $vendors 'Remove-Dell-Bloatware.ps1'
    $hp = Join-Path $vendors 'Remove-HP-Bloatware.ps1'
    $lenovo = Join-Path $vendors 'Remove-Lenovo-Bloatware.ps1'
    $fixture.Apps = @(
        foreach ($name in @('Amazon WorkSpaces', 'Amazon Corretto 17', 'Dropbox', 'McAfee', 'Norton',
                            'Dell Update Driver', 'Lenovo Vantage Extra', 'HP Support Assistant Extra')) {
            New-TestRegistration $name 'Dell Inc.'
        }
        New-TestRegistration 'Dell Command | Update' 'Dell Inc.'
        New-TestRegistration 'Dell Optimizer' 'Dell Inc.'
        New-TestRegistration 'Dell Display Manager' 'Dell Inc.'
        New-TestRegistration 'HP Documentation' 'HP Inc.'
        New-TestRegistration 'HP Wolf Security' 'HP Inc.'
        New-TestRegistration 'Lenovo Vantage' 'Lenovo'
        New-TestRegistration 'Lenovo Utility' 'Lenovo'
    )
    $fixture.Packages = @(
        [pscustomobject]@{ Name = 'AD2F1837.HPSystemEventUtility'; PackageFullName = 'system' }
        [pscustomobject]@{ Name = '5A894077.McAfeeSecurity'; PackageFullName = 'other' }
        [pscustomobject]@{ Name = 'DellInc.DellCommandUpdate'; PackageFullName = 'dcu' }
        [pscustomobject]@{ Name = 'E046963F.LenovoCompanion'; PackageFullName = 'vantage' }
    )
    $fixture.Provisioned = @([pscustomobject]@{ DisplayName = 'DellInc.DellCommandUpdate'; PackageName = 'future' })

    $preview = @(& $dell -PlanOnly)
    Assert-Check ($preview.Count -eq 5) 'Dell only selects known products'
    Assert-Check (($preview[0].PSObject.Properties.Name -join ',') -eq 'Kind,Target,Action') 'preview schema'
    Assert-Check ($preview.Action -contains 'Uninstall registered MSI') 'known MSI'
    Assert-Check (@(& $dell -PlanOnly -KeepDellCommandUpdate -KeepDellOptimizer -KeepDellPeripheralManager).Count -eq 0) 'Dell keep rules'
    Assert-Check (@(& $hp -PlanOnly).Count -eq 2) 'HP does not target entire publisher prefix'
    Assert-Check (@(& $hp -PlanOnly -KeepWolfSecurity -KeepHPDocumentation).Count -eq 0) 'HP keep rules'
    Assert-Check (@(& $lenovo -PlanOnly).Count -eq 3) 'Lenovo only selects known products'
    Assert-Check (@(& $lenovo -PlanOnly -KeepVantage -KeepLenovoUtility).Count -eq 0) 'Lenovo keep rules'
    Assert-Check ($fixture.ProfileQueries -eq 0) 'no profile scan by default'
    $dataPreview = @(& $lenovo -PlanOnly -RemoveUserData -KeepVantage -KeepLenovoUtility)
    Assert-Check ($dataPreview.Count -gt 0 -and -not ($dataPreview.Target -match 'Vantage|Utility')) 'data opt-in respects keep rules'

    $fixture.Packages[2] | Add-Member IsFramework $true
    $protected = @(& $dell -PlanOnly)
    Assert-Check ($protected.Action -match 'protected' -and 'future' -notin $protected.Target) 'protected packages are never deprovisioned'
    $fixture.FailQuery = $true
    $failed = $false
    try { $null = & $dell -PlanOnly } catch { $failed = $_.Exception.Message -match 'Mock inventory failure' }
    Assert-Check $failed 'preview inventory failure propagates'
    $fixture.FailQuery = $false

    $catalog = @{
        Brand = 'Dell'
        Publishers = @('Dell Inc.')
        Apps = @('Dell SupportAssist')
        Packages = @('DellInc.DellSupportAssist')
        Data = @('Dell\SupportAssist')
    }
    $app = New-TestRegistration 'Dell SupportAssist' 'Other'
    Assert-Check ((Get-VendorWin32Action $app $catalog).Operation -eq 'Review') 'reject other publisher'
    $app.Publisher = 'Dell Inc.'
    $app.WindowsInstaller = 0
    Assert-Check ((Get-VendorWin32Action $app $catalog).Operation -eq 'Review') 'GUID alone is not MSI'
    $app.QuietUninstallString = '"{0}\Dell\Mock.exe" /quiet' -f $env:ProgramFiles
    $fixture.Signature = 'NotSigned'
    Assert-Check ((Get-VendorWin32Action $app $catalog).Operation -eq 'Review') 'reject unsigned EXE'
    $fixture.Signature = 'Valid'
    Assert-Check ((Get-VendorWin32Action $app $catalog).Operation -eq 'Uninstall') 'accept signed OEM quiet EXE'
    Assert-Check ($fixture.Writes -eq 0 -and $fixture.DataDeleted -eq 0) 'all previews are read-only'

    # Exercise orchestration directly, replacing both process execution and logging.
    function Write-VendorLog {}
    function Start-VendorUninstall {
        $fixture.Apps = @()
        return $fixture.ExitCode
    }
    $fixture.Packages = @()
    $fixture.Apps = @()
    $fixture.Provisioned = @([pscustomobject]@{ DisplayName = 'DellInc.DellSupportAssist'; PackageName = 'remaining' })
    $before = $fixture.ProvisionQueries
    $code = Invoke-VendorCleanup -Catalog $catalog -LogPath 'mock.log' -RemoveUserData
    Assert-Check ($code -eq 1 -and $fixture.ProvisionQueries -eq $before + 2) 'verify remaining provisioned packages'
    $fixture.Provisioned = @()
    $fixture.Apps = @($app)
    $fixture.ExitCode = 1603
    $code = Invoke-VendorCleanup -Catalog $catalog -LogPath 'mock.log' -RemoveUserData
    Assert-Check ($code -eq 1 -and $fixture.DataDeleted -eq 0) 'failure survives registration removal and preserves data'
    $fixture.Apps = @($app)
    $fixture.ExitCode = 3010
    $code = Invoke-VendorCleanup -Catalog $catalog -LogPath 'mock.log'
    Assert-Check ($code -eq 3010 -and $fixture.DataDeleted -eq 0) 'restart propagated with no data deletion'
    $code = Invoke-VendorCleanup -Catalog $catalog -LogPath 'mock.log' -RemoveUserData
    Assert-Check ($code -eq 0 -and $fixture.DataDeleted -eq 2) 'only opted-in settings folders are removed'
    Write-Host "$($fixture.Checks) vendor cleanup checks passed."
}

if (Get-Module -Name Pester) {
    Describe 'Manufacturer cleanup' {
        It 'honors exact matches, opt-ins, protected packages, signatures, verification and restart codes' {
            Invoke-VendorChecks
        }
    }
} else {
    Invoke-VendorChecks
}
