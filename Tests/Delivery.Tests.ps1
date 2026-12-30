# Run with Invoke-Pester .\Tests\Delivery.Tests.ps1 in Windows PowerShell 5.1.
# No setup script, live device queries or administrator token are needed.
Describe 'Delivery reports' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '..\Lib\Delivery.ps1')
        $run = [pscustomobject]@{
            RunId = [guid]::NewGuid().ToString('D')
            Started = '2026-05-10T12:00:00-06:00'
            Updated = '2026-05-10T12:03:05-06:00'
            Status = 'RebootRequired'
            Technician = 'A & B'
            Message = 'Check <network>'
            RebootRequired = $true
            LogPath = 'C:\Logs\setup.log'
            Settings = @{ NeverExport = 'internal-value' }
            UserSid = 'internal-value'
            Device = [pscustomobject]@{
                ComputerName = 'Test <PC>'
                Manufacturer = 'HP'
                SerialNumber = 'TEST-123'
                WarrantyUrl = 'javascript:alert(1)'
                RecoveryPassword = 'internal-value'
                BitLocker = 'Protection on'
                CollectedAt = '2026-05-10T12:03:04-06:00'
            }
            Steps = @([pscustomobject]@{
                Key = 'Apps'
                Name = 'Install apps'
                Status = 'Warning'
                Message = 'Check app <status>'
                Started = '2026-05-10T12:01:00-06:00'
                Finished = '2026-05-10T12:03:00-06:00'
                Details = @('Installed app A', ('Install ' + [char]0x00E9), @{ Debug = 'internal-value' })
                Warnings = @('<script>warning()</script>')
                InternalState = 'internal-value'
            })
        }
    }

    It 'writes one matching HTML and JSON pair and only returns the full HTML path' {
        $folder = Join-Path $TestDrive 'Reports [unit]'
        $files = @(Write-BBDeliveryReport -Run $run -Folder $folder)
        if ($files.Count -ne 1 -or $files[0] -isnot [string] -or ![IO.Path]::IsPathRooted($files[0])) { throw 'Expected one absolute path' }
        $page = [IO.File]::ReadAllText($files[0])
        $json = [IO.File]::ReadAllText([IO.Path]::ChangeExtension($files[0], 'json'))
        $data = ConvertFrom-Json -InputObject $json
        if ($data.RunId -ne $run.RunId -or $data.LogPath -ne $run.LogPath -or $data.Device.SerialNumber -ne 'TEST-123') { throw 'Missing run fields' }
        if ($data.Steps.Count -ne 1 -or $data.Steps[0].Details.Count -ne 2 -or $data.Steps[0].Warnings.Count -ne 1) { throw 'Array shape lost' }
        if ($data.Steps[0].Details[1] -cne $run.Steps[0].Details[1]) { throw 'Unicode text lost' }
        if (($page + $json) -match 'internal-value|javascript:') { throw 'Internal field or unsafe URL present' }
        if ($page -match '<script' -or $page -notmatch '&lt;script&gt;warning' -or $page -notmatch 'Test &lt;PC&gt;' -or $page -notmatch 'A &amp; B') { throw 'HTML escaping failed' }
        if ($page -notmatch 'Restart required' -or $page -notmatch '@media print' -or $page -notmatch 'support.hp.com') { throw 'Expected print, restart and warranty information' }
        $run.Status = 'Completed'
        $run.RebootRequired = $false
        $again = Write-BBDeliveryReport -Run $run -Folder $folder
        if ($again -ne $files[0] -or [IO.Directory]::GetFiles($folder).Count -ne 2) { throw 'Should replace the original pair when resuming' }
        if ([IO.File]::ReadAllText($again) -match 'Restart required') { throw 'Report still shows the prior status' }
    }

    It 'handles missing inventory and an empty step list without linking to an unknown vendor' {
        $sparse = [pscustomobject]@{ RunId = [guid]::NewGuid(); Status = 'Stopped' }
        $result = Write-BBDeliveryReport -Run $sparse -Folder $TestDrive
        $page = [IO.File]::ReadAllText($result)
        if ($page -notmatch 'No setup steps recorded' -or $page -notmatch 'Unknown' -or $page -match 'href=') { throw 'Invalid empty report' }
        $data = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText([IO.Path]::ChangeExtension($result, 'json')))
        if ($data.Steps -isnot [array] -or $data.Steps.Count) { throw 'Expected empty array' }
    }

    It 'rejects an invalid run ID before using it in an output path' {
        $run.RunId = 'invalid-id'
        $rejected = $false
        try { Write-BBDeliveryReport -Run $run -Folder $TestDrive -ErrorAction Stop }
        catch { $rejected = $true }
        if (!$rejected) { throw 'Invalid run ID accepted' }
    }

    It 'reports device data from independent providers when one provider fails' {
        function Get-CimInstance {
            param($ClassName, $Property, $Namespace, $Filter)
            switch ($ClassName) {
                'Win32_ComputerSystem' { [pscustomobject]@{ Manufacturer = 'Dell Inc.'; Model = 'Test'; TotalPhysicalMemory = 16GB } }
                'Win32_BIOS' { [pscustomobject]@{ SerialNumber = 'D12345' } }
                'Win32_Processor' { throw 'Unavailable' }
                'Win32_OperatingSystem' { [pscustomobject]@{ Caption = 'Windows 11 Pro'; Version = '10.0.26100'; BuildNumber = '26100' } }
                'Win32_LogicalDisk' { [pscustomobject]@{ FreeSpace = 40GB; Size = 100GB } }
                'SoftwareLicensingProduct' { [pscustomobject]@{ LicenseStatus = 1 } }
                'BatteryStaticData' {
                    [pscustomobject]@{ InstanceName='PackA'; DesignedCapacity=30000 }
                    [pscustomobject]@{ InstanceName='PackB'; DesignedCapacity=10000 }
                }
                'BatteryFullChargedCapacity' {
                    [pscustomobject]@{ InstanceName='PackB'; FullChargedCapacity=8000 }
                    [pscustomobject]@{ InstanceName='PackA'; FullChargedCapacity=28000 }
                }
                'Win32_Tpm' { [pscustomobject]@{ SpecVersion='2.0, 1, 0'; IsEnabled_InitialValue=$true } }
                'Win32_EncryptableVolume' { [pscustomobject]@{ ProtectionStatus=0; ConversionStatus=1 } }
                default { throw 'Unexpected device query' }
            }
        }
        function Get-ItemProperty { [pscustomobject]@{ DisplayVersion='24H2'; UBR=124 } }
        function Confirm-SecureBootUEFI { $false }
        function Get-BBPendingReboot { 'Yes' }
        $data = Get-BBDeviceInfo
        if ($data.Processor -ne 'Unknown' -or $data.SerialNumber -ne 'D12345' -or $data.Memory -ne '16 GB' -or $data.Storage -notmatch '40 GB free') { throw 'Hardware fallback failed' }
        if ($data.BatteryHealth -ne '90% of design capacity' -or $data.WarrantyUrl -notmatch 'dell.com') { throw 'Capacity or warranty failed' }
        if ($data.TPM -ne '2.0 Enabled' -or $data.SecureBoot -ne 'Disabled' -or $data.BitLocker -ne 'Protection suspended') { throw 'Firmware or encryption status failed' }
        if ($data.PendingReboot -ne 'Yes' -or $data.Activation -ne 'Activated' -or $data.WindowsBuild -ne '26100.124') { throw 'Operating system details failed' }
    }

    It 'distinguishes an unreadable restart indicator from an all-clear' {
        function Test-Path { throw 'Registry access denied' }
        function Get-Item { throw 'Registry access denied' }
        if ((Get-BBPendingReboot) -ne 'Unknown') { throw 'Expected unknown' }
        function Test-Path { $true }
        if ((Get-BBPendingReboot) -ne 'Yes') { throw 'Expected pending reboot' }
    }

    It 'checks registered versions across both machine views and the current user without matching related apps' {
        function Get-ItemProperty {
            param($Path,$Name,$LiteralPath)
            if ($LiteralPath -like '*\Adobe Acrobat\DC\Installer') { return [pscustomobject]@{SCAPackageLevel=$packageLevel} }
            if ($Path -like 'HKCU:*') { return [pscustomobject]@{DisplayName='Mozilla Firefox (x64 en-US)'; DisplayVersion='141.0'} }
            if ($Path -like '*WOW6432Node*') { return [pscustomobject]@{DisplayName='Google Chrome';DisplayVersion='139.1'} }
            [pscustomobject]@{DisplayName='Google Chrome Beta';DisplayVersion='140.0'}
            [pscustomobject]@{DisplayName='Mozilla Firefox ESR (x64 en-US)';DisplayVersion='128.0'}
            [pscustomobject]@{DisplayName='Adobe Acrobat (64-bit)';DisplayVersion='25.10'}
        }
        if ((Get-BBInstalledVersion -Id Google.Chrome -Name 'Google Chrome') -ne '139.1') { throw 'Chrome detection failed' }
        if ((Get-BBInstalledVersion -Id Mozilla.Firefox -Name 'Firefox') -ne '141.0') { throw 'Firefox detection failed' }
        $packageLevel = 1
        if ((Get-BBInstalledVersion -Id Adobe.Acrobat.Reader.64-bit -Name 'Reader') -ne '25.10') { throw 'Unified Reader detection failed' }
        $packageLevel = 2
        if ((Get-BBInstalledVersion -Id Adobe.Acrobat.Reader.64-bit -Name 'Reader') -ne '') { throw 'Acrobat mistaken for Reader' }
        if ((Get-BBInstalledVersion -Id 'Other' -Name 'Acrobat') -ne '') { throw 'Partial name matched' }
    }

    It 'checks installed Office inventory and rejects standalone apps' {
        function Get-ItemProperty {
            param($LiteralPath)
            if ($LiteralPath -like '*\Inventory\Office\16.0') {
                [pscustomobject]@{ OfficeProductReleaseIds = $productsFixture; OfficePackageVersion = '16.0.12345.5678' }
            }
        }
        $productsFixture = 'VisioProRetail,O365BusinessRetail'
        if ((Get-BBOfficeVersion) -ne '16.0.12345.5678') { throw 'Office detection failed' }
        $productsFixture = 'ProjectProRetail,VisioProRetail'
        if ((Get-BBOfficeVersion) -ne '') { throw 'Standalone app mistaken for Office suite' }
    }
}
