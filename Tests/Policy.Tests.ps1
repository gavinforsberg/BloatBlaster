# Run in Windows PowerShell 5.1 with Invoke-Pester .\Tests\Policy.Tests.ps1.
# Only function definitions are imported. Every policy file is in Pester's TestDrive.
Describe 'Local Group Policy paired writes' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '..\Lib\Policy.ps1')
        $source = Join-Path $PSScriptRoot '..\BloatBlaster.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$null)
        $names = 'Read-PolString', 'Assert-PolChar', 'Read-RegistryPol', 'Write-RegistryPol',
                 'Add-GpoExtensionName', 'Update-LocalGpoIni'
        foreach ($definition in $ast.FindAll({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $names
        }, $false)) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        if (-not (Get-Command Update-LocalGpoIni).Parameters.ContainsKey('Destination')) {
            throw 'Tests require the staging-aware Update-LocalGpoIni.'
        }
        $root = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $pol = Join-Path $root 'User\Registry.pol'
        $ini = Join-Path $root 'gpt.ini'
        [void][IO.Directory]::CreateDirectory((Split-Path $pol -Parent))
        $first = [pscustomobject]@{ Key = 'Software\Prior'; Name = 'Other'; Type = 3; Data = [byte[]](0,255,128,3) }
        $second = [pscustomobject]@{ Key = 'Software\Unit'; Name = 'Flag'; Type = 4; Data = [BitConverter]::GetBytes([uint32]1) }
        $priorIni = '[General]', 'Version=7', 'OtherSetting=kept'
    }

    It 'preserves previous data, machine version, and both backup files when publishing' {
        Write-RegistryPol -Path $pol -Entries @($first)
        [IO.File]::WriteAllLines($ini, [string[]]$priorIni)
        $original = Get-BBPolicyFileContent -Path $pol
        Save-BBPolicyPair -GpoRoot $root -Entries @($first, $second)
        $entries = @(Read-RegistryPol -Path $pol)
        if ($entries.Count -ne 2 -or ($entries[0].Data -join ',') -ne '0,255,128,3') { throw 'Prior policy changed.' }
        $lines = [IO.File]::ReadAllLines($ini)
        if ('Version=65543' -notin $lines -or 'OtherSetting=kept' -notin $lines) { throw 'Incorrect gpt.ini contents.' }
        $backup = @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.bak')
        if ($backup.Count -ne 2) { throw 'Missing paired backups.' }
        $oldPol = $backup | Where-Object { $_.Name -like 'Registry.pol.*' }
        if ((Get-BBPolicyFileContent -Path $oldPol.FullName) -cne $original) { throw 'Wrong policy backed up.' }
    }

    It 'creates a pair once and leaves an identical pair untouched' {
        Save-BBPolicyPair -GpoRoot $root -Entries @($second)
        $before = Get-BBPolicyFileContent -Path $ini
        Save-BBPolicyPair -GpoRoot $root -Entries @($second)
        if ((Get-BBPolicyFileContent -Path $ini) -cne $before) { throw 'Unexpected version bump.' }
        if (@(Get-ChildItem -LiteralPath $root -Recurse -File).Count -ne 2) { throw 'Unexpected backups or staging files.' }
    }

    It 'refuses an incomplete staged Registry.pol before replacing either original' {
        Write-RegistryPol -Path $pol -Entries @($first)
        [IO.File]::WriteAllLines($ini, [string[]]$priorIni)
        $oldPol = Get-BBPolicyFileContent -Path $pol
        $oldIni = Get-BBPolicyFileContent -Path $ini
        function Write-RegistryPol {
            param($Path, $Entries)
            [IO.File]::WriteAllBytes($Path, [byte[]](0,1,2))
        }
        $failed = $false
        try { Save-BBPolicyPair -GpoRoot $root -Entries @($second) }
        catch { $failed = $_.Exception.Message -match 'incomplete' }
        if (-not $failed -or (Get-BBPolicyFileContent -Path $pol) -cne $oldPol -or
            (Get-BBPolicyFileContent -Path $ini) -cne $oldIni) { throw 'Invalid staging was published.' }
    }

    It 'restores the original policy when the second replacement fails' {
        Write-RegistryPol -Path $pol -Entries @($first)
        [IO.File]::WriteAllLines($ini, [string[]]$priorIni)
        $oldPol = Get-BBPolicyFileContent -Path $pol
        $oldIni = Get-BBPolicyFileContent -Path $ini
        $publish = (Get-Command Publish-BBPolicyFile).ScriptBlock
        function Publish-BBPolicyFile {
            param($File)
            if ($File.Path -eq $iniPath) { throw 'Injected second write failure' }
            & $publish -File $File
        }
        $iniPath = $ini
        $failed = $false
        try { Save-BBPolicyPair -GpoRoot $root -Entries @($first, $second) }
        catch { $failed = $_.Exception.Message -eq 'Injected second write failure' }
        if (-not $failed -or (Get-BBPolicyFileContent -Path $pol) -cne $oldPol -or
            (Get-BBPolicyFileContent -Path $ini) -cne $oldIni) { throw 'Original policy pair was not restored.' }
        if (@(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.tmp').Count) { throw 'Staging file left behind.' }
    }

    It 'removes a newly installed policy when the initial gpt.ini publish fails' {
        $publish = (Get-Command Publish-BBPolicyFile).ScriptBlock
        function Publish-BBPolicyFile {
            param($File)
            if ($File.Path -like '*\gpt.ini') { throw 'Injected first install failure' }
            & $publish -File $File
        }
        $failed = $false
        try { Save-BBPolicyPair -GpoRoot $root -Entries @($second) }
        catch { $failed = $_.Exception.Message -eq 'Injected first install failure' }
        if (-not $failed -or [IO.File]::Exists($pol) -or [IO.File]::Exists($ini)) { throw 'Partial pair left behind.' }
    }
}
