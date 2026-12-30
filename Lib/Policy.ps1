# Read/Write-RegistryPol and Update-LocalGpoIni are supplied by BloatBlaster.ps1.
# Stage both files next to the originals. Each replacement is atomic. The
# version in gpt.ini is published last, after the policy data is in place.

function Get-BBPolicyFileContent {
    param([string]$Path)
    if ([IO.File]::Exists($Path)) {
        # Use a case-sensitive representation to compare binary data, including empty files.
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path))
    }
}

function Test-BBPolicyIni {
    param([string]$Path)
    if (-not [IO.File]::Exists($Path)) { return $false }
    $general = $false
    $registered = $false
    $version = $false
    foreach ($line in [IO.File]::ReadAllLines($Path)) {
        if ($line -match '^\s*\[([^\]]+)\]\s*$') { $general = $Matches[1] -eq 'General'; continue }
        if (-not $general) { continue }
        if ($line -match '^\s*Version\s*=\s*(\d+)\s*$') {
            $version = [uint32]::TryParse($Matches[1], [ref]([uint32]0))
        }
        if ($line -match '^\s*gPCUserExtensionNames\s*=.*\[\{35378EAC-683F-11D2-A89A-00C04FBBCFA2\}[^\]]*\{D02B1F73-3407-48AE-BA88-E8213C6761F1\}[^\]]*\]') {
            $registered = $true
        }
    }
    return ($version -and $registered)
}

function Assert-BBStagedPolicy {
    param([string]$Path, [object[]]$Entries)
    if (-not [IO.File]::Exists($Path) -or (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).Length -lt 8) {
        throw 'Staged Registry.pol is empty or incomplete.'
    }
    $actual = @(Read-RegistryPol -Path $Path)
    if ($actual.Count -ne $Entries.Count) { throw 'Staged Registry.pol entry count changed.' }
    for ($i = 0; $i -lt $Entries.Count; $i++) {
        $a = $actual[$i]
        $e = $Entries[$i]
        if ($a.Key -cne $e.Key -or $a.Name -cne $e.Name -or $a.Type -ne $e.Type -or
            [Convert]::ToBase64String($a.Data) -cne [Convert]::ToBase64String($e.Data)) {
            throw "Staged Registry.pol entry $i failed verification."
        }
    }
}

function Publish-BBPolicyFile {
    param($File)
    if ((Get-BBPolicyFileContent $File.Path) -cne $File.Original) {
        throw "Policy changed during staging. Retry after closing other editors: $($File.Path)"
    }
    if ($null -ne $File.Original) {
        [IO.File]::Replace($File.Stage, $File.Path, $File.Backup)
    }
    else {
        [IO.File]::Move($File.Stage, $File.Path)
    }
    $File.Committed = $true
}

function Save-BBPolicyPair {
    param(
        [Parameter(Mandatory)][string]$GpoRoot,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries
    )
    $ErrorActionPreference = 'Stop'
    $id = [guid]::NewGuid().ToString('N')
    $files = foreach ($relative in 'User\Registry.pol', 'gpt.ini') {
        $path = Join-Path $GpoRoot $relative
        @{
            Path = $path
            Original = Get-BBPolicyFileContent $path
            Stage = "$path.bb-$id.tmp"
            Backup = "$path.bb-$id.bak"
            Committed = $false
        }
    }
    $pol, $ini = $files
    try {
        if ($null -ne $pol.Original) { $null = Read-RegistryPol -Path $pol.Path }
        Write-RegistryPol -Path $pol.Stage -Entries $Entries
        Assert-BBStagedPolicy -Path $pol.Stage -Entries $Entries
        $pol.Expected = Get-BBPolicyFileContent $pol.Stage
        if ($pol.Original -ceq $pol.Expected -and (Test-BBPolicyIni $ini.Path)) { return }

        Update-LocalGpoIni -Root $GpoRoot -Destination $ini.Stage
        if (-not (Test-BBPolicyIni $ini.Stage)) { throw 'Staged gpt.ini lacks the user policy extension or version.' }
        $ini.Expected = Get-BBPolicyFileContent $ini.Stage
        foreach ($file in $files) { Publish-BBPolicyFile -File $file }
        foreach ($file in $files) {
            if ((Get-BBPolicyFileContent $file.Path) -cne $file.Expected) {
                throw "Failed to verify the published policy file: $($file.Path)"
            }
        }
        Write-Verbose "Original policy files, when present, have suffix .bb-$id.bak"
    }
    catch {
        $failure = $_.Exception.Message
        foreach ($file in $ini, $pol) {
            if (-not $file.Committed) { continue }
            try {
                if ((Get-BBPolicyFileContent $file.Path) -cne $file.Expected) {
                    throw 'The published file has since changed. Manual review required.'
                }
                if ($null -ne $file.Original) {
                    [IO.File]::Replace($file.Backup, $file.Path, [System.Management.Automation.Language.NullString]::Value)
                }
                else { [IO.File]::Delete($file.Path) }
            }
            catch { $failure += " Rollback failed for $($file.Path) (backup $($file.Backup)): $($_.Exception.Message)" }
        }
        throw $failure
    }
    finally {
        foreach ($file in $files) {
            try { [IO.File]::Delete($file.Stage) }
            catch { Write-Warning "Could not remove policy staging file $($file.Stage): $($_.Exception.Message)" }
        }
    }
}
