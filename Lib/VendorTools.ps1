# First existing, validly signed exe from the list
function Find-SignedExe {
    param([string[]]$Candidates, [string]$SignerPattern)
    foreach ($exe in ($Candidates | Where-Object { $_ } | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { continue }
        $sig = Get-AuthenticodeSignature -LiteralPath $exe
        if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate.Subject -match $SignerPattern) { return $exe }
        Write-Warning "  Skipping $exe (signature not valid or not from $SignerPattern)."
    }
    $null
}

# HPImageAssistant.exe. The winget package extracts to C:\SWSetup\HPImageAssistant.
function Find-HPImageAssistant {
    param([string]$Root = 'C:\SWSetup', [string]$SignerPattern = 'HP Inc')
    $candidates = @(Join-Path $Root 'HPImageAssistant\HPImageAssistant.exe')
    if ([IO.Directory]::Exists($Root)) {
        $candidates += @(Get-ChildItem -LiteralPath $Root -Filter 'HPImageAssistant.exe' -Recurse -Depth 2 -File -ErrorAction SilentlyContinue |
                         ForEach-Object { $_.FullName })
    }
    Find-SignedExe -Candidates $candidates -SignerPattern $SignerPattern
}

function Find-DellCommandUpdate {
    param([string]$SignerPattern = 'Dell')
    Find-SignedExe -SignerPattern $SignerPattern -Candidates @(
        (Join-Path $env:ProgramFiles 'Dell\CommandUpdate\dcu-cli.exe'),
        $(if (${env:ProgramFiles(x86)}) { Join-Path ${env:ProgramFiles(x86)} 'Dell\CommandUpdate\dcu-cli.exe' }))
}

function Find-LenovoSystemUpdate {
    param([string]$SignerPattern = 'Lenovo')
    Find-SignedExe -SignerPattern $SignerPattern -Candidates @(
        $(if (${env:ProgramFiles(x86)}) { Join-Path ${env:ProgramFiles(x86)} 'Lenovo\System Update\tvsu.exe' }),
        (Join-Path $env:ProgramFiles 'Lenovo\System Update\tvsu.exe'))
}
