# Windows PowerShell 5.1 loads the same .NET Framework assembly shipped with the app.
param([Parameter(Mandatory)][string]$Package)
$ErrorActionPreference='Stop'
$config=Get-Content "$PSScriptRoot\app.json" -Raw | ConvertFrom-Json
$file=Get-Item -LiteralPath $Package
if ($file.Name -cne $config.asset) { throw 'Incorrect asset' }
[void][Reflection.Assembly]::LoadFile("$PSScriptRoot\$($config.name).Update.exe")
$m=[Updater+Manifest](Get-Content (Join-Path $file.DirectoryName "$($config.name)-update.json") -Raw | ConvertFrom-Json)
[Updater]::Verify($m,$config.version)
$stream=$file.OpenRead()
try { [Updater]::CheckFile($stream,$m) } finally { $stream.Dispose() }
function Assert-Rejected([scriptblock]$Check) {
    try { & $Check } catch { return }
    throw "Accepted invalid update: $Check"
}
$r=[Updater+Release]@{tag_name="v$($config.version)";draft=$false;prerelease=$false}
if ([Updater]::Newer($r)) { throw 'Same version offered' }
$r.tag_name='v0.0.0'
if ([Updater]::Newer($r)) { throw 'Downgrade offered' }
$r.tag_name='v100.0.0'
if (![Updater]::Newer($r)) { throw 'Newer version missed' }
$r.prerelease=$true
Assert-Rejected { [Updater]::Newer($r) }
$r.prerelease=$false
$r.tag_name='v100.0.0/other'
Assert-Rejected { [Updater]::Newer($r) }
Assert-Rejected { [Updater]::Verify($m,'100.0.0') }
$altered=New-Object IO.MemoryStream
$altered.SetLength($m.size)
Assert-Rejected { [Updater]::CheckFile($altered,$m) }
$altered.Dispose()
$m.signature='AAAA'+$m.signature.Substring(4)
Assert-Rejected { [Updater]::Verify($m,$config.version) }
Write-Host "Verified $($config.name) $($config.version) and rejection checks."
