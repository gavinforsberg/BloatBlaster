#Requires -Version 5.1
<#
.SYNOPSIS
    Sign a copy of the local Windows package with a one-use test identity.
.DESCRIPTION
    Run Build\Package-Release.ps1 first. Requires Windows SDK SignTool.
    Creates a short-lived, non-exportable key in the current user's Personal
    store, then deletes it. No root or publisher trust is installed. The copy
    is for local testing only. Never publish it as a release asset.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$source = Get-Item -LiteralPath (Join-Path $dist 'BloatBlaster-Windows-x64-Portable.exe')
$digest = (Get-FileHash -LiteralPath $source.FullName -Algorithm SHA256).Hash
$manifest = [IO.File]::ReadAllText((Join-Path $dist 'SHA256SUMS.txt')).Trim()
if ($manifest -ne "$digest  $($source.Name)") { throw 'Local package checksum mismatch.' }
if ((Get-AuthenticodeSignature -LiteralPath $source.FullName).Status -ne 'NotSigned') {
    throw 'Expected an unsigned BloatBlaster package.'
}

$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
$tool = Get-ChildItem -Path "$kits\*\x64\signtool.exe" -File -ErrorAction SilentlyContinue |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (!$tool) { throw 'Install Windows SDK Signing Tools for Desktop Apps.' }

$out = Join-Path $dist ('signing-test-' + [guid]::NewGuid().ToString('N').Substring(0,8))
[void](New-Item -ItemType Directory -Path $out)
$copy = Join-Path $out 'BloatBlaster-SelfSigned-TEST.exe'
$public = Join-Path $out 'BloatBlaster-TEST.cer'
[IO.File]::Copy($source.FullName, $copy)
$certificate = $null
try {
    $options = @{
        Subject = 'CN=BloatBlaster Local Test Only'
        Type = 'CodeSigningCert'
        CertStoreLocation = 'Cert:\CurrentUser\My'
        Provider = 'Microsoft Software Key Storage Provider'
        KeyExportPolicy = 'NonExportable'
        KeyAlgorithm = 'RSA'
        KeyLength = 3072
        HashAlgorithm = 'SHA256'
        NotAfter = (Get-Date).AddDays(7)
    }
    $certificate = New-SelfSignedCertificate @options
    $thumbprint = $certificate.Thumbprint
    [void](Export-Certificate -Cert $certificate -FilePath $public -Type CERT)
    & $tool.FullName sign /v /s My /sha1 $thumbprint /fd SHA256 /d 'BloatBlaster - Local Test Only' $copy
    if ($LASTEXITCODE -ne 0) { throw "SignTool failed ($LASTEXITCODE)." }
} finally {
    if ($certificate) {
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($certificate.Thumbprint)" -DeleteKey -Force
    }
}

$signature = Get-AuthenticodeSignature -LiteralPath $copy
if ($signature.SignerCertificate.Thumbprint -ne $thumbprint -or $signature.SignatureType -ne 'Authenticode') {
    throw 'The test copy does not contain the expected Authenticode signature.'
}
if ($signature.Status -notin 'NotTrusted','UnknownError') {
    throw "Unexpected Windows status for the self-signed copy: $($signature.Status)"
}
# Windows PowerShell can label an untrusted root as UnknownError. Confirm
# that the only chain issue is the expected lack of publisher trust.
$chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
try {
    $chain.ChainPolicy.RevocationMode = 'NoCheck'
    [void]$chain.ChainPolicy.ApplicationPolicy.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    $trusted = $chain.Build($signature.SignerCertificate)
    if ($trusted -or $chain.ChainStatus.Count -ne 1 -or $chain.ChainStatus[0].Status -ne 'UntrustedRoot') {
        throw "Unexpected certificate chain result: $($chain.ChainStatus.Status)"
    }
} finally { $chain.Dispose() }
if (Test-Path -LiteralPath "Cert:\CurrentUser\My\$thumbprint") { throw 'Temporary identity still present.' }
if ((Get-FileHash -LiteralPath $source.FullName).Hash -ne $digest) { throw 'Original package changed.' }
$hash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $out 'SHA256SUMS.txt'), "$hash  $([IO.Path]::GetFileName($copy))" + [Environment]::NewLine, [Text.Encoding]::ASCII)
[pscustomobject]@{
    TestCopy = $copy
    PublicCertificate = $public
    SHA256 = $hash
    Thumbprint = $thumbprint
    Expires = $signature.SignerCertificate.NotAfter
    WindowsStatus = $signature.Status
    WindowsMessage = $signature.StatusMessage
} | Format-List
