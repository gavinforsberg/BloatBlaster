# Run with PowerShell 7 on Windows. Keep the DPAPI key outside the checkout.
param([ValidateSet('Initialize','Build','Sign')][string]$Action='Build',[string]$Package)
$ErrorActionPreference='Stop'
$cfg=Get-Content "$PSScriptRoot\app.json" -Raw | ConvertFrom-Json
$public="$PSScriptRoot\public.xml"
if ($Action -eq 'Build') {
    $target="$PSScriptRoot\$($cfg.name).Update.exe"
    & "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /optimize+ /target:winexe "/out:$target" /r:System.Windows.Forms.dll,System.Drawing.dll,System.Net.Http.dll,System.Web.Extensions.dll,System.IO.Compression.FileSystem.dll,System.IO.Compression.dll "/resource:$public,key" "/resource:$PSScriptRoot\app.json,config" "$PSScriptRoot\Updater.cs"
    if ($LASTEXITCODE) { throw 'Updater build failed' }
    return
}
$key=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) "DesktopReleaseKeys/$($cfg.name).dpapi"
$scope=[Security.Cryptography.DataProtectionScope]::CurrentUser
$rsa=[Security.Cryptography.RSA]::Create(3072)
try {
    if ($Action -eq 'Initialize') {
        if ((Test-Path $key) -or (Test-Path $public)) { throw 'Refusing to replace an existing key.' }
        [void][IO.Directory]::CreateDirectory((Split-Path $key))
        $protected=[Security.Cryptography.ProtectedData]::Protect($rsa.ExportPkcs8PrivateKey(),$null,$scope)
        $out=[IO.File]::Open($key,'CreateNew')
        try { $out.Write($protected,0,$protected.Length) } finally { $out.Dispose() }
        [IO.File]::WriteAllText($public,$rsa.ToXmlString($false))
        return
    }
    if ($Action -eq 'Sign') {
        $file=Get-Item -LiteralPath $Package
        if ($file.Name -cne $cfg.asset) { throw 'Wrong release file' }
        $rsa.ImportPkcs8PrivateKey([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($key),$null,$scope),[ref]$null)
        if ($rsa.ToXmlString($false) -cne [IO.File]::ReadAllText($public)) { throw 'Key mismatch' }
        $hash=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        $data=[Text.Encoding]::UTF8.GetBytes("gavinforsberg/$($cfg.repo)|$($cfg.version)|$($file.Name)|$($file.Length)|$hash")
        $signature=$rsa.SignData($data,[Security.Cryptography.HashAlgorithmName]::SHA256,[Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $manifest=@{size=$file.Length; sha256=$hash; signature=[Convert]::ToBase64String($signature)}
        $manifest | ConvertTo-Json | Set-Content (Join-Path $file.DirectoryName "$($cfg.name)-update.json") -Encoding utf8NoBOM
        return
    }
} finally { $rsa.Dispose() }
