# These tests replace the web cmdlet locally. They never connect to GitHub.
Describe 'Manual BloatBlaster release checks' {
    BeforeEach {
        . (Join-Path $PSScriptRoot '..\GUI\Updates.ps1')
        $releaseStub = [pscustomobject]@{
            tag_name = 'v2.10.0'
            draft = $false
            prerelease = $false
            body = '## Fixes <b>plain text</b> $(Get-Process)'
            html_url = 'file:///C:/untrusted.exe'
        }
        $httpStatus = 200
        function Invoke-RestMethod {
            param($Uri, $UserAgent, $Headers, [switch]$UseBasicParsing, $MaximumRedirection, $TimeoutSec)
            if ($Uri -cne 'https://api.github.com/repos/gavinforsberg/BloatBlaster/releases/latest' -or
                !$UseBasicParsing -or $TimeoutSec -ne 10 -or $MaximumRedirection -ne 0 -or
                $UserAgent -ne "BloatBlaster/$(Get-BBVersion)") { throw 'Unexpected web request.' }
            if (!$httpStatus) { throw 'Offline' }
            if ($httpStatus -ne 200) {
                $failure = [Exception]::new('HTTP failure')
                Add-Member -InputObject $failure -MemberType NoteProperty -Name Response -Value ([pscustomobject]@{StatusCode=$httpStatus})
                throw $failure
            }
            $releaseStub
        }
    }

    It 'compares numerically and exposes plain text and an official release URL only' {
        $info = Get-BBReleaseInfo -CurrentVersion '2.5.0'
        if ($info.Status -ne 'Available' -or $info.Version -ne '2.10.0') { throw $info.Message }
        if ($info.Url -cne 'https://github.com/gavinforsberg/BloatBlaster/releases/tag/v2.10.0') { throw 'Unsafe release URL' }
        if ($info.Notes -cne $releaseStub.body) { throw 'Release notes changed' }
    }

    It 'handles equivalent versions, missing notes and a local version ahead of GitHub' {
        $releaseStub.tag_name = '2.5'
        $releaseStub.body = $null
        foreach ($version in '2.5.0','v2.5.0.0','2.5.1') {
            $info = Get-BBReleaseInfo -CurrentVersion $version
            if ($info.Status -ne 'Current' -or !$info.Notes) { throw $info.Message }
        }
    }

    It 'excludes drafts and preview releases' {
        $releaseStub.prerelease = $true
        if ((Get-BBReleaseInfo).Status -ne 'NoRelease') { throw 'Unexpected preview release' }
        $releaseStub.prerelease = $false
        $releaseStub.draft = $true
        if ((Get-BBReleaseInfo).Status -ne 'NoRelease') { throw 'Unexpected draft release' }
    }

    It 'does not use a malformed release tag as a link' {
        foreach ($tag in 'v2.6.0/../../files','latest','v3.0.0-rc1','') {
            $releaseStub.tag_name = $tag
            $info = Get-BBReleaseInfo
            if ($info.Status -ne 'Error' -or $info.Url -cne 'https://github.com/gavinforsberg/BloatBlaster/releases') {
                throw 'Malformed release tag accepted'
            }
        }
    }

    It 'distinguishes no published release from network and rate limit errors' {
        $httpStatus = 404
        $info = Get-BBReleaseInfo
        if ($info.Status -ne 'NoRelease' -or !$info.Message) { throw 'Expected no public release' }
        foreach ($httpStatus in 0,403,429,500) {
            $info = Get-BBReleaseInfo
            if ($info.Status -ne 'Error' -or !$info.Message) { throw "Expected error for HTTP $httpStatus" }
        }
    }
}
