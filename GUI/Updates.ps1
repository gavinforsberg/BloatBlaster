#Requires -Version 5.1
# The GUI and portable launcher use the same release number. Loading this file is offline.
function Get-BBVersion {
    '2.5.0'
}

function ConvertTo-BBReleaseVersion {
    param([string]$Tag)
    if ($Tag -notmatch '\Av?([0-9]+(?:\.[0-9]+){1,3})(?:\+[a-zA-Z0-9.-]+)?\z') {
        throw 'Expected a numeric release tag such as v2.5.0.'
    }
    $v = [version]$Matches[1]
    # Treat 2.5, 2.5.0 and 2.5.0.0 as the same version.
    [version]::new($v.Major, $v.Minor, [Math]::Max(0, $v.Build), [Math]::Max(0, $v.Revision))
}

function Get-BBReleaseInfo {
    [CmdletBinding()]
    param([string]$CurrentVersion = (Get-BBVersion))

    $releases = 'https://github.com/gavinforsberg/BloatBlaster/releases'
    $result = [pscustomobject]@{
        Status = 'Error'
        Version = ''
        Message = 'Could not check GitHub for updates. Check your connection and try again.'
        Notes = ''
        Url = $releases
    }
    $request = @{
        Uri = 'https://api.github.com/repos/gavinforsberg/BloatBlaster/releases/latest'
        UserAgent = "BloatBlaster/$(Get-BBVersion)"
        Headers = @{ Accept = 'application/vnd.github+json' }
        UseBasicParsing = $true
        MaximumRedirection = 0
        TimeoutSec = 10
        ErrorAction = 'Stop'
    }
    try {
        $release = Invoke-RestMethod @request
    } catch {
        $response = $_.Exception.PSObject.Properties['Response']
        if ($response -and $response.Value) {
            switch ([int]$response.Value.StatusCode) {
                404 {
                    $result.Status = 'NoRelease'
                    $result.Message = 'No public stable release was found on GitHub.'
                }
                { $_ -in 403,429 } {
                    $result.Message = 'GitHub declined the update check. Try again later.'
                }
            }
        }
        return $result
    }

    try {
        if ($release.draft -or $release.prerelease) {
            $result.Status = 'NoRelease'
            $result.Message = 'No public stable release was found on GitHub.'
            return $result
        }
        $tag = [string]$release.tag_name
        $remote = ConvertTo-BBReleaseVersion $tag
        $local = ConvertTo-BBReleaseVersion $CurrentVersion
        # The body is plain text for display. Never follow URLs supplied in the response.
        $result.Notes = ([string]$release.body).Trim()
        if (!$result.Notes) { $result.Notes = 'No release notes were provided.' }
        $result.Version = $tag -replace '^v',''
        $result.Url = "$releases/tag/$([uri]::EscapeDataString($tag))"
        if ($remote -gt $local) {
            $result.Status = 'Available'
            $result.Message = "BloatBlaster $($result.Version) is available."
        } else {
            $result.Status = 'Current'
            $result.Message = 'You have the latest version of BloatBlaster.'
            if ($local -gt $remote) { $result.Message = 'Your version is newer than the latest public release.' }
        }
    } catch {
        $result.Message = 'Unable to compare versions. Review the release on GitHub.'
    }
    $result
}
