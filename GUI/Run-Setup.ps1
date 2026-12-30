#Requires -Version 5.1
# Static child process entry point. Treat GUI selections as data, never as PowerShell source.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Payload)

try {
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
    $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Payload))
    $request = ConvertFrom-Json -InputObject $json -ErrorAction Stop
    $options = @{}
    foreach ($option in $request.Options.PSObject.Properties) {
        $options[$option.Name] = $option.Value
    }
    $scriptFile = Get-Item -LiteralPath $request.Path -ErrorAction Stop
    if ($scriptFile.Extension -ne '.ps1') { throw 'Choose a PowerShell setup script.' }
    $LASTEXITCODE = 1
    & $scriptFile.FullName @options
    exit $LASTEXITCODE
}
catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
