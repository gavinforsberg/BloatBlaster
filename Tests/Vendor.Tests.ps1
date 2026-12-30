#Requires -Version 5.1
# Pester 5 separates discovery and execution. Load the fixture at execution
# time so the same mocked checks also run in Windows PowerShell and Pester 3.
if (Get-Module -Name Pester) {
    Describe 'Manufacturer cleanup' {
        It 'honors exact matches, opt-ins, protected packages, signatures, verification and restart codes' {
            & (Join-Path $PSScriptRoot 'Vendor.Checks.ps1')
        }
    }
} else {
    & (Join-Path $PSScriptRoot 'Vendor.Checks.ps1')
}
