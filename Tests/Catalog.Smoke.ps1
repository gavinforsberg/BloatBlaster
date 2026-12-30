#Requires -Version 5.1
# Windows PowerShell -STA. Detached WPF elements, synthetic packages and
# version tables only. Never launches WinGet or queries the live inventory.
if ($MyInvocation.InvocationName -eq '.') {
    . (Join-Path (Split-Path -Parent $PSScriptRoot) 'GUI\CatalogInventory.ps1')
    function Get-AppxPackage {
        [pscustomobject]@{ Name='Microsoft.Copilot'; PackageFullName='Copilot_1'; InstallLocation='Fixture' }
        [pscustomobject]@{ Name='Microsoft.Copilot'; PackageFullName='Copilot_1'; InstallLocation='Fixture' }
        [pscustomobject]@{ Name='Microsoft.Copilot'; PackageFullName='Copilot_bundle'; IsBundle=$true }
        [pscustomobject]@{ Name='Microsoft.XboxApp'; IsFramework=$true }
        [pscustomobject]@{ Name='SpotifyAB.SpotifyMusicPreview' }
    }
    function Get-AppxProvisionedPackage {
        [pscustomobject]@{ DisplayName='Microsoft.Copilot' }
        [pscustomobject]@{ DisplayName='Microsoft.BingNews' }
    }
    function Read-BBPackageBytes { 21MB }
    function Get-BBCatalogVersions {
        param($Ids)
        $entries = @{}
        foreach ($id in $Ids) { $entries[$id] = @{ Present=$false } }
        $entries['Google.Chrome'] = @{ Present=$true; Installed='130'; Available='131' }
        [pscustomobject]@{ Entries=$entries; Complete=$true; Note='Fixture' }
    }
    return
}

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
$root = Split-Path -Parent $PSScriptRoot
$gui = Join-Path $root 'GUI'
. (Join-Path $gui 'Catalog.ps1')
. (Join-Path $gui 'CatalogInventory.ps1')
function Assert-Catalog([bool]$Condition, [string]$Reason) { if (-not $Condition) { throw $Reason } }
function Update-StepSelection { $script:edits++ }
function Update-Summary { $script:updates++ }
function Invoke-CatalogClick($Button) {
    $method = $Button.GetType().GetMethod('OnClick',[Reflection.BindingFlags]'NonPublic,Instance')
    [void]$method.Invoke($Button,$null)
}
function Measure-Catalog($View, $Width, $Height) {
    $View.Measure([Windows.Size]::new($Width,$Height))
    $View.Arrange([Windows.Rect]::new(0,0,$Width,$Height))
    $View.UpdateLayout()
}

$versions = ConvertFrom-BBVersionTable @'
Name              Id                          Version      Available   Source
-----------------------------------------------------------------------------
Chrome Beta       Google.Chrome.Beta          125.0        126.0       winget
Chrome            Google.Chrome               130.0        131.1       winget
Other             FakeGoogle.Chrome           145.0        146.0       winget
7-Zip             7zip.7zip                   23.2                     winget
'@ -Ids 'Google.Chrome','7zip.7zip' -Installed
Assert-Catalog ($versions['Google.Chrome'].Installed -eq '130.0' -and $versions['Google.Chrome'].Available -eq '131.1') 'WinGet IDs must be exact'
Assert-Catalog (-not $versions['7zip.7zip'].Available) 'WinGet source mistaken for an upgrade'
$available = ConvertFrom-BBVersionTable 'Python 3.14   Python.Python.3.14    3.14.2    winget' -Ids 'Python.Python.3.14'
Assert-Catalog ($available['Python.Python.3.14'] -eq '3.14.2') 'Missing catalog version'

$ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $gui 'BloatBlaster_GUI.ps1'),[ref]$null,[ref]$null)
$types = $ast.Find({ param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.Value.Contains('class CheckItem') }, $true)
if (-not ('BloatBlasterGui.CheckItem' -as [type])) { Add-Type -TypeDefinition $types.Value }
$reader = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Read-BloatBlasterScript' }, $true)
. ([scriptblock]::Create($reader.Extent.Text))
$state = @{ Script=Read-BloatBlasterScript (Join-Path $root 'BloatBlaster.ps1') }
$optItems = @($state.Script.Optional | ForEach-Object {
    New-Object BloatBlasterGui.CheckItem -Property @{ Name=$_.Name; Id=$_.Id; IsChecked=$false }
})
$bloatItems = @($state.Script.Bloatware | ForEach-Object {
    New-Object BloatBlasterGui.CheckItem -Property @{ Name=$_; Id=$_; IsChecked=$true }
})
$window = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText((Join-Path $gui 'Shell.xaml')))
$ui = @{}
foreach ($name in 'StepWinGet','StepApps','StepBloatware') { $ui[$name] = $window.FindName($name); $ui[$name].IsChecked = $false }
$apps = [Windows.Controls.ContentControl]::new()
$bloat = [Windows.Controls.ContentControl]::new()
foreach ($control in $apps,$bloat) {
    $control.Resources.MergedDictionaries.Add($window.Resources)
    $control.HorizontalContentAlignment = 'Stretch'
    $control.VerticalContentAlignment = 'Stretch'
}
try {
    Initialize-BBCatalog -AppsHost $apps -BloatHost $bloat -Root $gui
    $a = $script:BBCatalog.Apps.Controls
    $b = $script:BBCatalog.Bloat.Controls
    Assert-Catalog ($null -eq (Get-BBCatalogSummary).DetectedBloat) 'Unscanned packages counted as absent'
    Assert-Catalog ($a.Rows.Items.Count -eq ($optItems.Count + $state.Script.Required.Count)) 'Catalog is incomplete'
    foreach ($width in 650,1120) {
        foreach ($control in $apps,$bloat) {
            Measure-Catalog $control $width 410
            $view = $control.Content
            foreach ($name in 'Search','Category','Scan','SelectedOnly','SelectAll','Clear','Scroll','Note') {
                $widget = $view.FindName($name)
                $pt = $widget.TranslatePoint([Windows.Point]::new(0,0),$view)
                Assert-Catalog ($widget.ActualWidth -gt 0 -and $widget.ActualHeight -gt 0 -and $pt.X -ge 0 -and $pt.Y -ge 0 -and
                    $pt.X + $widget.ActualWidth -le $width -and $pt.Y + $widget.ActualHeight -le 410) "$name outside viewport $width"
            }
            Assert-Catalog ($view.FindName('Scroll').ViewportHeight -gt 130) 'Insufficient scrollable area'
        }
    }
    $a.Category.SelectedItem = 'Browsers'
    Invoke-CatalogClick $a.SelectAll
    Assert-Catalog ($ui.StepWinGet.IsChecked -and $ui.StepApps.IsChecked) 'Apps dependencies disabled'
    Assert-Catalog (@($optItems | Where-Object IsChecked).Count -eq 2) 'Category changed other options'
    $a.Search.Text = 'Waterfox.'
    Invoke-CatalogClick $a.Clear
    Assert-Catalog (($optItems | Where-Object Id -eq 'DuckDuckGo.DesktopBrowser').IsChecked) 'Clear changed a hidden entry'
    Invoke-CatalogClick $a.SelectedOnly
    Assert-Catalog ($a.Rows.Items.Count -eq 0) 'Selected-only ignored active filters'
    Invoke-CatalogClick $a.Reset
    $a.Search.Text = '*'
    Assert-Catalog ($a.Rows.Items.Count -eq 0) 'Search treated input as a wildcard'
    $a.Search.Clear()

    $script:BBCatalog.InventoryPath = $PSCommandPath
    Start-BBCatalogScan
    Assert-Catalog ((Get-BBCatalogSummary).Scanning -and -not $a.Scan.IsEnabled) 'No background inventory'
    $b.Search.Text = 'copilot'
    Invoke-CatalogClick $b.Clear
    $b.Search.Clear()
    $limit = [DateTime]::UtcNow.AddSeconds(15)
    while ((Get-BBCatalogSummary).Scanning -and [DateTime]::UtcNow -lt $limit) {
        Start-Sleep -Milliseconds 50
        Complete-BBCatalogScan
    }
    $summary = Get-BBCatalogSummary
    Assert-Catalog ($summary.BloatScanned -and $summary.DetectedBloat -eq 3 -and $summary.SelectedRemovals -eq 1) 'Package inventory, keep or protection failed'
    Assert-Catalog ($summary.InstalledApps -eq 1 -and $a.Scan.IsEnabled -and $script:updates -ge 1) 'App inventory did not finish'
    $chrome = $a.Rows.Items | Where-Object Id -eq 'Google.Chrome'
    Assert-Catalog ($chrome.Status -eq '130' -and $chrome.Value -eq '131' -and -not $chrome.Editable) 'Required app versions missing'
    Assert-Catalog ($b.Rows.Items[0].Id -eq 'Microsoft.Copilot' -and -not $b.Rows.Items[0].Item.IsChecked) 'Scan changed a keep or failed to prioritize installed packages'
    Invoke-CatalogClick $b.DetectedOnly
    Assert-Catalog ($b.Rows.Items.Count -eq 3) 'Detection filter failed'
    Measure-Catalog $bloat 650 410
    $presenter = $b.Rows.ItemContainerGenerator.ContainerFromIndex(0)
    $box = [Windows.Media.VisualTreeHelper]::GetChild($presenter,0)
    Invoke-CatalogClick $box
    Assert-Catalog ($ui.StepBloatware.IsChecked -and (Get-BBCatalogSummary).EstimatedBytes -eq 21MB) 'Row click, step or deduplicated size failed'
    Invoke-CatalogClick $box
    Assert-Catalog (-not ($bloatItems | Where-Object Id -eq 'Microsoft.Copilot').IsChecked) 'Keep did not reach setup options'
    Refresh-BBCatalog
    Assert-Catalog (-not $b.Rows.Items[0].Item.IsChecked -and $script:edits -ge 4) 'Refresh overwrote keep or missed summary notification'
}
finally { Stop-BBCatalogScan; $window.Close() }
Write-Output 'Catalog smoke checks passed.'
