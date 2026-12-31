# Building the BloatBlaster desktop app

Use a trusted checkout on 64-bit Windows with Windows PowerShell 5.1, Pester and the .NET Framework 4.x C# compiler. Run the following from the repository root.

```powershell
.\Tests\Run-Tests.ps1
.\Build\Package-Release.ps1
```

The tests exercise setup against fixtures, load the WPF screens without showing a window, and extract a temporary executable without elevation. The packaging command builds and verifies these release files in `dist\`.

| File | Purpose |
| --- | --- |
| `BloatBlaster-Windows-x64-Portable.exe` | Unsigned launcher with the PowerShell runtime scripts, WPF views, documentation and bundled vendor resources |
| `SHA256SUMS.txt` | SHA-256 digest of that executable |

The [Desktop workflow](../.github/workflows/build.yml) performs the same checks on Windows and keeps the pair as a workflow artifact. It has read-only repository permissions. Publish the executable and checksum from the same build together. Independent compilations can have different hashes.

## Inspect a package

```powershell
.\Tests\Portable.Smoke.ps1 -Executable .\dist\BloatBlaster-Windows-x64-Portable.exe
```

The smoke check extracts into a fresh temporary directory, verifies embedded files against the checkout and checks that extraction refuses an existing destination. For manual inspection, pass `--extract-only <new-folder>` to the executable. This mode skips elevation and does not launch setup.

The unsigned launcher requests elevation and stores its embedded runtime under
`%ProgramData%\BloatBlaster-Portable\3.1.0-<digest>`. It verifies the bundled files on each
launch. Keep using the same executable until any saved run is complete. Supply your own agent
MSIs and Office files through Settings. The build excludes these files, logs and test data.

## Release checklist

1. Update the version in `GUI\Updates.ps1` and `updates/app.json`, download links, documentation and release notes. Run tests and package from the commit to be tagged.
2. Check the desktop views and a read-only preview on a disposable Windows installation. Test real vendor updates only on supported hardware.
3. [Sign the update manifest](../updates/README.md) for the final binary. Attach the executable, checksum file and signed manifest to a draft release tagged `v<version>`. Verify the hashes and review the unsigned-app notice.
4. Publish the stable release. Check the README links and use **Settings → Check for Updates** to verify version discovery.

## Repository layout

```text
BloatBlaster.ps1                  Setup entry point and app catalogs
GUI\BloatBlaster_GUI.cmd          Desktop launcher
GUI\BloatBlaster_GUI.ps1          Main WPF entry point and workflow integration
GUI\Shell.*                       Window layout, navigation and preferences
GUI\Catalog*                      Application and removal catalogs
GUI\Progress*                     Progress and delivery summary
GUI\Inspection.ps1                Read-only device, driver and report queries
GUI\Updates.ps1                   Version and GitHub release checks
Build\                             Portable launcher, build and icon sources
Lib\VendorTools.ps1               Signed vendor tool discovery
GUI\Run-Setup.ps1                 Child process entry point for GUI selections
Lib\Preview.ps1                   Read-only inventory and plan comparison
Lib\RunState.ps1                  Saved progress and work selection
Lib\Workflow.ps1                  Step execution, checkpoints and outcomes
Lib\Policy.ps1                    Local policy validation and backups
Lib\Delivery.ps1                  Device inventory and report generation
Vendors\Remove-*-Bloatware.ps1    Dell, HP and Lenovo catalogs
Vendors\VendorCleanup.ps1         Shared manufacturer cleanup helper
Vendors\Remove_McAfee_ConsumerExtras.ps1
Lib\TweakCatalog.ps1             Native Windows setting definitions
agents\                           Optional local MSI files, supplied separately
Tests\                            Regression and GUI smoke checks
Versions\                         Historical scripts
```
