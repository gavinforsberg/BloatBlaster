# BloatBlaster 2.5.0

BloatBlaster prepares Windows PCs for delivery. A technician can preview changes, run selected
steps, continue after a restart, and open a report showing what finished and what needs review.
The desktop GUI and PowerShell console use the same setup script.

Use **64-bit Windows PowerShell 5.1** with administrator rights. Sign in as the intended user
when possible. Taskbar policy and some startup and shell settings follow the account running
setup. Keep the entire checkout together and use the same version until the run is finished.

## Start with a preview

1. Double-click `GUI\BloatBlaster_GUI.cmd` or the portable executable and accept the administrator prompt.
2. Check **Dashboard** for hardware, Windows, licensing, power, internet and pending restart status.
   Press **F5** for a fresh reading. **Unknown** means the check was inconclusive. Select the
   copy buttons for the serial number, computer name or specifications. **Check warranty** opens
   the manufacturer's lookup form without submitting the serial number.
3. Choose **Setup steps**, **Applications**, **Bloatware** and **Windows tweaks**. Review optional
   actions in **Driver center** and **Security**. In **Settings**, check the source files,
   agent installers and log folder. Keep **Create restore point** selected for a verified
   checkpoint before changes begin. **Select standard** only enables the standard steps.
4. Click **Scan & Preview**. Review the proposed removals, preserved items, installer names,
   settings and any missing files. Preview leaves the saved run untouched. Windows Update,
   WinGet upgrades, vendor tools and browser cleanup determine some targets during execution.
5. Click **Run setup** and check the confirmation. After a preview the GUI passes its plan hash
   to setup. If the selections or scanned inventory changed, scan again and review the new plan.
   Running directly without a preview builds a fresh plan.
6. Watch **Deployment** for live progress, individual items and expandable details.
   **Activity log** lets you filter warnings and errors, search text and copy visible lines.
   Check the completion summary, delivery report, outstanding work and any restart request
   before handing over the PC. Review the indicators even when the selected steps passed.

**Starting a new setup replaces the saved run for this account on this PC.** Use the recovery
buttons to finish an existing job. Previous reports remain in the reports folder.

## Technician workspace

- **Applications** shows required and optional apps with category icons. Filter or search by
  name or package ID. **Select visible** acts on the filtered list. The background scan queries
  the WinGet community source. Missing or truncated version information may appear as unknown.
  The Apps step also upgrades eligible WinGet packages outside this list.
- **Bloatware** puts detected packages first. Review scope, reason, risk and estimated size.
  The size estimate depends on readable package files and can differ from disk space recovered.
  Keeping Microsoft.Copilot or skipping Bloatware excludes Win11Debloat's DisableCopilot tweak.
  The separate Startup step can still change Copilot policies.
- **Security** shows Defender, firewall, activation, TPM, Secure Boot and encryption readings.
  **Copy diagnostics** includes device identifiers and recent warnings and errors. Inspect
  clipboard contents before sharing them.
- **Deployment** estimates remaining time from completed steps in the last 12 reports, when
  enough history exists. Installed and removed counts reflect verified new WinGet installs
  and AppX removals. Space recovered covers measured cleanup files. An unavailable measurement
  displays as `--`. **Reports** searches delivery files in the current log folder's
  `Reports` subfolder and the last saved report's folder. Keep matching JSON and HTML files together.
- **Settings** offers system, light and dark themes, optional tray minimization and desktop
  notifications. Windows notification settings can suppress alerts. Click the tray icon to restore.
  Window size, sidebar, appearance and notification preferences are stored in
  `%LOCALAPPDATA%\BloatBlaster\window.json`. Setup choices stay separate. **Check GitHub**
  compares the latest stable GitHub release, displays release notes and links to the release.
  It never downloads or runs an installer.
- **Ctrl+1** through **Ctrl+9** switch pages. **Ctrl+B** toggles navigation. **Ctrl+F** searches
  the catalog, activity or reports. **Ctrl+P** previews. **Ctrl+Enter** requests setup confirmation.

## Portable Windows executable

Build from a trusted checkout in Windows PowerShell 5.1 with the .NET Framework 4.x compiler.

```powershell
.\Build\Build-Portable.ps1 -OutputPath ..\BloatBlaster-2.5.0.exe
.\Tests\Portable.Smoke.ps1 -Executable ..\BloatBlaster-2.5.0.exe
```

The unsigned launcher requests elevation and stores its embedded runtime under
`%ProgramData%\BloatBlaster-Portable\2.5.0-<digest>`. It verifies the bundled files on each
launch. Keep using the same executable until any saved run is complete. Supply your own agent
MSIs and Office files through Settings. The build excludes these files, logs and test data.
Use `--extract-only <new-folder>` to inspect the package without starting setup or elevating.

## Stop, restart and continue

BloatBlaster checkpoints each step before and after it runs. **Stop after step** lets the active
operation finish before stopping. Closing the GUI while setup runs offers the same choice and
waits for the setup process to exit. It can take time for an installer or firmware tool to finish.
Stopping preserves completed changes.

| Situation | Next action |
|---|---|
| Setup stopped or was interrupted | Reopen the GUI under the same Windows account on the same PC. Choose **Resume** to continue pending work. Interrupted ordinary steps can run again. |
| Restart required | Check for active installers or update tools. Restart Windows when safe, sign in again, then select **Resume**. Windows Update may need another scan and restart. |
| One or more steps failed | Resolve the cause, then choose **Retry failed steps**. If pending work remains, choose **Resume**. A failed restore point must succeed before later steps can run. |
| Warning or manual review | Read the report and the relevant tool's history. **Retry failed steps** selects only steps marked `Failed`. |
| Update interrupted or timed out | Verify the vendor or DISM process has finished before restarting or continuing. Check update history and BitLocker. Interrupted driver and BIOS steps are marked for review instead of being automatically repeated. |

Resume and retry use the saved settings and paths, ignoring the current checkboxes. The runner
checks the PC, account, detected brand and setup code version. If the setup code changed, start
a new preview and review the remaining steps. Keep the same installers in place. Changes to
agent or Office files and newly detected manufacturer targets may require a fresh plan.

BloatBlaster does not schedule automatic restarts or logon tasks. A vendor tool or installer can
initiate a restart. In particular, **Lenovo System Update may restart the PC within five minutes**
during a BIOS or firmware update.

## PowerShell usage

Open an elevated Windows PowerShell 5.1 prompt in the repository root. To preview a configuration
without applying it, run this example.

```powershell
$choices = @{
    OptionalAppIds = @('7zip.7zip', 'Zoom.Zoom')
    SetTimeZone    = $true
    SkipStep       = @('DiskCleanup', 'Agents')
}
.\BloatBlaster.ps1 -PlanOnly @choices
```

After reviewing the output, use the same choices to start setup. To require an exact match
with the preview, also pass `-PlanHash` with the 64-character `PlanHash` from its `BBRESULT` line.

```powershell
.\BloatBlaster.ps1 -Unattended @choices
```

With no arguments, `.\BloatBlaster.ps1` asks its questions up front and then starts setup.
`-PlanOnly` implies unattended mode. Choose one recovery command as appropriate and omit
setup options. Each uses the latest saved run.

```powershell
.\BloatBlaster.ps1 -Resume
```

```powershell
.\BloatBlaster.ps1 -RetryFailed
```

### Options

| Purpose | Parameters |
|---|---|
| Choose apps | `-OptionalAppIds` accepts WinGet IDs from `$OptionalSoftware`. `-AppsToRemove` replaces the default exact AppX package list. |
| Skip default steps | `-SkipStep` accepts `RestorePoint`, `WinGet`, `WindowsUpdate`, `Bloatware`, `Apps`, `Power`, `Startup`, `DiskCleanup` and `Agents`. |
| Windows Update | `-MaxUpdateCycles` accepts 1 to 10, with a default of 5. |
| Manufacturer | `-Vendor` accepts `Auto`, `Dell`, `HP` or `Lenovo`. Use `-RemoveVendorBloat`, `-InstallVendorTool`, `-InstallDriverUpdates` or `-InstallBiosUpdate` as needed. |
| Optional cleanup | `-RemoveMcAfee`, `-McAfeeCloseBrowsers`, `-RunWin11Debloat`, `-Win11DebloatOptions` |
| Windows settings | `-ResetTaskbar`, `-CleanStartMenu`, `-SetPrivacy`, `-SetTimeZone` (Central), `-DisableSmartAppControl` |
| Office and paths | `-InstallOffice`, `-OfficeFolder`, `-OfficeConfigFile`, `-AgentsFolder`, `-VendorScriptsFolder`, `-LogFolder` |

Turning off Smart App Control can be difficult to reverse. Review the device's security
requirements before enabling that step.

### Results, checkpoints and reports

Read `$LASTEXITCODE` and the final `BBRESULT` line together. The JSON includes `SessionId`,
`Status`, `Message`, `CanResume`, `CanRetry`, `LogPath`, `ReportPath` and `PlanHash`.
A missing completion record means the result is unverified. An invocation can fail before the
runner starts, such as when a parameter fails validation.

| Exit code | Meaning |
|---|---|
| `0` | `Completed` or a successful `Preview` |
| `1` | A setup error or any failed step. This takes precedence if a restart or stop is also pending. |
| `2` | `Stopped` at a step boundary |
| `3` | `Attention` required for warnings, manual review or outstanding work |
| `3010` | `RebootRequired`. Restart when safe, then resume. |

The default log folder is `C:\Installs\BloatBlaster_Logs`. Override it with `-LogFolder`.

- Each setup invocation writes a timestamped transcript. The folder also holds applicable
  manufacturer, McAfee, Win11Debloat, driver and MSI logs. Some tool logs reuse filenames.
- At the end of a pass, `Reports\BloatBlaster_<RunId>.html` and the matching `.json` contain
  the device inventory, technician, step results, timestamps, warnings and log path. Resume
  and retry update the same run's reports. A preview or early failure may have no report.
  Review device identifiers, account names and paths before sharing either file.
- The latest checkpoint is separate from the reports, at
  `%ProgramData%\BloatBlaster-State-<user SID>\latest.json`. This administrator-only file
  holds the saved choices and step state. Keep it local. A new run replaces it.

## Default setup steps and optional Office installation

- **Restore point** runs first. Setup enables System Restore on the Windows drive, creates
  `BloatBlaster before setup` and verifies a new sequence number. It preserves the existing
  storage quota and restores the previous point-creation frequency setting. Back up important
  files separately before removing software or emptying the Recycle Bin.
- **WinGet and Windows Update** verify or repair App Installer and scan for software updates.
  Setup pauses at a requested restart. App installation needs a working WinGet client.
- **Bloatware** targets selected exact package names for existing users and removes provisioning
  for new profiles. Protected and framework packages are excluded. McAfee Store packages now
  belong to the separate opt-in McAfee step. The list still includes Dropbox AppX packages,
  Xbox apps, Copilot and Spotify. Uncheck packages to keep them. This step also handles
  verified Dropbox promotions and OEM Start menu shortcuts, even when the package list is
  empty. Skip `Bloatware` to leave both alone.
- **Apps** installs Chrome, Firefox, Adobe Acrobat Reader and selected optional software when
  missing. The upgrade pass covers **all eligible installed WinGet apps**, including software
  outside the selection.
- **Power and startup** request high performance where available, change AC sleep and display
  timeouts, lid and button actions, and disable Fast Startup. Startup rules cover Teams, Edge,
  OneDrive, Webex and Copilot, including machine-wide entries and selected policies.
- **Disk Cleanup** clears temporary folders, error reports, the Delivery Optimization cache and
  the Recycle Bin. DISM component cleanup can continue in the background after the 20-minute
  wait. Verify completion before restarting.
- **Agents** checks every `.msi` in the selected folder. Inspect the files and publisher details
  in the preview. The script compares file hashes and checks MSI product codes. Use only
  trusted installers. Without `-AgentsFolder` the CLI checks `agents` beside the script, then
  in its parent folder, then `C:\Installs\agents`. Clearing the GUI's agent path skips this step.
- **Microsoft 365** is optional. Supply the Office Deployment Tool's `setup.exe` and XML file.
  Defaults are `C:\Installs\Office 365 Business Premium - Offline` and `General M365 Business.xml`.
  A local `SourcePath` in the XML triggers a download before configuration.

Edit `$AppsToRemove`, `$RequiredApps` and `$OptionalSoftware` in `BloatBlaster.ps1` to change
the lists. The GUI reads them when it loads the script.

## Manufacturer cleanup

`-RemoveVendorBloat` uses the detected Dell, HP or Lenovo catalog in `Vendors`. Each brand
script requires **`VendorCleanup.ps1` from the same version in the same folder**, including
standalone RMM deployments and custom `-VendorScriptsFolder` locations. Deploy both files
together. A standalone inventory example is shown below.

```powershell
.\Vendors\Remove-Dell-Bloatware.ps1 -PlanOnly -KeepDellCommandUpdate
```

The catalogs match listed package names and registered desktop applications with expected
publishers. The helper uses registered MSI product codes or supported, signed quiet uninstallers.
Unsupported entries are left for review. It checks what remains after uninstall and preserves
uninstall records, program folders, services and tasks for the product's own uninstaller.
The main workflow preserves user data and passes `-KeepDellCommandUpdate` when installing
Dell's update tool.

Review the manufacturer list before proceeding. HP cleanup can target Wolf Security. Standalone
scripts offer additional keep switches, such as `-KeepWolfSecurity` and `-KeepVantage`. Standalone
`-RemoveUserData` explicitly opts into deleting listed application settings across profiles
after the selected applications are verified absent. The GUI does not request it.

### Drivers, firmware and BIOS

`-InstallVendorTool` adds the matching utility to the Apps step. `-InstallDriverUpdates`
and `-InstallBiosUpdate` also request that utility. Keep Apps enabled unless the utility is
already installed. Drivers and firmware run after Apps. BIOS runs last, after Office.
Use `-UpdateScope Drivers`, `-UpdateScope Firmware` or `-UpdateScope DriversAndFirmware`
(the CLI default) with `-InstallDriverUpdates`. BIOS is a separate opt-in. In the GUI, review
the dedicated confirmation before firmware or BIOS work, including when resuming or retrying.
The optional **Scan for updates** queries the configured Windows Update service for driver
offers and groups titles by likely type. It installs nothing. Availability and installation
in the manufacturer tool depend on its own catalog at run time.
BloatBlaster checks for a signed vendor tool and verified AC power before BIOS or firmware work.
A pending Windows restart can defer BIOS until the next pass.

| Brand | Utility | Behavior and logs |
|---|---|---|
| Dell | Dell Command Update | Uses `dcu-cli.exe` with automatic restart disabled. The BIOS pass requests Dell's BitLocker suspension. See `DellCommandUpdate_Drivers.log` and `DellCommandUpdate_BIOS.log`. |
| HP | HP Image Assistant | Runs separate driver/firmware and BIOS categories. See `HPIA` and `HPIA_BIOS` under the log folder. Some consumer models are unsupported. |
| Lenovo | Lenovo System Update | Temporarily sets the `AdminCommandLine` policy. Firmware that forces a restart requires both firmware and BIOS selections. Check System Update's update history. |

For HP and Lenovo, setup checks BitLocker and, when protection is on, requests suspension for
one restart and verifies it. It tries to restore protection immediately if no update was staged.
After a restart, verify the update and protection status. BIOS passwords need manual handling.
If a tool exceeds the 90-minute wait, setup leaves it running and flags the operation for review.
Do not start another updater until the first one has finished.

## McAfee removal

`-RemoveMcAfee` runs `Vendors\Remove_McAfee_ConsumerExtras.ps1` before manufacturer cleanup.
It targets McAfee software, Store packages and extensions in Chrome, Edge and Firefox, and can
change browser policies to prevent WebAdvisor returning. Check `McAfee_Removal.log` for
remaining items. `-McAfeeCloseBrowsers` can discard unsaved browser work. Without that option,
open browsers may defer extension removal.

The consumer WPS suite can require interactive removal. When a verified McAfee uninstaller is
available, setup can open it at the end of a pass without pending restart or update work.
Otherwise use Windows **Settings > Apps > Installed apps**. After completing the uninstall
and restarting Windows, retry a failed McAfee step or run the standalone cleanup script to
check remaining services, tasks and files.

## Taskbar, Start and privacy

`-ResetTaskbar` requests File Explorer, Firefox when its shortcut is available, and Windows
PowerShell at the next sign-in. It writes `%ProgramData%\BloatBlaster\TaskbarLayout.xml`
and verifies the current account's `StartLayoutFile` and `LockedStartLayout` policy values.
Current shortcuts and Taskband data stay in place while Windows applies the policy. Existing
pins can vary by Windows build and policy. The XML includes `PinGeneration` only on builds
recognized by `Test-BBPinGeneration`. If the Default profile's Shell folder exists, the same
layout is written there for new accounts. A previous `LayoutModification.xml` is backed up
once as `LayoutModification.xml.bak`.

`-CleanStartMenu` turns off recent files and the Phone Link companion for all accounts.
`-SetPrivacy` configures the following settings.

| Area | Changes |
|---|---|
| Offers and recommendations | Disable personalized offers, the advertising ID, website access to language preferences, Start tracking, online tips and Settings suggestions. |
| Inking and typing | Restrict implicit text and ink collection and linguistic data collection. |
| Diagnostics | Request required diagnostics only and preserve a stricter existing diagnostics setting. |
| Delivery Optimization | Use HTTP only for update downloads, disabling peer sharing. |

Computer settings use HKLM. Per-user settings apply to the current account and use local
Group Policy for existing and future accounts. Domain policies can override local values.
The script stages and verifies `User\Registry.pol` and `gpt.ini` under
`%SystemRoot%\System32\GroupPolicy` before replacing them. Existing files get adjacent
`.bb-<id>.bak` backups when replaced. It attempts rollback after a publish error and reports
conflicts. These backups cover the policy file pair only.

## Win11Debloat

`-RunWin11Debloat` runs the bundled [Win11Debloat](https://github.com/Raphire/Win11Debloat)
release 2026.07.11 after the startup step. Review the checklist first. Its defaults include
**`ClearStartAllUsers`, which removes all Start pins for existing and new accounts**. Clear
that option to preserve pins. Other defaults cover AI features, telemetry, suggestions,
widgets and ads. The bundled script receives `-NoRestartExplorer`. Sign out and back in to
apply shell changes.

`-Win11DebloatOptions` accepts IDs from `$Win11DebloatCatalog`. Omitting it selects entries
marked `Default = $true`. Passing `@()` selects none. Setup rejects IDs outside the catalog
and warns when a catalog option is missing from the bundled version. Review catalog IDs
and rerun tests when updating the bundle. See `Win11Debloat.log` in the log folder and
the bundle's own backup and settings files.

## Repository layout and tests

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
Vendors\Win11Debloat\             Bundled third-party scripts
agents\                           Optional local MSI files, supplied separately
Tests\                            Regression and GUI smoke checks
Versions\                         Historical scripts
```

Run the test suite in Windows PowerShell 5.1 from the repository root with the Pester
module available. The checks can run without administrator rights.

```powershell
.\Tests\Run-Tests.ps1
```

Use a disposable Windows installation for end-to-end setup testing. Validate vendor-specific
drivers and BIOS behavior on matching hardware before deploying to other PCs.
