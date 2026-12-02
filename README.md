# BloatBlaster
Automated process to prep computers for customer delivery.

## What it does

- Verifies/repairs WinGet (App Installer)
- Runs Windows Update until current or a reboot is needed
- Removes bloatware (exact AppX package names), Dropbox promotions and OEM promo shortcuts in
  the Start menu (Booking.com, Adobe Offers, Child Safety and Learning, Find My HP...; see
  `$StartMenuPromos`)
- Optionally removes McAfee apps, Store packages and McAfee browser extensions (Chrome, Edge, Firefox)
- Detects Dell / HP / Lenovo and optionally runs that brand's cleanup script and installs its
  driver/update tool (Dell Command Update, HP Image Assistant, Lenovo System Update)
- Optionally installs driver and firmware updates with that tool after the apps step, and BIOS
  updates as the very last step (separate options)
- Optionally turns off Smart App Control
- Installs Chrome, Firefox and Adobe Acrobat Reader, plus any optional apps you pick, then upgrades everything
- Power plan: high performance, no sleep on AC, lid/button actions, Fast Startup off
- Disables Teams, Edge, OneDrive, Webex and Copilot at startup
- Optionally runs the bundled Win11Debloat for AI, telemetry, ads and UI tweaks
- Optionally clears the taskbar and pins only File Explorer, Firefox and PowerShell (see below)
- Optionally turns off recent files and "Show mobile device in Start" in the Start menu
  (Settings > Personalization > Start; `Start_TrackDocs` and the Phone Link companion setting)
  for every account, through the local Group Policy's User Configuration (see Privacy settings)
- Optionally turns off privacy and offer settings for every account using policies (see below)
- Optionally sets the time zone to Central
- Disk Cleanup: empties Windows and user temp folders, error reports, the Delivery Optimization
  cache and the Recycle Bin, then runs DISM component cleanup (up to 20 minutes). Never touches
  Downloads or other user files. (It no longer uses `cleanmgr /sagerun`, which can sit at 100%
  until someone moves the mouse.)
- Creates a restore point named 'Initial Setup'
- Installs management agent MSIs from the `agents` folder. Without `-AgentsFolder` it looks for
  `agents` next to the script, then in the folder above it (so `C:\Installs\agents` is found when
  the GitHub download is extracted to `C:\Installs\BloatBlaster-main`), then `C:\Installs\agents`.
- Optionally installs Microsoft 365 with the Office Deployment Tool

All logs (transcript, brand / McAfee / Win11Debloat logs and MSI logs) go to
`C:\Installs\BloatBlaster_Logs`, which is created if missing (`-LogFolder` to change it).

## Layout

```
BloatBlaster.ps1              The setup script (the only copy). Runs with or without the GUI.
agents\                       Agent MSIs to install (not in the repo; add them on the tech's copy)
Vendors\                      Cleanup scripts: Remove-Dell/HP/Lenovo-Bloatware.ps1 and
                              Remove_McAfee_ConsumerExtras.ps1 (each can also be run on its
                              own, e.g. through RMM)
Vendors\Win11Debloat\         Win11Debloat release, bundled unchanged (see below)
GUI\BloatBlaster_GUI.cmd      Double-click to start the GUI
GUI\BloatBlaster_GUI.ps1      The GUI (reads its app lists from ..\BloatBlaster.ps1)
Versions\                     Older versions, including BloatBlaster_CLI_STABLE.ps1 (last field-tested
                              console version, kept as a fallback)
```

Run everything in 64-bit Windows PowerShell 5.1, elevated, as the end user's account where
possible (taskbar pins and startup apps apply to the account running it).

## Run with the GUI

1. Double-click `GUI\BloatBlaster_GUI.cmd` and accept the admin prompt.
2. Pick steps, optional apps and bloatware, and check the Paths tab.
3. Click **Run setup**. Output streams live; each step turns green when done or amber with warnings.

The GUI runs `BloatBlaster.ps1 -Unattended` with your choices, so keep the `GUI` folder next to
`BloatBlaster.ps1`.

## Run without the GUI

In an elevated PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\BloatBlaster.ps1
```

It asks its questions up front (optional apps, taskbar, Start menu, privacy, time zone, Microsoft 365, Smart App Control,
on a Dell/HP/Lenovo PC the brand cleanup and driver tool, McAfee removal when McAfee is
installed, and Win11Debloat with the default tweaks), then runs unattended.

To skip the questions entirely, pass the answers as parameters:

```powershell
.\BloatBlaster.ps1 -Unattended -OptionalAppIds 7zip.7zip, Zoom.Zoom -SetTimeZone -SkipStep DiskCleanup
```

Unattended parameters: `-OptionalAppIds`, `-ResetTaskbar`, `-CleanStartMenu`, `-SetPrivacy`, `-SetTimeZone`, `-InstallOffice`,
`-DisableSmartAppControl`, `-RunWin11Debloat`, `-Win11DebloatOptions`, `-RemoveMcAfee`, `-McAfeeCloseBrowsers`, `-RemoveVendorBloat`, `-InstallVendorTool`, `-InstallDriverUpdates`, `-InstallBiosUpdate`, `-Vendor` (Auto, Dell, HP,
Lenovo; Auto detects the brand), and `-SkipStep` (WinGet, WindowsUpdate, Bloatware, Apps, Power, Startup,
DiskCleanup, RestorePoint, Agents). Paths: `-LogFolder`, `-AgentsFolder`, `-OfficeFolder`,
`-OfficeConfigFile`, `-VendorScriptsFolder`.

## Taskbar pins

`-ResetTaskbar` (GUI: **Set taskbar pins**) clears the taskbar and pins File Explorer, Firefox and
Windows PowerShell, in that order, using a taskbar layout XML
([Microsoft's format](https://learn.microsoft.com/windows/configuration/taskbar/pinned-apps)):

- The XML is written to `C:\ProgramData\BloatBlaster\TaskbarLayout.xml` with
  `PinListPlacement="Replace"`, so Windows' and the OEM's default pins are removed.
- For the account running setup it's applied through the "Start Layout" policy values
  (`HKCU\Software\Policies\Microsoft\Windows\Explorer`: `StartLayoutFile`, `LockedStartLayout`).
  Windows applies the layout at the next sign-in, so the taskbar is empty until the restart at
  the end of setup.
- New user profiles get it from `C:\Users\Default\AppData\Local\Microsoft\Windows\Shell\LayoutModification.xml`
  (an existing OEM file is kept as `LayoutModification.xml.bak`).
- File Explorer and Windows PowerShell are pinned by their app IDs (PowerShell's shortcut name
  differs between Windows builds); Firefox by its Start menu shortcut. Firefox installs in the
  Apps step; if its shortcut isn't found, it's left off with a warning.
- Each pin has `PinGeneration="1"`, so users can unpin an app and it stays unpinned (Windows 11
  23H2/24H2 with the June 2025 update or later). Users can add their own pins.

## Privacy settings

`-SetPrivacy` (GUI: **Privacy settings**) turns these off for **every account**, including accounts
created later, using policies:

| Settings page | Turned off | How |
|---|---|---|
| Privacy & security > Recommendations & offers | Personalized offers | User policy `DisableTailoredExperiencesWithDiagnosticData` |
| | Allow websites to access my language list | `HttpAcceptLanguageOptOut` = 1 (no policy exists) |
| | Improve Start and search results | `Start_TrackProgs` = 0 (no policy exists) |
| | Recommendations and offers in Settings | Computer policy `AllowOnlineTips` = 0, plus the Settings suggestion values |
| | Advertising ID | Computer policy `DisabledByGroupPolicy` = 1 |
| Privacy & security > Inking & typing personalization | Custom inking and typing dictionary | Computer policy `RestrictImplicitInkCollection` / `RestrictImplicitTextCollection` = 1 |
| Privacy & security > Diagnostics & feedback | Send optional diagnostic data | Computer policy `AllowTelemetry` = 1 (required only) |
| | Improve inking and typing | Computer policy `AllowLinguisticDataCollection` = 0 |
| Windows Update > Advanced options > Delivery Optimization | Allow downloads from other devices | Computer policy `DODownloadMode` = 0 (HTTP only) |

- **Computer policies** are written to HKLM. Settings shows these toggles as managed by your
  organization, and users can't turn them back on.
- **Per-user values** (personalized offers, language list, Start and search tracking, Settings
  suggestions) have no computer policy. They go into the local Group Policy's User Configuration
  (`C:\Windows\System32\GroupPolicy\User\Registry.pol`; the user version in `gpt.ini` is bumped).
  Windows applies them to every account at each sign-in and policy refresh, so a user who turns
  one back on gets it turned off again. They're also set right away for the account running setup.
  They show in `gpedit.msc` under User Configuration (non-template values as "Extra Registry Settings").
- Existing local policies are kept. On a domain-joined PC, a domain GPO that sets the same value wins.
- Win11Debloat's default "Disable telemetry" tweak overlaps with some of these; running both is fine.
- Windows Insider builds may hold back updates while optional diagnostic data is off.

## Manufacturer cleanup

The brand is read from the PC (`Win32_ComputerSystem.Manufacturer`). HPE servers are not treated
as HP. The brand cleanup runs right after the main bloatware removal, in its own PowerShell
process, and logs to `C:\Installs\BloatBlaster_Logs\<Brand>_Bloatware_Removal.log`. The driver tool installs with
the other apps, after the cleanup. On Dell, `-KeepDellCommandUpdate` is passed to the cleanup
script whenever Dell Command Update is being installed, so the cleanup doesn't remove it.

Brands, scripts and tools are listed in `$VendorCatalog` in `BloatBlaster.ps1`. The driver tools
are offered only for the detected brand (`-InstallVendorTool`), not in the optional apps list.

### Driver, firmware and BIOS updates

Two options, each also installs the brand's tool (winget skips it if it's already there):

- `-InstallDriverUpdates` (GUI: **Install <brand> driver and firmware updates**) runs right after
  the Apps step.
- `-InstallBiosUpdate` (GUI: **Install <brand> BIOS updates**) runs as the very last step, after
  Microsoft 365, because BIOS updates restart the PC. It's skipped (with a warning) if the PC is on
  battery. BitLocker is suspended until the next restart (it resumes on its own).

Each tool is only run if it's signed by its vendor. The tool is chosen by `Drivers` in `$VendorCatalog`.

| Brand | Tool and location | Drivers + firmware | BIOS |
|---|---|---|---|
| HP | HP Image Assistant, `C:\SWSetup\HPImageAssistant\HPImageAssistant.exe` | `/Operation:Analyze /Category:Drivers,Firmware /Selection:All /Action:Install /Silent /AutoCleanup` | Same with `/Category:BIOS` |
| Dell | Dell Command Update, `Program Files\Dell\CommandUpdate\dcu-cli.exe` | `/applyUpdates -updateType=driver,firmware -silent -reboot=disable` | `-updateType=bios ... -autoSuspendBitLocker=enable` |
| Lenovo | Lenovo System Update, `Program Files (x86)\Lenovo\System Update\tvsu.exe` | `-packagetypes 2,4 -includerebootpackages 3 -noreboot` | `-packagetypes 3,4 -includerebootpackages 1,3,4,5` |

Logs and reports: `C:\Installs\BloatBlaster_Logs\HPIA`, `HPIA_BIOS`, `DellCommandUpdate_Drivers.log`
and `DellCommandUpdate_BIOS.log`. Each tool gets up to 90 minutes, then is left running in the
background.

**HP.** HP Image Assistant is a self-extractor with no Start menu entry. Return codes follow HP's
user guide: 0, 256 (nothing needed) and 257 are fine, 3010 means a restart is needed, 3020 means an
update failed. 4096 means the model isn't supported (it covers HP business PCs, so consumer models
may get this) and is only a warning.

**Dell.** Return codes follow the Dell Command | Update 5.x reference: 0 and 500 (nothing needed)
are fine, 1 means a restart is needed, 5 means an earlier restart is still pending, 3 / 7 (not a
Dell / model not in the catalog) are warnings. For BIOS, `-autoSuspendBitLocker=enable` lets Dell
Command Update suspend BitLocker itself; without it, it skips BIOS updates on BitLocker PCs.

**Lenovo.** System Update 5.07 and later ignores arguments after `/CM` and reads them from the
`AdminCommandLine` policy (`HKLM\SOFTWARE\Policies\Lenovo\System Update\UserSettings\General`). The
script sets it for the run and then puts back whatever was there. Package types: 2 = driver,
3 = BIOS, 4 = firmware. BIOS and most firmware are reboot type 5: System Update always prompts first
and restarts the PC within 5 minutes, and `-noreboot` can't stop it. So the drivers pass only takes
updates that don't force a restart, and firmware that does goes with the BIOS option. Lenovo
doesn't document tvsu.exe exit codes, so only 0 is reported as clean; check System Update >
Update history. If McAfee still needs its manual uninstall, the script doesn't open it before a
Lenovo BIOS restart and says to do it afterwards instead.

Not handled: BIOS passwords. A PC with a BIOS admin password needs the update run by hand.

## McAfee removal

`-RemoveMcAfee` runs `Vendors\Remove_McAfee_ConsumerExtras.ps1` in its own PowerShell process,
after the main bloatware removal and before the brand cleanup (the brand scripts also target
McAfee but can't remove it silently). It logs to `C:\Installs\BloatBlaster_Logs\McAfee_Removal.log`.

- It removes McAfee apps it can uninstall silently, Store packages, and McAfee browser extensions,
  and sets browser policies so WebAdvisor doesn't come back. Anything it can't remove is listed as
  REMAINING and the step is marked with a warning.
- The McAfee suite preinstalled on consumer PCs (WPS, shown as "McAfee" in Installed apps,
  uninstalled by `C:\Program Files\McAfee\wps\<version>\mc-update.exe /uninstall`) has no
  supported silent uninstall. When it's still there, BloatBlaster opens that uninstaller at the
  very end of setup (after checking it is McAfee-signed and under `Program Files\McAfee`). Click
  through it, restart, then run `Vendors\Remove_McAfee_ConsumerExtras.ps1` again to remove the
  leftover services, tasks and folders.
- Extension files can only be removed while the browsers are closed. `-McAfeeCloseBrowsers` closes
  Chrome, Edge and Firefox first (unsaved browser work is lost); without it, extension removal
  finishes after the next browser restart.
- In console mode it only asks when McAfee software is found. The GUI option is always available,
  because it also cleans up leftover McAfee browser extensions.

## Win11Debloat

[Win11Debloat](https://github.com/Raphire/Win11Debloat) (MIT licence) is bundled unchanged in
`Vendors\Win11Debloat` (release 2026.07.11), so every tech runs the same tested version and
nothing is downloaded at setup time. `-RunWin11Debloat` runs it silently in its own PowerShell
process after the startup-apps step, logging to `C:\Installs\BloatBlaster_Logs\Win11Debloat.log`.

- Only the tweaks in `$Win11DebloatCatalog` in `BloatBlaster.ps1` are offered (AI features,
  telemetry, ads and suggestions, widgets, a few UI options). `Default = $true` entries are used
  unless `-Win11DebloatOptions` lists others; the GUI shows them as a checklist on the
  Win11Debloat tab. App removal and Fast Startup are left to BloatBlaster.
- `ClearStartAllUsers` (on by default) removes every pinned Start app for all users and new
  profiles. This is what clears OEM pinned placeholders such as Booking.com or Adobe Offers that
  aren't real shortcuts. Untick it to keep the Start pins.
- Per-user tweaks apply to the account running setup. Win11Debloat restarts Explorer at the end.
- Its registry backups, logs and saved settings land in `Vendors\Win11Debloat` and are ignored
  by git (its own `.gitignore`).
- To update: replace `Vendors\Win11Debloat` with a newer release, then check that each Id in
  `$Win11DebloatCatalog` is still a parameter of `Win11Debloat.ps1`. Unknown Ids are skipped
  with a warning at run time.

## Editing the app lists

Edit `$AppsToRemove`, `$RequiredApps` and `$OptionalSoftware` in `BloatBlaster.ps1`. The GUI reads
them from the script, so there is nothing to change in the GUI.
