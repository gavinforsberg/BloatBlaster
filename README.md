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
- Optionally turns off Smart App Control
- Installs Chrome, Firefox and Adobe Acrobat Reader, plus any optional apps you pick, then upgrades everything
- Power plan: high performance, no sleep on AC, lid/button actions, Fast Startup off
- Disables Teams, Edge, OneDrive, Webex and Copilot at startup
- Optionally runs the bundled Win11Debloat for AI, telemetry, ads and UI tweaks
- Optionally resets taskbar pins and sets the time zone to Central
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

It asks its questions up front (optional apps, taskbar, time zone, Microsoft 365, Smart App Control,
on a Dell/HP/Lenovo PC the brand cleanup and driver tool, McAfee removal when McAfee is
installed, and Win11Debloat with the default tweaks), then runs unattended.

To skip the questions entirely, pass the answers as parameters:

```powershell
.\BloatBlaster.ps1 -Unattended -OptionalAppIds 7zip.7zip, Zoom.Zoom -SetTimeZone -SkipStep DiskCleanup
```

Unattended parameters: `-OptionalAppIds`, `-ResetTaskbar`, `-SetTimeZone`, `-InstallOffice`,
`-DisableSmartAppControl`, `-RunWin11Debloat`, `-Win11DebloatOptions`, `-RemoveMcAfee`, `-McAfeeCloseBrowsers`, `-RemoveVendorBloat`, `-InstallVendorTool`, `-Vendor` (Auto, Dell, HP,
Lenovo; Auto detects the brand), and `-SkipStep` (WinGet, WindowsUpdate, Bloatware, Apps, Power, Startup,
DiskCleanup, RestorePoint, Agents). Paths: `-LogFolder`, `-AgentsFolder`, `-OfficeFolder`,
`-OfficeConfigFile`, `-VendorScriptsFolder`.

## Manufacturer cleanup

The brand is read from the PC (`Win32_ComputerSystem.Manufacturer`). HPE servers are not treated
as HP. The brand cleanup runs right after the main bloatware removal, in its own PowerShell
process, and logs to `C:\Installs\BloatBlaster_Logs\<Brand>_Bloatware_Removal.log`. The driver tool installs with
the other apps, after the cleanup. On Dell, `-KeepDellCommandUpdate` is passed to the cleanup
script whenever Dell Command Update is being installed, so the cleanup doesn't remove it.

Brands, scripts and tools are listed in `$VendorCatalog` in `BloatBlaster.ps1`.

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
