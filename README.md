# BloatBlaster
Automated process to prep computers for customer delivery.

## What it does

- Verifies/repairs WinGet (App Installer)
- Runs Windows Update until current or a reboot is needed
- Removes bloatware (exact AppX package names) and Dropbox promotions
- Optionally turns off Smart App Control
- Installs Chrome, Firefox and Adobe Acrobat Reader, plus any optional apps you pick, then upgrades everything
- Power plan: high performance, no sleep on AC, lid/button actions, Fast Startup off
- Disables Teams, Edge, OneDrive, Webex and Copilot at startup
- Optionally resets taskbar pins and sets the time zone to Central
- Runs Disk Cleanup (never touches Downloads)
- Creates a restore point named 'Initial Setup'
- Installs management agent MSIs from the `agents` folder
- Optionally installs Microsoft 365 with the Office Deployment Tool

A transcript is written to `C:\Installs`.

## Layout

```
BloatBlaster.ps1              The setup script (the only copy). Runs with or without the GUI.
agents\                       Agent MSIs to install (not in the repo; add them on the tech's copy)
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

It asks its questions up front (optional apps, taskbar, time zone, Microsoft 365, Smart App Control),
then runs unattended.

To skip the questions entirely, pass the answers as parameters:

```powershell
.\BloatBlaster.ps1 -Unattended -OptionalAppIds 7zip.7zip, Zoom.Zoom -SetTimeZone -SkipStep DiskCleanup
```

Unattended parameters: `-OptionalAppIds`, `-ResetTaskbar`, `-SetTimeZone`, `-InstallOffice`,
`-DisableSmartAppControl`, and `-SkipStep` (WinGet, WindowsUpdate, Bloatware, Apps, Power, Startup,
DiskCleanup, RestorePoint, Agents). Paths: `-LogFolder`, `-AgentsFolder`, `-OfficeFolder`,
`-OfficeConfigFile`.

## Editing the app lists

Edit `$AppsToRemove`, `$RequiredApps` and `$OptionalSoftware` in `BloatBlaster.ps1`. The GUI reads
them from the script, so there is nothing to change in the GUI.
