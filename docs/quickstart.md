# BloatBlaster Quick Start

## Choose a download

Download the [Windows portable app](https://github.com/gavinforsberg/BloatBlaster/releases/download/v3.0.0/BloatBlaster-Windows-x64-Portable.exe) or extract the [source ZIP](https://github.com/gavinforsberg/BloatBlaster/archive/refs/tags/v3.0.0.zip) and open `GUI\BloatBlaster_GUI.cmd`. Both use 64-bit Windows PowerShell 5.1. Administrator access is required for a full scan and setup. Use the intended Windows account where possible because some changes apply to the account running setup.

The portable app is unsigned. Download [SHA256SUMS.txt](https://github.com/gavinforsberg/BloatBlaster/releases/download/v3.0.0/SHA256SUMS.txt) from the same release. In the download folder, run the following in PowerShell.

```powershell
Get-FileHash .\BloatBlaster-Windows-x64-Portable.exe -Algorithm SHA256
```

Compare all 64 characters with the checksum for that filename, ignoring letter case. If they differ, stop and download a fresh copy from the official release. A matching checksum verifies the file against the published copy. It does not establish publisher identity.

## Preview your first PC

1. Back up important files. For a first test, use a spare PC or a disposable Windows VM.
2. Open BloatBlaster and accept the administrator prompt. On **Dashboard**, confirm the computer name, activation, power and restart status. Press **F5** to refresh.
3. Under **Setup steps**, review every selected step. Keep **Create restore point** enabled. The Apps step also upgrades eligible WinGet packages outside the catalog. Disk Cleanup can empty the Recycle Bin.
4. In **Applications** and **Bloatware**, select what to install and clear anything to keep. AppX removal may affect all accounts and future users. Review **Windows tweaks** separately. Individual settings start unchecked. Clearing Start pins affects all accounts and undo cannot reconstruct them. Review automatic encryption under **Security**.
5. For a first run, leave firmware and BIOS unchecked. Supply your own Office files and management agent installers in **Settings** if required.
6. Choose **Scan & Preview** or press **Ctrl+P**. Read the plan in **Activity log**. The preview leaves the existing checkpoint intact. You can close here without applying the plan.

## Run and recover

Choose **Run setup** and review the confirmation. Starting a new run replaces the current checkpoint for this account and PC. If the inventory or choices change after preview, scan again.

Watch **Deployment**. **Stop after step** allows the active operation to finish and preserves completed changes. Never interrupt a firmware update. If an installer times out, verify its status before restarting.

- After a restart, sign in on the same PC with the same account. Reopen the same executable or checkout and select **Resume**.
- If a step fails, correct the issue and select **Retry failed**. Use **Resume** for any remaining pending steps.
- For warnings or interrupted servicing, read the [recovery guide](technician-guide.md#stop-restart-and-continue) before proceeding.

## Review the handoff

Open **Reports**, choose the run and review its HTML report. Look for warnings, unfinished steps and pending restarts. Check activation and encryption before delivery. The default report folder is `C:\Installs\BloatBlaster_Logs\Reports`. Keep the matching JSON file with the HTML file so it appears in history.

## Update BloatBlaster

Finish the current setup first. In **Settings**, choose **Check for Updates**. Confirm the download and wait for verification before exiting. Save the new portable app under a new filename and use it for future setups. If you use a source checkout, follow the [release link](https://github.com/gavinforsberg/BloatBlaster/releases/latest) and verify the checksum manually.

The launcher stores its verified runtime under `%ProgramData%\BloatBlaster-Portable\`. Keep the same version and your installer files available until the run is complete. See the [technician guide](technician-guide.md) for command-line switches and detailed behavior.
