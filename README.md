# BloatBlaster

A Windows setup tool for technicians who prepare PCs for delivery. Preview changes, install applications, remove unwanted software and hand over a setup report.

[![Latest release](https://img.shields.io/github/v/release/gavinforsberg/BloatBlaster)](https://github.com/gavinforsberg/BloatBlaster/releases/latest)
[![Build and tests](https://github.com/gavinforsberg/BloatBlaster/actions/workflows/build.yml/badge.svg)](https://github.com/gavinforsberg/BloatBlaster/actions/workflows/build.yml)
[![License](https://img.shields.io/badge/license-MIT-037c61)](LICENSE)
[![Platforms](https://img.shields.io/badge/platform-Windows%20x64-3167ed)](#install)

## Install

| BloatBlaster 3.1.0 | Download | Installation |
| --- | --- | --- |
| Windows x64 | [Portable app (.exe)](https://github.com/gavinforsberg/BloatBlaster/releases/download/v3.1.0/BloatBlaster-Windows-x64-Portable.exe) | Run the app as administrator and choose **Scan & Preview**. |
| Windows PowerShell 5.1 | [Source code (.zip)](https://github.com/gavinforsberg/BloatBlaster/archive/refs/tags/v3.1.0.zip) | Extract the whole ZIP and open `GUI\BloatBlaster_GUI.cmd`. |

**Windows updates** · Choose **Settings → Check for Updates** in BloatBlaster 3.1.0 or later. Finish saved setups with the version that started them. The app checks GitHub only on request. Confirm the download, then save your work and exit BloatBlaster when prompted. The updater verifies the signed release manifest and the download’s SHA-256 hash before opening a new portable copy. Choose a new filename to save a portable copy for future launches. Older versions need a manual download first.

The executable is unsigned. Windows may warn or block launch. Review the [release notes](https://github.com/gavinforsberg/BloatBlaster/releases/tag/v3.1.0) and [SHA-256 checksum](https://github.com/gavinforsberg/BloatBlaster/releases/download/v3.1.0/SHA256SUMS.txt) before running it.

Follow the [Quick Start](docs/quickstart.md) for your first PC. **Run setup changes Windows and can remove apps for every user.** Back up important data and check the preview first.

## Overview

A laptop arrives with trial software and a pending restart. Check activation and BitLocker on the dashboard, mark which apps to keep and preview the plan. If a restart interrupts setup, sign in with the same account and resume. Open the delivery report to see which steps finished and what still needs attention.

<img src="./docs/preview.png" alt="BloatBlaster dashboard in dark mode showing a sample laptop, device readiness, selected setup steps and hardware details" width="1000">

- **Dashboard** shows hardware, activation, power, connectivity and pending restarts. Copy a serial number or open the manufacturer’s warranty form.
- **Applications** groups required and optional packages by category. Compare installed and available versions when WinGet can identify them.
- **Bloatware** shows detected packages first. Review each removal reason, risk and estimated size before choosing what to keep.
- **Deployment** shows the active installer, elapsed time and step details. Stop after a step, resume pending work or retry failed steps.
- **Reports** lets you find a previous setup by computer, serial number, date or outcome. Each run produces HTML and JSON records.

The screenshots use fictional device data. Your own reports and logs can contain account names, serial numbers and file paths. Review them before sharing.

## Status & roadmap

### New in BloatBlaster v3.0.0

- Choose from 27 built-in Windows settings. Review AI, privacy, ads, Start, taskbar and Explorer settings by group. Every individual setting starts unchecked.
- Keep app removal in Bloatware. Disabling Widgets leaves Web Experience installed. Bing Search removal is optional.
- Preview each value, check the delivery report and undo the latest individual changes. [See limits and console examples](docs/technician-guide.md#individual-windows-settings).
- Review automatic encryption alongside BitLocker, Secure Boot and TPM on the Security page.

### Driver center

Review BIOS version, AC power, BitLocker and restart status together. On supported Dell, HP and Lenovo PCs, select drivers, firmware and BIOS separately. The optional Windows Update scan lists offers without installing them. The manufacturer utility checks its own catalog during setup.

<img src="./docs/driver-center.png" alt="Driver center in light mode with a sample Dell laptop, separate driver, firmware and BIOS options, and a Windows Update scan" width="1000">

Read the [technician guide](docs/technician-guide.md#drivers-firmware-and-bios) before servicing firmware. Have the BitLocker recovery key available and keep the PC on AC power.

### Possible next steps

- Compare two delivery reports for the same PC.
- Export a redacted copy of the activity log for support.

These ideas are unscheduled.

## Development

See [Windows update signing](updates/README.md) before publishing a release.

Use 64-bit Windows PowerShell 5.1 with Pester installed. From a clean checkout, run the tests and build the portable package.

```powershell
.\Tests\Run-Tests.ps1
.\Build\Package-Release.ps1
```

[GitHub Actions](.github/workflows/build.yml) runs the tests on Windows and checks the packaged files. See [Building the desktop app](docs/building.md) for build requirements and the [technician guide](docs/technician-guide.md) for console options, cleanup policies and recovery.

## Contributing

Include the Windows build, BloatBlaster version, PC model and steps to reproduce the problem in [an issue](https://github.com/gavinforsberg/BloatBlaster/issues). Replace customer details with fictional examples. Leave serial numbers, recovery keys and private logs out of public issues.

## Acknowledgments

BloatBlaster uses [WinGet](https://github.com/microsoft/winget-cli) for application management. Windows setting mappings draw on [Win11Debloat](https://github.com/Raphire/Win11Debloat). The native implementation runs entirely inside BloatBlaster. See [third-party notices](THIRD_PARTY_NOTICES.md).

[Privacy](PRIVACY.md) · [Security and vulnerability reporting](SECURITY.md)

## License

BloatBlaster is available under the [MIT License](LICENSE).
