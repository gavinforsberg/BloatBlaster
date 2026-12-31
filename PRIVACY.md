# BloatBlaster privacy notice

BloatBlaster runs locally under the Windows account that starts it. It reads
device identifiers, Windows and security status, storage, software and update
inventory to display the dashboard, plan work and verify results. Inventory
and setup may inspect installed apps and files across user profiles.

## What stays on the PC

The selected log folder can contain transcripts, installer logs and HTML and
JSON reports with computer names, serial numbers, user names, file paths,
installed software and selected settings. The protected folder
`%ProgramData%\BloatBlaster-State-<account SID>` stores the latest setup
checkpoint and the most recent individual setting backup. The desktop app
also saves local interface preferences. Treat these files as private.
Keep log folders accessible only to authorized people. Review and redact
files before sharing them. BloatBlaster does not upload reports to its author.

## Network activity

Connectivity, activation and inventory checks can contact network services.
Choosing **Check for Updates** requests release metadata and a signed manifest from GitHub. The portable app downloads the package only with your approval.
WinGet, Windows Update, vendor tools, browsers, installers and management
agents can contact their providers and follow their own privacy policies.
Review customer deployment tools and destinations before selecting them.

## Retention

Remove unwanted reports and logs according to your retention policy.
Finish or abandon any incomplete work and restore settings you intend to
undo before deleting protected state. Removing the portable executable
does not remove records or reverse Windows changes.
