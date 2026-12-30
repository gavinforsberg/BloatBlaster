# Security policy

Use the latest stable release on a supported Windows installation. Review
the source and verify the published SHA-256 checksum before using the
unsigned executable. Keep Windows and endpoint protection enabled. Test
changes on a disposable PC before deploying them to customers.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/gavinforsberg/BloatBlaster/security/advisories/new)
when available. Otherwise contact the maintainer through their GitHub profile
or open an issue requesting a private contact channel without disclosing
sensitive details. Include the version, Windows build, expected behavior and
a minimal reproduction using fictional data. Never post recovery keys,
credentials, customer reports or live device information in public issues.

## Administrator privileges

Use a trusted local copy and trusted configuration and installer directories.
Run as the intended account. Check the plan before elevation and before setup.
Policies, firmware, encryption and app removal can affect other accounts.
Keep a separate backup and any required recovery keys. Undo is limited to
the most recent individual Windows settings and cannot reverse installations,
disk cleanup, firmware, security product removal or cleared Start pins.
