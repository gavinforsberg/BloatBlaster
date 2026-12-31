# Windows updates

Set the app version and `updates/app.json` to the same three-part version. Build on Windows with .NET Framework 4.8. The updater reads its repository, version, asset name and public key from embedded resources. Run the following from the repository root in PowerShell 7. Build the Windows package after the first command and before signing.

```powershell
./updates/release.ps1 Build
$package = './BloatBlaster-Windows-x64-Portable.exe'
./updates/release.ps1 Sign $package
powershell.exe -NoProfile -File ./updates/Test.ps1 -Package $package
```

Sign the final bytes, including any future Authenticode signature. Publish the tested package, `BloatBlaster-update.json` and checksums together on the stable GitHub release tagged `v3.1.0`. Keep the release in draft until the assets are complete. Rebuilding an installer changes its hash.

The release account keeps its RSA private key protected by Windows DPAPI under `%LOCALAPPDATA%\DesktopReleaseKeys`. Never commit it. Initialize is for a new fork with no existing key only. Replacing the public key breaks updates for existing clients. The signed payload binds the repository, version, exact filename, size and SHA-256 digest. The updater will never run a package without a matching signature.
