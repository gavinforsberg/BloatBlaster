// Compiled with the .NET Framework compiler by Build-Portable.ps1.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Windows.Forms;

[assembly: AssemblyTitle("BloatBlaster")]
[assembly: AssemblyProduct("BloatBlaster")]
[assembly: AssemblyDescription("BloatBlaster portable Windows setup assistant")]

internal static class Portable
{
    private static readonly Assembly App = Assembly.GetExecutingAssembly();
    private static readonly SecurityIdentifier Admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
    private static readonly SecurityIdentifier SystemUser = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);

    // Never elevate a script extracted into a standard user's writable folder.
    private static void EnsurePrivateFolder(string path)
    {
        if (!Directory.Exists(path))
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.SetOwner(Admins);
            foreach (var sid in new[] { Admins, SystemUser })
                security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(path, security);
        }
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Cannot use a linked runtime folder: " + path);
        var acl = Directory.GetAccessControl(path);
        var owner = acl.GetOwner(typeof(SecurityIdentifier));
        if (!Admins.Equals(owner) && !SystemUser.Equals(owner))
            throw new IOException("An administrator must own the runtime folder: " + path);
        foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Allow &&
                    !Admins.Equals(rule.IdentityReference) && !SystemUser.Equals(rule.IdentityReference))
                throw new IOException("The runtime folder must be private to administrators: " + path);
    }

    private static string Digest(Stream stream)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "");
    }

    private static string PrepareRuntime(Stream package)
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                                "BloatBlaster-Portable");
        EnsurePrivateFolder(root);
        string version = App.GetName().Version.ToString(3);
        string folder = Path.Combine(root, version + "-" + Digest(package).Substring(0, 16));
        package.Position = 0;
        using (var archive = new ZipArchive(package, ZipArchiveMode.Read))
        {
            if (!Directory.Exists(folder))
            {
                // Publish only a complete tree. Saved runs retain the Vendors path after a restart.
                string stage = Path.Combine(root, Guid.NewGuid().ToString("N"));
                EnsurePrivateFolder(stage);
                try
                {
                    archive.ExtractToDirectory(stage);
                    Directory.Move(stage, folder);
                }
                finally
                {
                    if (Directory.Exists(stage)) Directory.Delete(stage, true);
                }
            }
            EnsurePrivateFolder(folder);
            // Reject missing or changed files, including changes made since a previous launch.
            foreach (var entry in archive.Entries)
            {
                string path = Path.Combine(folder, entry.FullName);
                using (var disk = File.OpenRead(path))
                using (var source = entry.Open())
                    if (Digest(source) != Digest(disk))
                        throw new InvalidDataException("An extracted file has changed: " + path +
                            "\nMove the runtime folder aside and reopen BloatBlaster.");
            }
        }
        return folder;
    }

    [STAThread]
    private static int Main(string[] args)
    {
        bool extract = args.Length > 0 && args[0] == "--extract-only";
        try
        {
            // Inspection and tests must never elevate, execute PowerShell or open a window.
            if (extract)
            {
                if (args.Length != 2 || String.IsNullOrWhiteSpace(args[1])) return 2;
                string destination = Path.GetFullPath(args[1]);
                if (Directory.Exists(destination) || File.Exists(destination)) return 2;
                using (var stream = App.GetManifestResourceStream("BloatBlaster.zip"))
                using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
                    archive.ExtractToDirectory(destination);
                return 0;
            }
            if (args.Length != 0 && (args.Length != 1 || args[0] != "--admin")) return 2;
            var user = new WindowsPrincipal(WindowsIdentity.GetCurrent());
            if (!user.IsInRole(WindowsBuiltInRole.Administrator))
            {
                if (args.Length != 0) throw new UnauthorizedAccessException("Administrator access is required.");
                using (var elevated = Process.Start(new ProcessStartInfo(App.Location, "--admin") {
                    UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory
                }))
                {
                    elevated.WaitForExit();
                    return elevated.ExitCode;
                }
            }

            string folder;
            using (var stream = App.GetManifestResourceStream("BloatBlaster.zip"))
                folder = PrepareRuntime(stream);
            var gui = Path.Combine(folder, @"GUI\BloatBlaster_GUI.ps1");
            var shell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            using (var process = Process.Start(new ProcessStartInfo(shell) {
                Arguments = "-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File \"" + gui + "\"",
                WorkingDirectory = folder, UseShellExecute = false, CreateNoWindow = true
            }))
            {
                process.WaitForExit();
                if (process.ExitCode != 0)
                    throw new InvalidOperationException("Windows PowerShell exited with code " + process.ExitCode + ".");
            }
            return 0;
        }
        catch (Exception error)
        {
            var win32 = error as Win32Exception;
            if (win32 != null && win32.NativeErrorCode == 1223) return 1223; // UAC cancelled
            if (extract) Console.Error.WriteLine(error.Message);
            else MessageBox.Show(error.Message, "BloatBlaster", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }
}
