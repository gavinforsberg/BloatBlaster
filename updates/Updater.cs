using System;
using System.IO;
using System.IO.Compression;
using System.Diagnostics;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Web.Script.Serialization;

public class Updater : Form {
    public class Config { public string name, repo, asset, version; }
    public class Release { public string tag_name; public bool? draft, prerelease; }
    public class Manifest { public long size; public string sha256, signature; }

    static string Resource(string name) {
        using (var stream = typeof(Updater).Assembly.GetManifestResourceStream(name))
        using (var reader = new StreamReader(stream)) return reader.ReadToEnd();
    }
    static readonly JavaScriptSerializer Json = new JavaScriptSerializer();
    static readonly Config App = Json.Deserialize<Config>(Resource("config"));
    readonly CancellationTokenSource stop = new CancellationTokenSource();
    readonly Label status = new Label { Dock = DockStyle.Fill, AutoSize = false };
    readonly ProgressBar progress = new ProgressBar { Dock = DockStyle.Bottom, Style = ProgressBarStyle.Marquee };
    readonly HttpClient client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });
    readonly Process parent;

    [STAThread]
    static int Main(string[] args) {
        System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Tls12;
        if (args.Length == 1 && args[0] == "--verify-latest") {
            // Read-only smoke test of the published release. Never downloads or starts an installer.
            try {
                using (var probe = new Updater(Process.GetCurrentProcess())) {
                    SynchronizationContext.SetSynchronizationContext(null);
                    return probe.Probe().GetAwaiter().GetResult();
                }
            } catch { return 2; }
        }
        Application.EnableVisualStyles();
        int pid;
        if (args.Length != 1 || !int.TryParse(args[0], out pid)) return 1;
        bool first;
        using (var gate = new Mutex(true, @"Local\" + App.name + ".Update", out first)) {
            if (!first) { MessageBox.Show("An update check is already open.", App.name); return 1; }
            try { Application.Run(new Updater(Process.GetProcessById(pid))); }
            catch (ArgumentException) { MessageBox.Show("Please check for updates from the app.", App.name); }
        }
        return 0;
    }
    async Task<int> Probe() {
        var r = await Read<Release>("https://api.github.com/repos/gavinforsberg/" + App.repo + "/releases/latest");
        Newer(r);
        if (r.tag_name != "v" + App.version) return 3;
        var url = "https://github.com/gavinforsberg/" + App.repo + "/releases/download/" + r.tag_name + "/";
        Verify(await Read<Manifest>(url + App.name + "-update.json"), App.version);
        return 0;
    }
    Updater(Process owner) {
        parent = owner;
        Text = App.name + "  •  Check for Updates";
        StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        ClientSize = new System.Drawing.Size(435, 100);
        Font = System.Drawing.SystemFonts.MessageBoxFont;
        Padding = new Padding(18);
        Controls.Add(status);
        Controls.Add(progress);
        client.DefaultRequestHeaders.UserAgent.ParseAdd(App.name + "/" + App.version);
        client.Timeout = TimeSpan.FromSeconds(30);
        bool finished = false;
        FormClosing += (sender, e) => { if (!finished) { e.Cancel = true; stop.Cancel(); status.Text = "Cancelling…"; } };
        Shown += async delegate {
            try { await Check(); }
            catch (Exception e) {
                if (!stop.IsCancellationRequested)
                    MessageBox.Show(this, "No update was started.\n\n" + (e is InvalidDataException ?
                        "The release could not be verified." : "Check your connection, disk space and access to GitHub, then try again."),
                        Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
            finally { finished = true; client.Dispose(); if (!IsDisposed) Close(); }
        };
    }
    static void Require(bool ok) { if (!ok) throw new InvalidDataException(); }
    public static bool Newer(Release r) {
        Require(r.draft == false && r.prerelease == false && r.tag_name != null &&
            Regex.IsMatch(r.tag_name, @"\Av(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\z"));
        return new Version(r.tag_name.Substring(1)) > new Version(App.version);
    }
    public static void Verify(Manifest m, string version) {
        Require(m != null && m.size > 0 && m.size <= 536870912 && Regex.IsMatch(m.sha256 ?? "", @"\A[A-F0-9]{64}\z"));
        string payload = String.Join("|", "gavinforsberg/" + App.repo, version, App.asset,
            m.size.ToString(System.Globalization.CultureInfo.InvariantCulture), m.sha256);
        using (var rsa = new RSACryptoServiceProvider()) {
            rsa.PersistKeyInCsp = false;
            rsa.FromXmlString(Resource("key"));
            Require(rsa.VerifyData(Encoding.UTF8.GetBytes(payload), "SHA256", Convert.FromBase64String(m.signature)));
        }
    }
    async Task Fetch(string url, Stream dest, long limit, bool package) {
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(stop.Token)) {
            timeout.CancelAfter(TimeSpan.FromSeconds(package ? 600 : 30));
            var token = timeout.Token;
            var uri = new Uri(url);
            for (int hop = 0; hop < 6; hop++) {
                Require(uri.Scheme == "https" && uri.IsDefaultPort && uri.UserInfo == "" &&
                    (uri.Host == "github.com" || uri.Host == "api.github.com" ||
                     uri.Host == "release-assets.githubusercontent.com" || uri.Host == "objects.githubusercontent.com"));
                using (var response = await client.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, token)) {
                    int code = (int)response.StatusCode;
                    if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308) {
                        uri = new Uri(uri, response.Headers.Location);
                        continue;
                    }
                    response.EnsureSuccessStatusCode();
                    Require(code == 200 && !(response.Content.Headers.ContentLength > limit));
                    using (var input = await response.Content.ReadAsStreamAsync())
                    using (token.Register(input.Dispose)) {
                        byte[] buffer = new byte[81920];
                        int count;
                        while ((count = await input.ReadAsync(buffer, 0, buffer.Length, token)) > 0) {
                            Require(dest.Length + count <= limit);
                            await dest.WriteAsync(buffer, 0, count, token);
                            if (package) progress.Value = (int)(dest.Length * 100 / limit);
                        }
                    }
                    token.ThrowIfCancellationRequested();
                    return;
                }
            }
            throw new InvalidDataException();
        }
    }
    async Task<T> Read<T>(string url) {
        using (var data = new MemoryStream()) {
            await Fetch(url, data, 1048576, false);
            return Json.Deserialize<T>(Encoding.UTF8.GetString(data.ToArray()));
        }
    }
    public static void CheckFile(Stream file, Manifest m) {
        using (var hash = SHA256.Create())
            Require(file.Length == m.size && BitConverter.ToString(hash.ComputeHash(file)).Replace("-", "") == m.sha256);
    }
    async Task Check() {
        status.Text = "Checking GitHub for updates to " + App.name + " " + App.version + "…";
        var r = await Read<Release>("https://api.github.com/repos/gavinforsberg/" + App.repo + "/releases/latest");
        stop.Token.ThrowIfCancellationRequested();
        if (!Newer(r)) {
            MessageBox.Show(this, App.name + " " + App.version + " is up to date.", Text);
            return;
        }
        string version = r.tag_name.Substring(1);
        string url = "https://github.com/gavinforsberg/" + App.repo + "/releases/download/" + r.tag_name + "/";
        var m = await Read<Manifest>(url + App.name + "-update.json");
        Verify(m, version);
        bool zip = App.asset.EndsWith(".zip");
        bool portable = zip || App.asset.EndsWith("-Portable.exe");
        string action = portable ? "open a new portable copy" : "start Setup";
        if (MessageBox.Show(this, App.name + " " + version + " is available.\n\nDownload, verify and " + action + " after you close " + App.name + "?",
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        string root = App.repo == "BloatBlaster" ? AppDomain.CurrentDomain.BaseDirectory :
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string folder = Path.Combine(root, App.name + " Updates", version + "-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(folder);
        string path = Path.Combine(folder, App.asset);
        bool launched = false;
        try {
            status.Text = "Downloading " + App.name + " " + version + "…";
            progress.Style = ProgressBarStyle.Continuous;
            using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                await Fetch(url + App.asset, output, m.size, true);
            status.Text = "Verifying download…";
            using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read)) {
                await Task.Run(() => CheckFile(file, m));
                stop.Token.ThrowIfCancellationRequested();
                string exe = path;
                if (zip) {
                    await Task.Run(() => ZipFile.ExtractToDirectory(path, folder));
                    exe = Path.Combine(folder, App.name, App.name + ".exe");
                }
                stop.Token.ThrowIfCancellationRequested();
                status.Text = "Verified. Save your work and exit " + App.name + " to continue." +
                    (App.name == "Voltwatch" ? " Use Exit Voltwatch in the tray." : "");
                while (!parent.HasExited) await Task.Delay(500, stop.Token);
                if (App.repo == "BloatBlaster") {
                    // Keep the elevated launch in the protected runtime. Export a separate copy for later.
                    using (var save = new SaveFileDialog { FileName = "BloatBlaster-" + version + ".exe",
                        Filter = "Portable executable|*.exe", Title = "Save a portable copy under a new name", OverwritePrompt = false }) {
                        if (save.ShowDialog(this) == DialogResult.OK) File.Copy(path, save.FileName, false);
                    }
                } else if (portable) MessageBox.Show(this, "Opening the verified copy in:\n" + Path.GetDirectoryName(exe) +
                    "\n\nYour previous copy is unchanged. Use the new copy for future launches.", Text);
                stop.Token.ThrowIfCancellationRequested();
                Process.Start(new ProcessStartInfo(exe) { UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(exe) });
                launched = true;
            }
            if (zip) File.Delete(path);
        } finally {
            if (!launched) {
                try { Directory.Delete(folder, true); } catch (IOException) { }
            }
        }
    }
}
