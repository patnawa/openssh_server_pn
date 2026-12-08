// OpenSSH Server PN Manager: Updates (check GitHub releases, ask, download, verify, install)

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace OpenSSHServerPNManager
{
    /// <summary>A release as the GitHub API lists it (only the fields used here).</summary>
    [DataContract]
    internal sealed class GitHubRelease
    {
        [DataMember(Name = "tag_name")] public string Tag;
        [DataMember(Name = "draft")] public bool Draft;
        [DataMember(Name = "prerelease")] public bool Prerelease;
        [DataMember(Name = "html_url")] public string Url;
    }

    /// <summary>What an update replaces: the installed product (MSI, which installs this manager too) or this manager alone.</summary>
    internal enum UpdateKind { Product, Manager }

    /// <summary>A newer release than the one running, and the files that install it.</summary>
    internal sealed class UpdateOffer
    {
        public UpdateKind Kind;
        public Version Current;
        public Version Available;
        public string Tag;
        public string NotesUrl;
        /// <summary>Product: the MSI of the installed architecture. Manager: the executable and its .exe.config.</summary>
        public string[] Assets;
        public string Title { get { return (Kind == UpdateKind.Product ? "OpenSSH Server PN " : Program.AppName + " ") + Available; } }
    }

    /// <summary>
    /// Updates from the project's GitHub releases. Regular releases only (no drafts, no prereleases): product tags
    /// release-v&lt;a.b.c.d&gt; or v&lt;a.b.c.d&gt;, manager tags release-manager-v&lt;a.b.c&gt; or manager-v&lt;a.b.c&gt;.
    /// A manager installed by the package is updated with the package (the MSI of the installed architecture, which
    /// installs the matching manager); a manager run from any other folder replaces its own executable. Every file is
    /// checked against the release's SHA256SUMS.txt, fetched over HTTPS from the same release. The releases are not
    /// signed: the check proves the file is the one published with the release, not who published it.
    /// Nothing is downloaded or installed unless the person using the manager says so.
    /// </summary>
    internal static class Updates
    {
        internal const string ApiUrl = "https://api.github.com/repos/patnawa/openssh_server_pn/releases?per_page=60";
        internal const string DownloadBase = Program.Website + "/releases/download/";
        internal const string SumsName = "SHA256SUMS.txt";
        internal const string ManagerExeName = "OpenSSHServerPNManager.exe";

        private static readonly Regex ProductTag = new Regex(@"^(?:release-)?v(\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5})$", RegexOptions.CultureInvariant);
        private static readonly Regex ManagerTag = new Regex(@"^(?:release-)?manager-v(\d{1,5}\.\d{1,5}\.\d{1,5})$", RegexOptions.CultureInvariant);

        // ---------------- Decisions (no network; unit-tested) ----------------

        /// <summary>The newest regular release of that kind, newer than current; null when there is none.</summary>
        internal static UpdateOffer Pick(IEnumerable<GitHubRelease> releases, UpdateKind kind, Version current, string msiArch)
        {
            if (current == null) return null;
            var tagPattern = kind == UpdateKind.Product ? ProductTag : ManagerTag;
            GitHubRelease best = null; Version bestVersion = null;
            foreach (var r in releases ?? Enumerable.Empty<GitHubRelease>())
            {
                if (r == null || r.Draft || r.Prerelease || string.IsNullOrEmpty(r.Tag)) continue;
                var m = tagPattern.Match(r.Tag);
                Version v;
                if (!m.Success || !Version.TryParse(m.Groups[1].Value, out v)) continue;
                // Of two tags for the same version (v10.5.5.0 and a later release-v10.5.5.0), the release- one is newer.
                if (bestVersion == null || v > bestVersion || (v == bestVersion && r.Tag.StartsWith("release-", StringComparison.Ordinal)))
                { best = r; bestVersion = v; }
            }
            if (best == null || Normalize(bestVersion) <= Normalize(current)) return null;
            string[] assets;
            if (kind == UpdateKind.Product)
            {
                var msi = MsiName(msiArch, bestVersion);
                if (msi == null) return null;
                assets = new[] { msi };
            }
            else assets = new[] { ManagerExeName, ManagerExeName + ".config" };
            return new UpdateOffer
            {
                Kind = kind, Current = current, Available = bestVersion, Tag = best.Tag, Assets = assets,
                NotesUrl = IsReleasePage(best.Url) ? best.Url : Program.ReleasesUrl + "/tag/" + Uri.EscapeDataString(best.Tag)
            };
        }

        /// <summary>2.3 and 2.3.0.0 compare equal: missing fields count as 0.</summary>
        internal static Version Normalize(Version v)
        {
            return new Version(v.Major, v.Minor, Math.Max(0, v.Build), Math.Max(0, v.Revision));
        }

        private static bool IsReleasePage(string url)
        {
            return url != null && url.StartsWith(Program.ReleasesUrl + "/tag/", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>The package file of an architecture ("x64", "x86", "ARM64"), as the releases name them; null for another.</summary>
        internal static string MsiName(string arch, Version v)
        {
            string a;
            switch ((arch ?? "").ToUpperInvariant())
            {
                case "X64": a = "Win64"; break;
                case "X86": a = "Win32"; break;
                case "ARM64": a = "ARM64"; break;
                default: return null;
            }
            return "OpenSSH-" + a + "-v" + v + ".msi";
        }

        /// <summary>
        /// The lines of SHA256SUMS.txt: "&lt;64 hex digits&gt;  &lt;file name&gt;" (sha256sum's text or binary marker, one space
        /// and "*", accepted too). Lower-case hashes by file name; a name listed twice with different hashes is refused.
        /// </summary>
        internal static Dictionary<string, string> ParseSums(string text)
        {
            var sums = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var raw in (text ?? "").Replace("\r\n", "\n").Split('\n'))
            {
                var line = raw.TrimEnd();
                if (line.Length == 0) continue;
                var m = Regex.Match(line, @"^([0-9A-Fa-f]{64}) [ *]([^/\\]+)$", RegexOptions.CultureInvariant);
                if (!m.Success) continue;
                var hash = m.Groups[1].Value.ToLowerInvariant(); var name = m.Groups[2].Value;
                string seen;
                if (sums.TryGetValue(name, out seen) && seen != hash) throw new InvalidDataException(SumsName + " lists " + name + " twice with different hashes.");
                sums[name] = hash;
            }
            return sums;
        }

        /// <summary>The architecture of a Windows executable from its PE header ("x64", "x86", "ARM64"), null when unknown.</summary>
        internal static string PeArch(byte[] header)
        {
            if (header == null || header.Length < 0x40 || header[0] != 'M' || header[1] != 'Z') return null;
            int pe = BitConverter.ToInt32(header, 0x3C);
            if (pe < 0 || pe + 6 > header.Length || header[pe] != 'P' || header[pe + 1] != 'E' || header[pe + 2] != 0 || header[pe + 3] != 0) return null;
            switch (BitConverter.ToUInt16(header, pe + 4))
            {
                case 0x8664: return "x64";
                case 0x014C: return "x86";
                case 0xAA64: return "ARM64";
                default: return null;
            }
        }

        /// <summary>Whether a check is due: automatic checks run at most once a day; a clock set back counts as due.</summary>
        internal static bool CheckDue(string lastCheckUtc, DateTime nowUtc)
        {
            DateTime last;
            if (!DateTime.TryParse(lastCheckUtc, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AdjustToUniversal | System.Globalization.DateTimeStyles.AssumeUniversal, out last)) return true;
            var age = nowUtc - last;
            return age < TimeSpan.Zero || age >= TimeSpan.FromHours(20);
        }

        // ---------------- What runs here ----------------

        /// <summary>
        /// The product this manager belongs to, when the package installed it: this executable is the one in the install
        /// folder next to ssh.exe. Then version (the file version of ssh.exe, which is the package version) and architecture.
        /// </summary>
        internal static bool InstalledProduct(out Version version, out string arch)
        {
            version = null; arch = null;
            try
            {
                var me = Path.GetFullPath(Process.GetCurrentProcess().MainModule.FileName);
                var dir = Ssh.InstallDir;
                if (string.IsNullOrEmpty(dir) || !string.Equals(Path.GetFullPath(Path.Combine(dir, ManagerExeName)), me, StringComparison.OrdinalIgnoreCase)) return false;
                var ssh = Path.Combine(dir, "ssh.exe");
                if (!File.Exists(ssh)) return false;
                var fv = FileVersionInfo.GetVersionInfo(ssh);
                version = new Version(fv.FileMajorPart, fv.FileMinorPart, fv.FileBuildPart, fv.FilePrivatePart);
                var header = new byte[4096];
                using (var f = new FileStream(ssh, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    int n = f.Read(header, 0, header.Length);
                    if (n < header.Length) Array.Resize(ref header, n);
                }
                arch = PeArch(header);
                return arch != null && version.Major > 0;
            }
            catch (Exception ex) { Log.Error("Reading the installed package version", ex, false); return false; }
        }

        /// <summary>Looks for a newer release; null when this is the newest. Throws when the releases cannot be read.</summary>
        internal static UpdateOffer Find()
        {
            Version productVersion; string arch;
            var releases = ReadReleases();
            if (InstalledProduct(out productVersion, out arch)) return Pick(releases, UpdateKind.Product, productVersion, arch);
            return Pick(releases, UpdateKind.Manager, new Version(Program.AppVersion), null);
        }

        private static List<GitHubRelease> ReadReleases()
        {
            var bytes = Get(ApiUrl, "application/vnd.github+json", 4 * 1024 * 1024);
            using (var ms = new MemoryStream(bytes))
            {
                var list = new DataContractJsonSerializer(typeof(List<GitHubRelease>)).ReadObject(ms) as List<GitHubRelease>;
                if (list == null) throw new InvalidDataException("The list of releases could not be read.");
                return list;
            }
        }

        /// <summary>A file of the project's releases over HTTPS, at most maxBytes; redirects only to HTTPS.</summary>
        private static byte[] Get(string url, string accept, long maxBytes)
        {
            Agent.EnableTls12();
            for (int hop = 0; hop < 6; hop++)
            {
                var uri = new Uri(url);
                if (uri.Scheme != Uri.UriSchemeHttps) throw new WebException("Refused a download that is not HTTPS: " + url);
                var req = (HttpWebRequest)WebRequest.Create(uri);
                req.UserAgent = Program.AppName + "/" + Program.AppVersion;
                req.Accept = accept;
                req.Timeout = 30000; req.ReadWriteTimeout = 60000;
                req.AllowAutoRedirect = false; // followed here, so that every hop is checked for HTTPS
                using (var resp = (HttpWebResponse)req.GetResponse())
                {
                    int code = (int)resp.StatusCode;
                    if (code >= 300 && code < 400)
                    {
                        var next = resp.Headers[HttpResponseHeader.Location];
                        if (string.IsNullOrEmpty(next)) throw new WebException("HTTP " + code + " without a location: " + url);
                        url = new Uri(uri, next).AbsoluteUri;
                        continue;
                    }
                    if (code != 200) throw new WebException("HTTP " + code + ": " + url);
                    if (resp.ContentLength > maxBytes) throw new WebException("The file is larger than expected (" + resp.ContentLength + " bytes): " + url);
                    using (var s = resp.GetResponseStream())
                    using (var ms = new MemoryStream())
                    {
                        var buf = new byte[81920]; int n;
                        while ((n = s.Read(buf, 0, buf.Length)) > 0)
                        {
                            ms.Write(buf, 0, n);
                            if (ms.Length > maxBytes) throw new WebException("The file is larger than expected: " + url);
                        }
                        return ms.ToArray();
                    }
                }
            }
            throw new WebException("Too many redirects: " + url);
        }

        private static string Sha256(byte[] data)
        {
            using (var sha = SHA256.Create()) return string.Concat(sha.ComputeHash(data).Select(b => b.ToString("x2")));
        }

        /// <summary>Downloads the offer's files and checks each against the release's SHA256SUMS.txt. Name to bytes.</summary>
        internal static Dictionary<string, byte[]> Download(UpdateOffer offer)
        {
            var baseUrl = DownloadBase + Uri.EscapeDataString(offer.Tag) + "/";
            var sums = ParseSums(Encoding.UTF8.GetString(Get(baseUrl + SumsName, "application/octet-stream", 1024 * 1024)));
            var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
            foreach (var name in offer.Assets)
            {
                string expected;
                if (!sums.TryGetValue(name, out expected)) throw new InvalidDataException(SumsName + " of " + offer.Tag + " does not list " + name + "; nothing was installed.");
                var data = Get(baseUrl + Uri.EscapeDataString(name), "application/octet-stream", 256L * 1024 * 1024);
                var actual = Sha256(data);
                if (actual != expected) throw new InvalidDataException(name + " does not match " + SumsName + " of " + offer.Tag + " (SHA-256 " + actual + ", expected " + expected + "); nothing was installed.");
                files[name] = data;
                Log.Info("Update: downloaded " + name + " of " + offer.Tag + ", SHA-256 " + actual + " as listed in " + SumsName);
            }
            return files;
        }

        /// <summary>
        /// Product update: writes the verified MSI to a new folder only SYSTEM and Administrators can change (the elevated
        /// installer must not run a file another process of this account could swap after the check) and starts msiexec
        /// with its window. The caller then closes the manager, so its executable is not in use when the package replaces it.
        /// </summary>
        internal static void StartProductInstall(UpdateOffer offer, Dictionary<string, byte[]> files)
        {
            var msiName = offer.Assets[0];
            var root = Path.Combine(Ssh.ConfigDir, "manager", "updates");
            CleanOld(root);
            var dir = Path.Combine(root, DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", System.Globalization.CultureInfo.InvariantCulture) + "-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Acl.EnsureConfigFolder(Ssh.ConfigDir);
            Acl.CreatePrivateFolder(dir);
            var msi = Path.Combine(dir, msiName);
            File.WriteAllBytes(msi, files[msiName]);
            if (Sha256(File.ReadAllBytes(msi)) != Sha256(files[msiName])) throw new IOException("The package was not written intact: " + msi);
            var log = Path.Combine(dir, "install.log");
            var msiexec = Path.Combine(Environment.SystemDirectory, "msiexec.exe");
            Process.Start(new ProcessStartInfo(msiexec, "/i " + Proc.Quote(msi) + " /l*v " + Proc.Quote(log)) { UseShellExecute = false });
            Log.Info("Update: started " + msiexec + " /i " + msi + " (log " + log + ")");
        }

        /// <summary>Deletes download folders of earlier updates (a package Windows Installer needs again is in its own cache).</summary>
        private static void CleanOld(string root)
        {
            try
            {
                if (!Directory.Exists(root)) return;
                foreach (var d in Directory.GetDirectories(root))
                    if (Directory.GetCreationTimeUtc(d) < DateTime.UtcNow.AddDays(-1))
                        try { Directory.Delete(d, true); } catch (Exception ex) { Log.Error("Removing an old update folder", ex, false); }
            }
            catch (Exception ex) { Log.Error("Removing old update folders", ex, false); }
        }

        /// <summary>
        /// Manager update: the new executable and .exe.config take the place of the running ones (a running executable can be
        /// renamed, not overwritten), which stay as *.old until the next start. Returns the path to start.
        /// </summary>
        internal static string ReplaceManager(Dictionary<string, byte[]> files)
        {
            return ReplaceManagerAt(Path.GetFullPath(Process.GetCurrentProcess().MainModule.FileName), files);
        }

        /// <summary>ReplaceManager for the executable at that path (unit-tested with a stand-in file).</summary>
        internal static string ReplaceManagerAt(string me, Dictionary<string, byte[]> files)
        {
            var dir = Path.GetDirectoryName(me);
            foreach (var name in new[] { ManagerExeName, ManagerExeName + ".config" })
                if (!files.ContainsKey(name) || files[name] == null || files[name].Length == 0) throw new InvalidDataException("The update has no " + name + "; nothing was replaced.");
            var moved = new List<KeyValuePair<string, string>>();
            try
            {
                foreach (var name in new[] { ManagerExeName, ManagerExeName + ".config" })
                {
                    var target = name == ManagerExeName ? me : me + ".config";
                    var fresh = target + ".new";
                    File.WriteAllBytes(fresh, files[name]);
                    if (File.Exists(target))
                    {
                        var old = target + ".old";
                        if (File.Exists(old)) File.Delete(old);
                        File.Move(target, old);
                        moved.Add(new KeyValuePair<string, string>(old, target));
                    }
                    File.Move(fresh, target);
                }
            }
            catch
            {
                // Put the previous files back; the running one keeps working either way.
                foreach (var m in moved.AsEnumerable().Reverse())
                    try { if (File.Exists(m.Value)) File.Delete(m.Value); File.Move(m.Key, m.Value); } catch (Exception ex) { Log.Error("Restoring " + m.Value, ex, false); }
                foreach (var f in new[] { me + ".new", me + ".config.new" }) try { if (File.Exists(f)) File.Delete(f); } catch { }
                throw;
            }
            Log.Info("Update: replaced " + me + " and its .exe.config; the previous files are kept as *.old until the next start");
            return me;
        }

        /// <summary>At start: removes the *.old files a manager update left behind.</summary>
        internal static void RemoveLeftovers()
        {
            try
            {
                var me = Path.GetFullPath(Process.GetCurrentProcess().MainModule.FileName);
                foreach (var old in new[] { me + ".old", me + ".config.old" })
                    if (File.Exists(old)) try { File.Delete(old); } catch { }
            }
            catch { }
        }

        /// <summary>--update-check: prints what an update check finds; downloads and installs nothing. 0 newest, 2 update available, 1 error.</summary>
        internal static int RunCheck(string outFile)
        {
            Program.AttachParentConsole();
            var sb = new StringBuilder();
            int code;
            try
            {
                Version v; string arch;
                bool installed = InstalledProduct(out v, out arch);
                sb.AppendLine(installed ? "Installed package: " + v + " (" + arch + "), updated with the package" : "Manager " + Program.AppVersion + " outside the install folder, updated on its own");
                var offer = Find();
                if (offer == null) { sb.AppendLine("RESULT: up to date"); code = 0; }
                else
                {
                    sb.AppendLine("Available: " + offer.Title + " (" + offer.Tag + "): " + string.Join(", ", offer.Assets));
                    sb.AppendLine("Release notes: " + offer.NotesUrl);
                    sb.AppendLine("RESULT: update available");
                    code = 2;
                }
            }
            catch (Exception ex) { sb.AppendLine("RESULT: update check failed: " + ex.Message); code = 1; }
            Program.Report(sb.ToString().TrimEnd(), outFile);
            return code;
        }
    }
}
