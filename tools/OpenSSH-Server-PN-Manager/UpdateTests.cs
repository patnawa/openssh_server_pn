using System;
using System.Collections.Generic;
using System.IO;

namespace OpenSSHServerPNManager
{
    internal static class UpdateTests
    {
        private static GitHubRelease R(string tag, bool draft = false, bool pre = false, string url = null)
        {
            return new GitHubRelease { Tag = tag, Draft = draft, Prerelease = pre, Url = url ?? Program.ReleasesUrl + "/tag/" + tag };
        }

        private static readonly List<GitHubRelease> Published = new List<GitHubRelease>
        {
            R("release-manager-v2.3.5"), R("release-v10.5.11.0"), R("release-manager-v2.3.4"), R("release-v10.5.10.0"),
            R("preview-v10.5.6.0-r3", pre: true), R("preview-manager-v2.3.0-r3", pre: true), R("manager-v2.2.1"), R("v10.5.5.0"),
        };

        /// <summary>The harness counts a returned text as detail of a pass: a failure here must throw.</summary>
        private static Func<string> Must(Func<string> body) { return () => { var why = body(); if (why != null) throw new Exception(why); return null; }; }

        internal static void Run(Action<string, Func<string>> test, string tmpDir)
        {
            test("updates: the new manager and .exe.config take the running ones' place, which stay as .old", Must(() =>
            {
                var dir = Path.Combine(tmpDir, "update-replace"); Directory.CreateDirectory(dir);
                var exe = Path.Combine(dir, "OpenSSHServerPNManager.exe");
                File.WriteAllText(exe, "old exe"); File.WriteAllText(exe + ".config", "old config");
                var files = new Dictionary<string, byte[]> { { "OpenSSHServerPNManager.exe", new byte[] { 1, 2, 3 } }, { "OpenSSHServerPNManager.exe.config", new byte[] { 4, 5 } } };
                if (Updates.ReplaceManagerAt(exe, files) != exe) return "returned another path";
                if (File.ReadAllBytes(exe).Length != 3 || File.ReadAllBytes(exe + ".config").Length != 2) return "new files not in place";
                if (File.ReadAllText(exe + ".old") != "old exe" || File.ReadAllText(exe + ".config.old") != "old config") return "previous files not kept as .old";
                if (File.Exists(exe + ".new") || File.Exists(exe + ".config.new")) return ".new files left behind";
                try { Updates.ReplaceManagerAt(exe, new Dictionary<string, byte[]> { { "OpenSSHServerPNManager.exe", new byte[] { 9 } } }); return "an update without .exe.config was applied"; }
                catch (InvalidDataException) { }
                if (File.ReadAllBytes(exe)[0] != 1) return "a refused update changed the executable";
                return null;
            }));
            test("updates: when a file cannot be replaced, the previous manager comes back", Must(() =>
            {
                var dir = Path.Combine(tmpDir, "update-rollback"); Directory.CreateDirectory(dir);
                var exe = Path.Combine(dir, "OpenSSHServerPNManager.exe");
                File.WriteAllText(exe, "old exe");
                Directory.CreateDirectory(exe + ".config"); // a folder where the .exe.config goes: its move fails
                var files = new Dictionary<string, byte[]> { { "OpenSSHServerPNManager.exe", new byte[] { 1 } }, { "OpenSSHServerPNManager.exe.config", new byte[] { 2 } } };
                try { Updates.ReplaceManagerAt(exe, files); return "the failed replacement was reported as done"; }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
                if (File.ReadAllText(exe) != "old exe") return "the previous executable is not back";
                if (File.Exists(exe + ".old") || File.Exists(exe + ".new") || File.Exists(exe + ".config.new")) return "files left behind: " + string.Join(", ", Directory.GetFiles(dir));
                return null;
            }));
            test("updates: the newest regular product release of the installed architecture is offered", Must(() =>
            {
                var list = new List<GitHubRelease>(Published) { R("release-v10.5.12.0"), R("release-v10.5.13.0", draft: true), R("release-v10.6.0.0", pre: true) };
                var o = Updates.Pick(list, UpdateKind.Product, new Version(10, 5, 11, 0), "x64");
                if (o == null || o.Available != new Version(10, 5, 12, 0) || o.Tag != "release-v10.5.12.0") return "wrong release: " + (o == null ? "none" : o.Tag);
                if (o.Assets.Length != 1 || o.Assets[0] != "OpenSSH-Win64-v10.5.12.0.msi") return "wrong package: " + string.Join(",", o.Assets);
                if (Updates.Pick(list, UpdateKind.Product, new Version(10, 5, 11, 0), "ARM64").Assets[0] != "OpenSSH-ARM64-v10.5.12.0.msi") return "ARM64 package";
                if (Updates.Pick(list, UpdateKind.Product, new Version(10, 5, 11, 0), "x86").Assets[0] != "OpenSSH-Win32-v10.5.12.0.msi") return "x86 package";
                if (Updates.Pick(list, UpdateKind.Product, new Version(10, 5, 11, 0), "IA64") != null) return "an unknown architecture got a package";
                return null;
            }));
            test("updates: nothing is offered for the newest, a newer or an unknown version", Must(() =>
            {
                if (Updates.Pick(Published, UpdateKind.Product, new Version(10, 5, 11, 0), "x64") != null) return "same product version offered";
                if (Updates.Pick(Published, UpdateKind.Product, new Version(10, 5, 12, 0), "x64") != null) return "older product offered";
                if (Updates.Pick(Published, UpdateKind.Manager, new Version(2, 3, 5), null) != null) return "same manager version offered";
                if (Updates.Pick(Published, UpdateKind.Manager, new Version(2, 3, 5, 0), null) != null) return "2.3.5.0 is 2.3.5";
                if (Updates.Pick(Published, UpdateKind.Manager, null, null) != null) return "unknown version";
                if (Updates.Pick(null, UpdateKind.Manager, new Version(1, 0), null) != null) return "no list";
                return null;
            }));
            test("updates: a manager outside the package gets the newest manager release, not a prerelease or a product tag", Must(() =>
            {
                var list = new List<GitHubRelease>(Published) { R("release-manager-v2.4.0"), R("release-manager-v2.5.0", pre: true), R("release-manager-v2.6.0", draft: true), R("release-v99.0.0.0") };
                var o = Updates.Pick(list, UpdateKind.Manager, new Version(2, 3, 6), null);
                if (o == null || o.Available != new Version(2, 4, 0) || o.Kind != UpdateKind.Manager) return "wrong release: " + (o == null ? "none" : o.Tag);
                if (o.Assets.Length != 2 || o.Assets[0] != "OpenSSHServerPNManager.exe" || o.Assets[1] != "OpenSSHServerPNManager.exe.config") return "wrong files";
                if (Updates.Pick(Published, UpdateKind.Manager, new Version(2, 2, 0), null).Tag != "release-manager-v2.3.5") return "older tag forms";
                return null;
            }));
            test("updates: of two tags of one version the release- tag wins; malformed tags and foreign release pages are ignored", Must(() =>
            {
                var list = new List<GitHubRelease> { R("v10.5.20.0"), R("release-v10.5.20.0"), R("v10.5.99"), R("release-v10.5.30.0.1"), R("Release-v10.5.40.0"), R("release-v10.5.21.0-rc1") };
                var o = Updates.Pick(list, UpdateKind.Product, new Version(10, 5, 11, 0), "x64");
                if (o == null || o.Tag != "release-v10.5.20.0") return "wrong tag: " + (o == null ? "none" : o.Tag);
                var foreign = Updates.Pick(new List<GitHubRelease> { R("release-v10.5.20.0", url: "https://example.com/x") }, UpdateKind.Product, new Version(10, 5, 11, 0), "x64");
                if (foreign.NotesUrl != Program.ReleasesUrl + "/tag/release-v10.5.20.0") return "release notes link not of this project: " + foreign.NotesUrl;
                return null;
            }));
            test("updates: SHA256SUMS.txt is read as sha256sum writes it; conflicting and path entries are refused", Must(() =>
            {
                var a = new string('a', 64); var b = new string('B', 64);
                var sums = Updates.ParseSums(a + "  OpenSSH-Win64-v10.5.12.0.msi\n" + b + " *OpenSSHServerPNManager.exe\r\n\nnot a line\n" + a + "  ..\\evil.exe\n" + a + "  dir/evil.exe\n");
                if (sums.Count != 2) return "entries: " + sums.Count;
                if (sums["OpenSSH-Win64-v10.5.12.0.msi"] != a || sums["OpenSSHServerPNManager.exe"] != b.ToLowerInvariant()) return "hashes";
                try { Updates.ParseSums(a + "  x.msi\n" + b + "  x.msi\n"); return "a name with two hashes was accepted"; }
                catch (InvalidDataException) { }
                if (Updates.ParseSums(a + "  x.msi\n" + a + "  x.msi\n").Count != 1) return "a repeated identical line";
                return null;
            }));
            test("updates: the package architecture comes from the PE header of the installed ssh.exe", Must(() =>
            {
                Func<ushort, byte[]> pe = machine =>
                {
                    var h = new byte[0x100]; h[0] = (byte)'M'; h[1] = (byte)'Z';
                    BitConverter.GetBytes(0x80).CopyTo(h, 0x3C);
                    h[0x80] = (byte)'P'; h[0x81] = (byte)'E';
                    BitConverter.GetBytes(machine).CopyTo(h, 0x84);
                    return h;
                };
                if (Updates.PeArch(pe(0x8664)) != "x64" || Updates.PeArch(pe(0x014C)) != "x86" || Updates.PeArch(pe(0xAA64)) != "ARM64") return "known machines";
                if (Updates.PeArch(pe(0x0200)) != null) return "IA64 accepted";
                var bad = pe(0x8664); BitConverter.GetBytes(0x7FFFFFF0).CopyTo(bad, 0x3C);
                if (Updates.PeArch(bad) != null || Updates.PeArch(new byte[10]) != null || Updates.PeArch(null) != null) return "malformed headers";
                return null;
            }));
            test("updates: the automatic check runs at most once a day and after the clock was set back", Must(() =>
            {
                var now = new DateTime(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
                Func<DateTime, string> o = t => t.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
                if (!Updates.CheckDue("", now) || !Updates.CheckDue("garbage", now)) return "never checked";
                if (Updates.CheckDue(o(now.AddHours(-1)), now)) return "checked again after an hour";
                if (!Updates.CheckDue(o(now.AddHours(-21)), now)) return "not checked after 21 hours";
                if (!Updates.CheckDue(o(now.AddDays(3)), now)) return "a check dated in the future blocks checks";
                return null;
            }));
        }
    }
}
