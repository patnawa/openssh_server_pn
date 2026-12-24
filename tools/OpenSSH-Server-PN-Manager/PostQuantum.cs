// OpenSSH Server PN Manager: PostQuantum (what the server offers, and a login banner that says so)

using System;
using System.IO;
using System.Linq;

namespace OpenSSHServerPNManager
{
    internal enum PostQuantumState { Unknown, Off, On }

    /// <summary>Post-quantum key exchange as sshd -T reports it, and the optional text shown to clients before login.</summary>
    internal static class PostQuantum
    {
        public const string BannerName = "post-quantum-banner.txt";

        /// <summary>The post-quantum hybrids in a KexAlgorithms list as sshd -T prints it, in its order.</summary>
        internal static string[] Algorithms(string kex)
        {
            return (kex ?? "").Split(',').Select(a => a.Trim()).Where(a => a.StartsWith("mlkem", StringComparison.Ordinal) || a.StartsWith("sntrup", StringComparison.Ordinal)).ToArray();
        }

        internal static PostQuantumState State(string kex)
        {
            return string.IsNullOrEmpty(kex) ? PostQuantumState.Unknown : Algorithms(kex).Length > 0 ? PostQuantumState.On : PostQuantumState.Off;
        }

        internal static string Describe(string kex)
        {
            switch (State(kex))
            {
                case PostQuantumState.On: return "Supported: key exchange protected against future quantum computers   (" + string.Join(", ", Algorithms(kex).Where(a => a.IndexOf('@') < 0).DefaultIfEmpty(Algorithms(kex)[0])) + ")";
                case PostQuantumState.Off: return "OFF: KexAlgorithms in sshd_config leaves out every post-quantum method; clear Key exchange on the Settings tab for the default";
                default: return "not known (sshd did not report its settings)";
            }
        }

        /// <summary>
        /// The login banner. One text for every connection, sent before login: it says what the server supports, not what
        /// this connection uses, because an older client may have chosen another key exchange.
        /// </summary>
        internal static string BannerText(string kex)
        {
            var a = Algorithms(kex);
            if (a.Length == 0) throw new ConfigException("This server offers no post-quantum key exchange, so a banner must not say so. Clear Key exchange on the Settings tab, save, and try again.");
            return "*** This server supports post-quantum key exchange (" + a[0] + "). ***\n" +
                   "*** For protection against future quantum computers, use OpenSSH 9.0 or later. ***\n";
        }

        /// <summary>The Banner value for a file: forward slashes (a backslash is an escape character), quoted when needed.</summary>
        internal static string BannerValue(string path) { return SshdArgs.Quote(path.Replace('\\', '/')); }

        /// <summary>Writes the banner file unless it exists, so that a text edited by hand stays. Returns the Banner value.</summary>
        internal static string PrepareBanner(string folder, string kex)
        {
            var text = BannerText(kex);
            var path = Path.Combine(folder, BannerName);
            if (!File.Exists(path)) ConfigurationTransaction.AtomicWrite(path, text);
            return BannerValue(path);
        }
    }
}
