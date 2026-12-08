// OpenSSH Server PN Manager
// The management console of OpenSSH Server PN: a WinForms application (.NET Framework 4.x) for the
// OpenSSH server on Windows: service control, sshd_config editing with validation and rollback, login
// methods (Windows authentication, public key, Kerberos; per user and group), SFTP (the subsystem,
// transfer logging, SFTP-only accounts confined to a folder), authorized keys, keys for you (create,
// load, change the passphrase, convert to and from PuTTY .ppk, export), SFTP partner accounts with a
// transfer history, alerts by e-mail or webhook with automatic blocking of attacking addresses, a setup
// wizard, host keys, default shell, Windows Firewall rule, event log viewer and a hardening check.
// Copyright (c) 2026 patnawa. BSD-style licence, like OpenSSH: see LICENSE.txt of the package.
//
// Source: one file per area in this folder (Program, SelfTest, Platform, Ssh, SshdConfig, Keys,
// KeyGen, KeyFiles, KeyDialogs, Auth, AuthTest, Sftp, Partners, PartnerDialogs, Transfers, Agent, WindowsSettings,
// Hardening, Sessions, Client, MainForm, Dialogs, Wizard, Theme, Widgets, Prefs), compiled into one
// executable by build.ps1 with hash-verified pinned Roslyn and .NET Framework reference packages.
// The asInvoker manifest keeps client work unelevated; server administration requests elevation.
//
// Command line (an optional file name receives the report):
//   --unittest   tests of the program logic alone: no sshd, no service, no administrator rights
//   --selftest   the unit tests plus tests against the installed server; changes nothing (elevated)
//   --check      status and hardening report
//   --keytest    every key type: generate, authorize, log in, remove (authorized_keys restored)
//   --authtest   every login-method setting, and SFTP with SFTP-only accounts, with real logins against
//                a temporary sshd on 127.0.0.1 and a temporary local account; both are removed at the end
//   --screenshot <folder> [--ui-scale 1.5] [--theme dark|light]   every tab rendered off-screen to PNG files
//   --wizard     opens the window and starts the setup wizard at once
//   --agent watch|daily   the scheduled tasks of the Alerts tab (as SYSTEM); --agent uninstall and open-wizard: what the MSI runs
//                when the package is removed (deletes those tasks), and during a first installation with a window (asks for the wizard)

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

// File properties (Explorer, Get-Item ...VersionInfo); keep in step with Program.AppVersion.
[assembly: System.Reflection.AssemblyTitle("OpenSSH Server PN Manager")]
[assembly: System.Reflection.AssemblyProduct("OpenSSH Server PN")]
[assembly: System.Reflection.AssemblyDescription("Management console of OpenSSH Server PN: service, configuration, login methods, SFTP, keys, firewall, logs and hardening")]
[assembly: System.Reflection.AssemblyCompany(OpenSSHServerPNManager.Program.Publisher)]
[assembly: System.Reflection.AssemblyCopyright(OpenSSHServerPNManager.Program.Copyright)]
[assembly: System.Reflection.AssemblyVersion("2.4.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("2.4.0.0")]
[assembly: System.Reflection.AssemblyInformationalVersion("2.4.0")]

namespace OpenSSHServerPNManager
{
    // ------------------------------------------------------------------------------------------
    // Entry point, crash protection, elevation
    // ------------------------------------------------------------------------------------------
    internal static class Program
    {
        public const string AppName = "OpenSSH Server PN Manager";
        public const string AppVersion = "2.4.0";
        public const string Publisher = "patnawa";
        public const string Copyright = "Copyright © 2026 patnawa";
        public const string Website = "https://github.com/patnawa/openssh_server_pn";
        public const string SupportUrl = Website + "/issues";
        public const string ReleasesUrl = Website + "/releases";
        /// <summary>True in --check, --selftest and --screenshot: no modal dialogs may block the process.</summary>
        public static bool Unattended;
        /// <summary>--wizard: the setup wizard starts as soon as the window is shown.</summary>
        public static bool StartWizard;
        /// <summary>Started by the package after a first installation, which asked for the setup wizard (WizardRequest).</summary>
        public static bool StartedByInstaller;
        /// <summary>The client workspace operates on the interactive user's files without server administrator rights.</summary>
        public static bool ClientMode;

        [DllImport("kernel32.dll")] private static extern bool AttachConsole(int pid);
        [DllImport("kernel32.dll")] private static extern bool FreeConsole();

        /// <summary>Unattended modes print to the console they were started from, if any.</summary>
        public static void AttachParentConsole() { AttachConsole(-1); }

        /// <summary>Prints a report of an unattended mode and writes it to a file when one was given.</summary>
        public static void Report(string text, string outFile)
        {
            Console.WriteLine(); Console.WriteLine(text);
            if (!string.IsNullOrEmpty(outFile)) { try { File.WriteAllText(outFile, text); } catch (Exception ex) { Console.WriteLine("Cannot write " + outFile + ": " + ex.Message); } }
            FreeConsole();
        }

        /// <summary>
        /// Dates are written as yyyy-MM-dd everywhere: lists, logs, e-mails, file names. Under a culture with another calendar
        /// (th-TH counts in the Buddhist era: 2569 for 2026) the window and alerts showed 2569 next to logs and reports in 2026.
        /// The culture's names and formats stay; only its calendar becomes the Gregorian one it offers.
        /// </summary>
        internal static void UseGregorianCalendar()
        {
            try
            {
                var current = System.Globalization.CultureInfo.CurrentCulture;
                if (current.Calendar is System.Globalization.GregorianCalendar) return;
                var gregorian = current.OptionalCalendars.OfType<System.Globalization.GregorianCalendar>().FirstOrDefault();
                if (gregorian == null) return;
                var culture = (System.Globalization.CultureInfo)current.Clone();
                culture.DateTimeFormat.Calendar = gregorian;
                System.Globalization.CultureInfo.DefaultThreadCurrentCulture = culture;
                Thread.CurrentThread.CurrentCulture = culture;
            }
            catch (Exception ex) { Log.Error("Could not switch to the Gregorian calendar", ex, false); }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            UseGregorianCalendar();
            // SSH_ASKPASS helper for the key generator: ssh-keygen and ssh run this program with the prompt as argument
            // and read the answer from standard output. The answer comes from an environment variable that the
            // generator sets only for its own child processes, so a passphrase never appears on a command line
            // (process-creation auditing and Sysmon record command lines, not environments).
            if (Environment.GetEnvironmentVariable(KeyGen.SecretVariable) != null) return KeyGen.AskpassMain(args);
            if (args.Any(a => a.Equals("--recover-configuration", StringComparison.OrdinalIgnoreCase)))
            { Unattended = true; return ConfigurationRecovery.Run(); }
            if (args.Any(a => a.Equals("--start-client-agent", StringComparison.OrdinalIgnoreCase)))
            {
                if (!Elevation.IsAdministrator())
                {
                    if (Elevation.Relaunch("--start-client-agent")) return 0;
                    MessageBox.Show("The ssh-agent service was not started: Windows did not give this program administrator rights (User Account Control may be turned off).\n\nStart OpenSSH Server PN Manager as an administrator, or run Start-Service ssh-agent in an administrator PowerShell.",
                        AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 1;
                }
                try { Services.SetStartMode("ssh-agent", "auto"); Services.Start("ssh-agent"); return 0; }
                catch (Exception ex) { Log.Error("Could not start the SSH authentication agent", ex, true); return 1; }
            }
            {
                int ci = Array.FindIndex(args, a => a.Equals("--check", StringComparison.OrdinalIgnoreCase) || a.Equals("/check", StringComparison.OrdinalIgnoreCase));
                if (ci >= 0) { Unattended = true; return RunCheck(ci + 1 < args.Length ? args[ci + 1] : null); }
                int ki = Array.FindIndex(args, a => a.Equals("--keytest", StringComparison.OrdinalIgnoreCase));
                if (ki >= 0) { Unattended = true; return KeyGen.RunKeyTest(ki + 1 < args.Length ? args[ki + 1] : null); }
                int ai = Array.FindIndex(args, a => a.Equals("--authtest", StringComparison.OrdinalIgnoreCase));
                if (ai >= 0) { Unattended = true; return AuthTest.Run(ai + 1 < args.Length ? args[ai + 1] : null); }
                // What an update check finds (0 newest, 2 newer release, 1 error); downloads and installs nothing.
                int uc = Array.FindIndex(args, a => a.Equals("--update-check", StringComparison.OrdinalIgnoreCase));
                if (uc >= 0) { Unattended = true; return Updates.RunCheck(uc + 1 < args.Length ? args[uc + 1] : null); }
                // The scheduled tasks of the Alerts tab (as SYSTEM): --agent watch (every minute), --agent daily (each night); --agent uninstall (the MSI, as SYSTEM, when the package is removed).
                int gi = Array.FindIndex(args, a => a.Equals("--agent", StringComparison.OrdinalIgnoreCase));
                if (gi >= 0) { Unattended = true; return Agent.Run(gi + 1 < args.Length ? args[gi + 1] : ""); }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) => Log.Error("Unhandled UI exception", e.Exception, true);
            AppDomain.CurrentDomain.UnhandledException += (s, e) => Log.Error("Unhandled exception", e.ExceptionObject as Exception, true);

            {
                // --ui-scale 1.5: lay the window out as on a 150% display (with --screenshot, to check layouts).
                int us = Array.FindIndex(args, a => a.Equals("--ui-scale", StringComparison.OrdinalIgnoreCase)); float scale;
                if (us >= 0 && us + 1 < args.Length && float.TryParse(args[us + 1], System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out scale) && scale >= 0.5f && scale <= 4f) Ui.Scale = scale;
                // --theme dark|light: the colours for --screenshot (and the unattended modes), without touching the saved preference.
                int th = Array.FindIndex(args, a => a.Equals("--theme", StringComparison.OrdinalIgnoreCase));
                bool unattended = args.Any(a => a.Equals("--screenshot", StringComparison.OrdinalIgnoreCase) || a.Equals("--uitest", StringComparison.OrdinalIgnoreCase) || a.Equals("--selftest", StringComparison.OrdinalIgnoreCase) || a.Equals("--unittest", StringComparison.OrdinalIgnoreCase));
                if (unattended) Unattended = true; // Prefs then stay in memory
                if (th >= 0 && th + 1 < args.Length && unattended) Prefs.Theme = args[th + 1].ToLowerInvariant();
                Theme.Current = Theme.For(unattended && th < 0 ? "light" : Prefs.Theme);
                int uit = Array.FindIndex(args, a => a.Equals("--uitest", StringComparison.OrdinalIgnoreCase));
                if (uit >= 0) return UiRegressionTests.Run(uit + 1 < args.Length ? args[uit + 1] : Path.Combine(Path.GetTempPath(), "openssh-pn-ui"));
                // Automated UI test: render every tab off-screen to PNG files without touching the desktop.
                int si = Array.FindIndex(args, a => a.Equals("--screenshot", StringComparison.OrdinalIgnoreCase));
                if (si >= 0) { Unattended = true; return RunScreenshots(si + 1 < args.Length ? args[si + 1] : Path.GetTempPath()); }
                int ti = Array.FindIndex(args, a => a.Equals("--selftest", StringComparison.OrdinalIgnoreCase));
                if (ti >= 0) { Unattended = true; return SelfTest.Run(ti + 1 < args.Length ? args[ti + 1] : null, false); }
                int ui = Array.FindIndex(args, a => a.Equals("--unittest", StringComparison.OrdinalIgnoreCase));
                if (ui >= 0) { Unattended = true; return SelfTest.Run(ui + 1 < args.Length ? args[ui + 1] : null, true); }
            }

            // Current packages launch --wizard explicitly. Keep the protected marker for older packages:
            // the elevated restart takes it when server administration was requested.
            StartedByInstaller = WizardRequest.Take(DateTime.Now);
            StartWizard = StartedByInstaller || args.Any(a => a.Equals("--wizard", StringComparison.OrdinalIgnoreCase) || a.Equals("/wizard", StringComparison.OrdinalIgnoreCase));
            bool serverRequested = StartWizard || args.Any(a => a.Equals("--server", StringComparison.OrdinalIgnoreCase));
            ClientMode = args.Any(a => a.Equals("--client", StringComparison.OrdinalIgnoreCase)) || (!serverRequested && !Elevation.IsAdministrator());
            if (ClientMode && Elevation.IsAdministrator())
            {
                Proc.OpenUnelevated(Application.ExecutablePath, "--client");
                return 0;
            }
            if (!ClientMode && !Elevation.IsAdministrator())
            {
                if (Elevation.Relaunch(StartWizard ? "--wizard" : "--server")) return 0;
                MessageBox.Show("OpenSSH Server PN Manager needs administrator rights to control the sshd service, edit the server configuration and manage keys.\n\nRight-click the program and choose \"Run as administrator\".",
                    AppName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return 1;
            }

            Updates.RemoveLeftovers();
            Application.Run(new MainForm(ClientMode));
            return 0;
        }

        private static int RunScreenshots(string dir)
        {
            try
            {
                Directory.CreateDirectory(dir);
                using (var f = new MainForm())
                {
                    f.StartPosition = FormStartPosition.Manual;
                    f.Location = new Point(-20000, -20000);
                    f.ShowInTaskbar = false;
                    f.Show();
                    f.WaitForIdleForTest(); Application.DoEvents();
                    int n = f.TabCount;
                    for (int i = 0; i < n; i++)
                    {
                        f.SelectTabForTest(i);
                        Application.DoEvents();
                        using (var bmp = new Bitmap(f.Width, f.Height))
                        {
                            f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                            bmp.Save(Path.Combine(dir, "tab-" + i + "-" + Regex.Replace(f.TabName(i), @"[^A-Za-z0-9]+", "_") + ".png"), System.Drawing.Imaging.ImageFormat.Png);
                        }
                    }
                    // The Authentication tab with example rules (in the window only, nothing is saved) and the rule dialog.
                    for (int i = 0; i < n; i++) if (f.TabName(i) == "Authentication") f.SelectTabForTest(i);
                    f.ShowAuthExampleForTest();
                    Application.DoEvents();
                    using (var bmp = new Bitmap(f.Width, f.Height))
                    {
                        f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                        bmp.Save(Path.Combine(dir, "authentication-example.png"), System.Drawing.Imaging.ImageFormat.Png);
                    }
                    var sample = new AuthRule { IsGroup = true, Name = "administrators", Methods = new AuthMethods { Password = false, PublicKey = true } };
                    using (var d = new RuleDialog(sample, new List<AuthRule>(), false) { StartPosition = FormStartPosition.Manual, Location = new Point(-20000, -20000) })
                    {
                        d.Show(); Application.DoEvents();
                        using (var bmp = new Bitmap(d.Width, d.Height))
                        {
                            d.DrawToBitmap(bmp, new Rectangle(0, 0, d.Width, d.Height));
                            bmp.Save(Path.Combine(dir, "rule-dialog.png"), System.Drawing.Imaging.ImageFormat.Png);
                        }
                        d.Close();
                    }
                    // The SFTP tab with example SFTP-only accounts (in the window only, nothing is saved) and its rule dialog; the
                    // example rules of the Authentication tab are dropped first, so that tab shows no changes.
                    f.UndoAuthForTest();
                    for (int i = 0; i < n; i++) if (f.TabName(i) == "SFTP") f.SelectTabForTest(i);
                    f.ShowSftpExampleForTest();
                    Application.DoEvents();
                    using (var bmp = new Bitmap(f.Width, f.Height))
                    {
                        f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                        bmp.Save(Path.Combine(dir, "sftp-example.png"), System.Drawing.Imaging.ImageFormat.Png);
                    }
                    var sftpSample = new SftpRule { Name = "partner", Folder = "C:\\SFTP\\%u", ReadOnly = false };
                    using (var d = new SftpRuleDialog(sftpSample, new List<SftpRule>()) { StartPosition = FormStartPosition.Manual, Location = new Point(-20000, -20000) })
                    {
                        d.Show(); Application.DoEvents();
                        using (var bmp = new Bitmap(d.Width, d.Height))
                        {
                            d.DrawToBitmap(bmp, new Rectangle(0, 0, d.Width, d.Height));
                            bmp.Save(Path.Combine(dir, "sftp-rule-dialog.png"), System.Drawing.Imaging.ImageFormat.Png);
                        }
                        d.Close();
                    }
                    // The dialogs around saving, the failed-login list and the setup wizard, with example content.
                    Action<Form, string> shot = (dlg, name) =>
                    {
                        dlg.StartPosition = FormStartPosition.Manual; dlg.Location = new Point(-20000, -20000); dlg.ShowInTaskbar = false;
                        dlg.Show(); Application.DoEvents();
                        using (var bmp = new Bitmap(dlg.Width, dlg.Height)) { dlg.DrawToBitmap(bmp, new Rectangle(0, 0, dlg.Width, dlg.Height)); bmp.Save(Path.Combine(dir, name + ".png"), System.Drawing.Imaging.ImageFormat.Png); }
                        dlg.Close();
                    };
                    var before = "Port 22\n#MaxAuthTries 6\nPasswordAuthentication yes\nSubsystem sftp sftp-server.exe\n";
                    var after = "Port 2222\nMaxAuthTries 4\nPasswordAuthentication yes\nSubsystem sftp sftp-server.exe\nClientAliveInterval 300\n";
                    using (var d = new ChangesDialog("Changes to sshd_config", "Save Port, Max auth tries. This is what changes in C:\\ProgramData\\ssh\\sshd_config.", before, after, "Save")) shot(d, "dialog-changes");
                    using (var d = new KeepSettingsDialog("Listening on 0.0.0.0:2222, [::]:2222; answers SSH-2.0-OpenSSH_for_Windows_10.5 OpenSSH-Server-PN\nThe firewall rule allows port 22 but not 2222: other computers cannot connect there.\nIt offers alice (you): public key, password (Windows authentication).", true, 60, () => new KeyValuePair<string, bool>("", false))) shot(d, "dialog-keep-settings");
                    var t0 = new DateTime(2026, 9, 26, 9, 0, 0);
                    var sources = EventLogs.FailedByAddress(new[] { "sshd: Failed password for root from 203.0.113.50 port 1 ssh2", "sshd: Invalid user oracle from 203.0.113.50 port 2", "sshd: Failed password for admin from 198.51.100.23 port 3 ssh2" }.Select((m, i) => new LogEvent { Time = t0.AddMinutes(i), Message = m }));
                    using (var d = new FailedLoginsDialog(sources, "last 24 hours", "22", new List<string>())) shot(d, "dialog-failed-logins");
                    using (var w = new SetupWizard(22, null, null, () => 1, () => { }, o => null))
                    {
                        w.StartPosition = FormStartPosition.Manual; w.Location = new Point(-20000, -20000); w.ShowInTaskbar = false; w.Show(); Application.DoEvents();
                        for (int p = 0; p < 5; p++)
                        {
                            w.ShowPageForTest(p); Application.DoEvents();
                            using (var bmp = new Bitmap(w.Width, w.Height)) { w.DrawToBitmap(bmp, new Rectangle(0, 0, w.Width, w.Height)); bmp.Save(Path.Combine(dir, "wizard-" + (p + 1) + ".png"), System.Drawing.Imaging.ImageFormat.Png); }
                        }
                        w.Close();
                    }
                    // The key dialogs and the Key generator tab with a key loaded (an example key: nothing is read or written).
                    var sampleKey = new KeyFileInfo
                    {
                        Path = Path.Combine(KeyGen.SshDir, "id_ed25519"), Format = "OpenSSH", Type = "ssh-ed25519", Description = "Ed25519", Encrypted = true, Comment = "alice@SERVER01",
                        Fingerprint = "SHA256:nLrGAJ49fjAqtfX2KJQ+erIZ3xDUDyhJwwz4UolJB18", PublicLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINFhfnIhjngEwHGzCWQanrghnwUez4F1AURuXtiqig8t alice@SERVER01",
                    };
                    using (var d = new KeyExportDialog(sampleKey, x => { })) shot(d, "dialog-key-export");
                    using (var d = new PassphraseChangeDialog(sampleKey, x => { })) shot(d, "dialog-key-passphrase");
                    using (var d = new NewKeyDialog(x => { })) shot(d, "dialog-new-key");
                    for (int i = 0; i < n; i++) if (f.TabName(i) == "Key generator") f.SelectTabForTest(i);
                    f.ShowKeyExampleForTest(sampleKey);
                    Application.DoEvents();
                    using (var bmp = new Bitmap(f.Width, f.Height))
                    {
                        f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                        bmp.Save(Path.Combine(dir, "keygen-example.png"), System.Drawing.Imaging.ImageFormat.Png);
                    }
                    // The Partners tab with example partners, the partner dialog and a password shown once (examples: nothing is created).
                    for (int i = 0; i < n; i++) if (f.TabName(i) == "Partners") f.SelectTabForTest(i);
                    f.ShowPartnersExampleForTest();
                    Application.DoEvents();
                    using (var bmp = new Bitmap(f.Width, f.Height))
                    {
                        f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                        bmp.Save(Path.Combine(dir, "partners-example.png"), System.Drawing.Imaging.ImageFormat.Png);
                    }
                    var samplePartner = new PartnerAccount { Name = "globex-audit", FullName = "Jane Doe", Company = "Globex Audit", ReadOnly = true, Expires = DateTime.Today.AddDays(46) };
                    using (var d = new PartnerDialog(samplePartner, @"D:\SFTP", "jane.doe@example.com", x => { })) shot(d, "dialog-partner");
                    using (var d = new PasswordShownDialog("acme", "Example-Only-7kQ#2mZ", "sftp.example.com", 22, "The partner acme can log in now, with this password, to its folder only.")) shot(d, "dialog-partner-password");
                    // The Alerts tab with example settings (nothing is saved).
                    for (int i = 0; i < n; i++) if (f.TabName(i) == "Alerts") f.SelectTabForTest(i);
                    Application.DoEvents();
                    f.ShowAlertsExampleForTest();
                    Application.DoEvents();
                    using (var bmp = new Bitmap(f.Width, f.Height))
                    {
                        f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                        bmp.Save(Path.Combine(dir, "alerts-example.png"), System.Drawing.Imaging.ImageFormat.Png);
                    }
                    f.Close();
                }
                return 0;
            }
            catch (Exception ex) { Log.Error("Screenshot mode failed", ex, false); try { File.WriteAllText(Path.Combine(dir, "error.txt"), ex.ToString()); } catch { } return 1; }
        }

        private static int RunCheck(string outFile)
        {
            AttachConsole(-1);
            var sb = new StringBuilder();
            int problems = 0;
            try
            {
                sb.AppendLine(AppName + " " + AppVersion + " self-check");
                sb.AppendLine("Elevated:            " + Elevation.IsAdministrator());
                sb.AppendLine("Install folder:      " + Ssh.InstallDir + (Directory.Exists(Ssh.InstallDir) ? "" : "  (missing)"));
                sb.AppendLine("Config folder:       " + Ssh.ConfigDir + (Directory.Exists(Ssh.ConfigDir) ? "" : "  (missing)"));
                sb.AppendLine("sshd version:        " + Ssh.ServerVersion());
                sb.AppendLine("ssh -V:              " + Ssh.ClientBanner());
                foreach (var svc in new[] { "sshd", "ssh-agent" })
                {
                    var st = Services.Status(svc);
                    sb.AppendLine((svc + " service:").PadRight(21) + st.Status + " / " + st.StartMode);
                    if (svc == "sshd" && st.Status != "Running") problems++;
                    if (svc == "sshd" && Services.ChangedSinceStart(st, Ssh.ConfigPath)) sb.AppendLine("".PadRight(21) + "sshd_config was saved after sshd started: restart sshd to apply it");
                }
                var cfg = SshdConfig.Load();
                sb.AppendLine("Port:                " + cfg.EffectivePort);
                sb.AppendLine("Listening:           " + string.Join(", ", Net.Listeners(cfg.EffectivePort)));
                if (Net.Listeners(cfg.EffectivePort).Count == 0) problems++;
                sb.AppendLine("Sessions:            " + Net.Sessions(cfg.EffectivePort).Count);
                var test = Ssh.TestConfig(null);
                sb.AppendLine("sshd -t:             " + (test.Ok ? "OK" : "FAILED: " + test.Output + (Elevation.IsAdministrator() ? "" : "  (host keys are readable by administrators only; run elevated for an accurate result)")));
                if (!test.Ok) problems++;
                var fw = Firewall.Get();
                sb.AppendLine("Firewall rule:       " + (fw == null ? "missing" : (fw.Enabled ? "enabled" : "disabled") + ", profiles " + fw.ProfilesText + ", port " + fw.Ports));
                if (fw == null || !fw.Enabled) problems++;
                sb.AppendLine("Host keys:           " + string.Join("; ", HostKeys.List().Select(k => k.Type + " " + k.Fingerprint)));
                sb.AppendLine("Admin keys file:     " + (File.Exists(Ssh.AdminKeysPath) ? "present, " + Acl.Describe(Ssh.AdminKeysPath) : "not present"));
                sb.AppendLine("Default shell:       " + (DefaultShell.Get() ?? "(cmd.exe)"));
                var auth = AuthConfig.Read(cfg);
                sb.AppendLine("Login methods:       " + auth.Global.Describe() + (auth.Rules.Count > 0 ? "; " + auth.Rules.Count + " rule(s) for users or groups" : "") +
                              (auth.RulesProblem != null ? "; rules section edited by hand (" + auth.RulesProblem + ")" : "") +
                              (auth.OtherMatchSettings.Count > 0 ? "; other Match blocks set login methods too" : ""));
                foreach (var h in Hardening.Run(cfg))
                {
                    sb.AppendLine(("[" + h.Status + "] ").PadRight(8) + h.Name + ": " + h.Detail);
                    // A service running another binary than the installed package is a fault, not a hardening advice.
                    if (h.Status == "WARN" && h.Name.StartsWith("Service binary", StringComparison.Ordinal)) problems++;
                }
                sb.AppendLine(problems == 0 ? "RESULT: OK" : "RESULT: " + problems + " problem(s)");
            }
            catch (Exception ex) { sb.AppendLine("ERROR: " + ex); problems++; }
            Console.WriteLine();
            Console.WriteLine(sb.ToString());
            if (!string.IsNullOrEmpty(outFile)) { try { File.WriteAllText(outFile, sb.ToString()); } catch (Exception ex) { Console.WriteLine("Cannot write " + outFile + ": " + ex.Message); } }
            FreeConsole();
            return problems == 0 ? 0 : 1;
        }
    }
}
