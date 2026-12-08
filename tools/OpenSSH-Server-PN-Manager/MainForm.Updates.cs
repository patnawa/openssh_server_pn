using System;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace OpenSSHServerPNManager
{
    /// <summary>Update check: when the window opens (at most once a day) and with "Check for updates" on the About tab.</summary>
    internal sealed partial class MainForm
    {
        /// <summary>Set when the manager closes so that an update can replace it: no questions in FormClosing.</summary>
        private bool _exitForUpdate;

        /// <summary>
        /// The automatic check: silent when nothing is newer or GitHub cannot be reached (the log says why); asks before
        /// anything is downloaded. Not in the unattended modes, not while the setup wizard opened by the installer runs.
        /// </summary>
        private async Task CheckForUpdatesAtStart()
        {
            if (Program.Unattended || Program.StartWizard || !Prefs.CheckForUpdates || IsDisposed) return;
            if (!Updates.CheckDue(Prefs.LastUpdateCheck, DateTime.UtcNow)) return;
            Prefs.LastUpdateCheck = DateTime.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
            UpdateOffer offer;
            try { offer = await Task.Run(() => Updates.Find()); }
            catch (Exception ex) { Log.Error("Automatic update check", ex, false); return; }
            if (offer == null) { Log.Info("Update check: " + Program.AppName + " is up to date"); return; }
            if (offer.Available.ToString() == Prefs.SkippedUpdate) { Log.Info("Update check: " + offer.Title + " is available; skipped by choice"); return; }
            if (IsDisposed || _busyDepth > 0) return; // asked at the next start instead of in the middle of an operation
            await SafeAsync(() => OfferUpdate(offer, true));
        }

        /// <summary>The About tab's button: always checks, and says so when this is the newest version.</summary>
        private async Task CheckForUpdatesNow()
        {
            var offer = await BgAsync("Checking for updates...", () => Updates.Find());
            Prefs.LastUpdateCheck = DateTime.UtcNow.ToString("O", System.Globalization.CultureInfo.InvariantCulture);
            if (offer == null)
            {
                Status("This is the newest version");
                MessageBox.Show(this, "You have the newest version.\n\n" + CurrentVersionText(), Program.AppName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            await OfferUpdate(offer, false);
        }

        private static string CurrentVersionText()
        {
            Version v; string arch;
            return Updates.InstalledProduct(out v, out arch)
                ? "OpenSSH Server PN " + v + " (" + arch + ") with " + Program.AppName + " " + Program.AppVersion
                : Program.AppName + " " + Program.AppVersion;
        }

        /// <summary>Asks whether to upgrade; on yes downloads, checks and installs, then closes the manager.</summary>
        private async Task OfferUpdate(UpdateOffer offer, bool automatic)
        {
            var what = offer.Kind == UpdateKind.Product
                ? "The package (" + offer.Assets[0] + ") replaces the installed server, client and manager. Its installer stops sshd for a moment and ends open SSH sessions; sshd_config, keys and the manager's settings stay. This window closes while it runs."
                : "The new manager replaces this program file and starts again.";
            var text = "A new version is available: " + offer.Title + "\nInstalled: " + offer.Current + "\n\n" + what +
                "\n\nThe download is checked against the release's SHA256SUMS.txt. The releases are not digitally signed.\n\nRelease notes: " + offer.NotesUrl;
            DialogResult answer;
            if (automatic)
                answer = MessageBox.Show(this, text + "\n\nUpgrade now?\n\nYes: download and install now.\nNo: ask again tomorrow.\nCancel: skip this version.",
                    Program.AppName + ": update", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1);
            else
                answer = MessageBox.Show(this, text + "\n\nUpgrade now?", Program.AppName + ": update", MessageBoxButtons.YesNo, MessageBoxIcon.Information, MessageBoxDefaultButton.Button1);
            if (answer == DialogResult.Cancel)
            {
                Prefs.SkippedUpdate = offer.Available.ToString();
                Status(offer.Title + " skipped; About, Check for updates, still offers it");
                return;
            }
            if (answer != DialogResult.Yes) { Status("Update postponed"); return; }
            if (Prefs.SkippedUpdate == offer.Available.ToString()) Prefs.SkippedUpdate = "";

            if (offer.Kind == UpdateKind.Product && !Elevation.IsAdministrator())
            {
                // The package needs administrator rights, and the download must go to a folder only administrators can change.
                if (MessageBox.Show(this, "Installing the package needs administrator rights. Open OpenSSH Server PN Manager from the Start menu (it asks for them) and choose About, Check for updates.\n\nOpen the release page to download it yourself instead?",
                        Program.AppName, MessageBoxButtons.YesNo, MessageBoxIcon.Information) == DialogResult.Yes)
                    Proc.OpenExternal(offer.NotesUrl);
                return;
            }
            if (!_clientOnly)
            {
                var unsaved = UnsavedTabs();
                if (unsaved.Count > 0 && MessageBox.Show(this, "Changes on " + string.Join(" and ", unsaved) + " are not saved, and the manager closes for the update.\n\nUpdate anyway and lose them?", Program.AppName,
                        MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            }

            var files = await BgAsync("Downloading " + offer.Title + "...", () => Updates.Download(offer));
            if (offer.Kind == UpdateKind.Product)
            {
                await BgAsync("Starting the installer...", () => Updates.StartProductInstall(offer, files));
                Status("The installer of " + offer.Title + " runs; the manager closes");
            }
            else
            {
                var exe = await BgAsync("Replacing the manager...", () => Updates.ReplaceManager(files));
                Process.Start(new ProcessStartInfo(exe, _clientOnly ? "--client" : "--server") { UseShellExecute = false });
                Status(offer.Title + " installed; it starts now");
            }
            Log.Info("Update to " + offer.Title + " (" + offer.Tag + ") started; closing this window");
            _exitForUpdate = true;
            BeginInvoke((Action)Close);
        }
    }
}
