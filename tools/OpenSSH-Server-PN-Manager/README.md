# OpenSSH Server PN Manager

Version **2.3.3** is the current **unsigned regular release**, published **13 October 2026**
and marked **Latest** on GitHub.

**[Download OpenSSHServerPNManager.exe](https://github.com/patnawa/openssh_server_pn/releases/download/release-manager-v2.3.3/OpenSSHServerPNManager.exe)**
and the **[required OpenSSHServerPNManager.exe.config](https://github.com/patnawa/openssh_server_pn/releases/download/release-manager-v2.3.3/OpenSSHServerPNManager.exe.config)**.
Keep both files in the same folder. [Release notes](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.3)
and [SHA256SUMS.txt](https://github.com/patnawa/openssh_server_pn/releases/download/release-manager-v2.3.3/SHA256SUMS.txt).
The same manager is included in the [10.5.9.0 packages](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.9.0).

The release uses the exact GitHub-hosted `manager-tested` branch artifact from source
[6674bc3](https://github.com/patnawa/openssh_server_pn/commit/6674bc3c8e8999e1e22eefba2ce9997723281a74), also embedded in the
product MSIs. Hosted validation passed **315 unit tests, 49 automated GUI checks and
13 installer-fixture checks**; the executable matches the reviewed local build.
SHA-256: `7D29C4F1F2CD70D946D8400DC08E4FED7815B94537DEEC6FDE8269525FB49AA0`.
It is **unsigned and has no cryptographic build attestation**. Linked Actions records,
`build-info.json` and checksums document its build origin without supplying publisher trust.

The [full product run, including Manager validation](https://github.com/patnawa/openssh_server_pn/actions/runs/38365470440),
passed. All native build/unit/crypto/configuration gates and all four installation lanes
(Server 2022, Server 2025, PowerShell 2.0 and Windows 11 ARM64) succeeded. Each installed
manager passed **364/364 self-tests**, actual SYSTEM process-termination recovery and
wizard launch; client-only, authentication, SSH/SFTP and installer lifecycle checks passed.
Signing, actual reboot and GUI-click recovery, other-account UAC/client identity and
manual accessibility/multiple-monitor acceptance remain pending.
See the [follow-up review](../../docs/AUDIT-2026-10-08-FOLLOWUP.md),
[VM validation guide](../../docs/VALIDATION.md) and [release policy](../../docs/RELEASING.md#unsigned-regular-releases).

Version 2.3.3 fixes SFTP option parsing, quoted setting values, transfer archive integrity,
client Host validation, large-number sorting and malformed recovery backup names. New archive
rows use `TextEncoding=2`; older Managers do not understand the new apostrophe encoding.
Use 2.3.3 to read archives it has written. See the [changelog](../../docs/CHANGELOG.md).

The October audit follow-up adds a normal-user client workspace, grouped navigation,
guarded configuration and trust-file edits, persistent restart recovery, incremental
transfer history, notification retries and agent health. Version 2.3.2 corrects what the
[follow-up review](../../docs/AUDIT-2026-10-08-FOLLOWUP.md) of 2.3.1 found: automatic
blocking spares logged-in sessions, `authorized_keys` is parsed as `sshd` parses it, partner
setup writes its rules only, and the setup wizard takes its ports from `sshd -T`. See the
[audit](../../docs/AUDIT-2026-10-08.md) and [changelog](../../docs/CHANGELOG.md).

The historical [Manager 2.3.0 r3 preview](https://github.com/patnawa/openssh_server_pn/releases/tag/preview-manager-v2.3.0-r3)
and [10.5.6.0 r3 preview](https://github.com/patnawa/openssh_server_pn/releases/tag/preview-v10.5.6.0-r3)
remain unchanged prereleases. Their locally built manager passed 162 unit tests and
49 GUI checks, with SHA-256
`86AE48A2D5EBF97D51391A1505E04247C4FCA3A78665E82F7E5DEA75EADA25FD`;
that preview had no hosted build provenance or attestation. Manager 2.2.1 / product
10.5.5.0 are earlier regular releases, retained in the release history.

<img src="icon/app-256.png" alt="OpenSSH Server PN Manager icon: a blue tile with a white key whose head is a terminal showing a >_ prompt" width="96" align="right">

The management console of OpenSSH Server PN, in the spirit of the control panels
that commercial SSH servers ship. One executable, no runtime dependencies beyond the .NET
Framework 4.5 or later that is part of Windows 8 and later (and available for Windows 7 SP1 /
Server 2008 R2). The server packages of 10.5.4.0 and later install it next to `sshd.exe`, with
Start-menu shortcuts; it also runs on its own, from any folder. Works with the packages built by
this repository and with the official Microsoft packages (`%ProgramFiles%\OpenSSH`) as well as the
inbox Windows feature (`%SystemRoot%\System32\OpenSSH`); the install folder is read from the `sshd`
service definition.
Up to version 1.6.0 it was called OpenSSH Server Manager (`OpenSSHServerManager.exe`); version 2.0.0
takes over its preferences, the rules section of the Authentication tab and the firewall block list.

Start with `--client` to manage the desktop user's SSH profiles, known hosts and
agent keys. Profiles support search, repeated identity files, an effective `ssh -G`
preview and SFTP launching. External changes are reported before a save can replace
them. `--server` and `--wizard` request administrator rights for server operations.
The server window opens client work in a separate normal-user process. In a
client-only installation the shared GUI and client shortcut are available without
running server cleanup.

Navigation groups server settings, access, file exchange, client tools and diagnostics.
At narrow widths a grouped selector replaces the sidebar. Alerts keeps its save
controls visible and reports last successful jobs, checkpoint age, backlog, history
gaps, destination delivery failures and blocking deferral. Failed deliveries can be
requeued with the saved transport settings; their original recipients are retained.

![Dashboard](../../docs/images/manager-dashboard.png)

## What it does

| Tab | Functions |
|---|---|
| **Dashboard** | Live status of `sshd` and `ssh-agent` (state, PID, start mode), server version, listening endpoints, active session count and peers, SFTP (on or off, transfers logged, SFTP-only accounts, SFTP sessions open), firewall rule summary, host key fingerprints. One-click Start / Stop / Restart, *Test configuration* (`sshd -t`), *Add my public key*, *Generate missing host keys* (`ssh-keygen -A` with correct ACLs), *Connect* (opens `ssh localhost`), *Setup wizard*, Event Viewer and config folder shortcuts. Says when `sshd_config` was saved after `sshd` started, so a restart is needed. Refreshes every 5 seconds in the background, so the window stays responsive. Restart and Stop ask first and leave connected sessions connected: each runs in its own `sshd-session.exe` process. |
| **Setup wizard** | Offered once at the first start, and opened by the package after a first installation with a window (10.5.4.0 and later); also on the Dashboard, on the Key generator tab, in the menu of the notification area icon, in the Start menu (*OpenSSH Server PN setup wizard*) and with `--wizard`: the port and the network profiles of the firewall rule, a key for you (*Create a key for me* makes one protected by a passphrase, allows it to log in and offers to export it for the computer you connect from; or add the `.pub` file of a key you have), how accounts log in (keep them, administrators with a key only, or everyone with a key only; the key-only choices need a key authorized for you), the recommended settings, and who may log in (`AllowGroups`). The configuration and firewall plan is applied through the usual preview, backup, restart and keep-or-restore question. Explicit *Create/Add key* actions write keys immediately. |
| **Sessions** | Live view of every connection: `sshd-session.exe` PID, owning user, start time, duration, what it does (SFTP, scp, or the shell or command it runs, from the programs the session started) and peer address, IPv4 and IPv6 (resolved through the TCP connection tables). Select one or several; *Disconnect selected* (or Delete) and *Disconnect all* end sessions immediately, with confirmation. Refreshes every 5 seconds. |
| **Settings** | Form-based editing of the directives that matter day to day: port and listen address, empty passwords, allow and deny lists for users and groups, authentication limits and timeouts, connection throttling (`MaxStartups`, `PerSourcePenalties`, exempt list), forwarding and TTY policy, banner, logging destination and level, algorithms, RSA minimum size, PowerShell remoting subsystem, and the default shell (registry). Each field shows the effective value reported by `sshd -T`. A save writes only the fields you changed. `Port` and `ListenAddress` edit the first line and keep the others. The Allow and Deny lists show every line of the file together, because `sshd` adds them up, and a save writes them as one line. A value that `sshd` does not use after the save (an `Include` or a `Match all` block sets it first) is reported, and a note says when the file includes other files. Numbers and name lists are checked as you type. *Backups* compares the backups kept at every save with the current file and restores one. |
| *All editing tabs* | Every save of `sshd_config` (Settings, Authentication, text tab, Hardening, key generator, wizard) shows the changes first, added and removed lines with their context, and can be cancelled. It warns when your own account would be refused afterwards (`DenyUsers`, `AllowUsers`, `DenyGroups`, `AllowGroups`, worked out the way `sshd` does it). It does not write over a file that another program changed after the window read it, unless you say so. After *Save and restart* the server is checked (listening, answering with an SSH banner, the firewall rule admits the port, your access) and you are asked to keep the new settings: without an answer within 60 seconds, or with *Restore*, the previous file comes back and `sshd` restarts with it. A tab with changes not saved shows `*` after its name; closing the window asks first. Long operations run in the background with a progress bar, with explicit asynchronous completion and cancellation for supported reads. |
| **Authentication** | Chooses how accounts log in: **Windows authentication** (the Windows account name and password, checked by Windows), **public key**, and **Kerberos** single sign-on on domain members. With Windows authentication and public key both ticked, either one is enough, or both are required: the key first, then the password. **Rules for single users or groups** override this, in order: the first rule that matches an account applies. *Show its login methods* works out the methods of any account from the settings on the tab, before they are applied, the way `sshd` does; *Ask the running server* shows what the server offers an account. *Apply* warns before you would lock yourself out, then saves with the usual preview, check, backup and keep-or-restore question, and asks the running server which methods it now offers you. See [Login methods](#login-methods). |
| **SFTP** | SFTP on or off (`Subsystem sftp`), transfer logging in the event log, and **SFTP-only accounts and groups**: they transfer files and do nothing else, optionally confined to a folder they see as `/` (`%u` for one folder per account), optionally download only. The first rule that matches an account applies. *Show its SFTP access* works out what the settings mean for any account. *Apply* creates the folders and gives the accounts access, then saves with the usual preview, check, backup and keep-or-restore question. See [SFTP](#sftp). |
| **Partners** | SFTP accounts for people outside the company: each one exchanges files in a folder of its own and does nothing else. *Set up partner accounts* (once) creates three local groups and writes their rules into `sshd_config`; after that, adding, changing or removing a partner never touches `sshd_config` or restarts `sshd`. *New partner* creates the local account with a generated password that is shown once and not stored, its folder, and optionally a last day, download-only access or key-only login. *Edit*, *Reset password*, *Disable* / *Enable* (ends its open sessions), *Unlock*, *Keys* (the partner's public keys), *Delete* (its folder stays unless you tick it), *Open folder*. The list shows contact, company, access, login method, status, last day, last logon and this month's uploads and downloads; *Transfers* opens the transfer history. See [SFTP partners](#sftp-partners). |
| **sshd_config (text)** | Full-text editor for the configuration file with *Validate*, *Save*, *Save and restart*, *Find* (Ctrl+F; F3 and Shift+F3 for the next and previous match) and *Open in Notepad*. |
| **Keys** | `administrators_authorized_keys` and any user's `.ssh\authorized_keys`: list with key type, comment, SHA-256 fingerprint and options; add from file or paste; remove (also with Delete); *Fix permissions* applies the ACL that `sshd` requires (SYSTEM and Administrators, plus the owner for user files) using SIDs, so it works on any Windows language. Every write also makes sure the file's owner is one that `sshd` accepts (the account, SYSTEM or Administrators). Adding and removing keys keeps every other line, comments included. Fingerprints are worked out once per key. |
| **Key generator** | *Generate key pair* creates a key pair: Ed25519 (recommended), ECDSA P-256/384/521, RSA 3072/4096, or the post-quantum ML-DSA-44+Ed25519 (clients need OpenSSH 10.6 or later; with an OpenSSH 10.5 server it is that version's experimental key type). Each key is verified before it is shown: the private key must reproduce the public key, an encrypted key must not open without its passphrase, and only you, SYSTEM and Administrators may read it, which is what ssh requires. The passphrase reaches `ssh-keygen` through `SSH_ASKPASS`, never on a command line, so process auditing cannot record it. An existing key is never overwritten; it is kept under a dated name. *Allow this key to log in* (ticked by default; untick it for a key meant for other servers only) adds the public key to the file `sshd` reads for your account, asked from `sshd -T -C`. A key that is not allowed to log in is shown in orange with the reason: this server refuses it from every computer until *Allow it to log in* adds it. For ML-DSA it offers to enable the algorithm on this server. *Test login with this key* connects to this server with that key only: public key authentication only, host key pinned to this server's keys. *Load key* shows a key you have (OpenSSH, PuTTY `.ppk` or the older PEM format): type and size, format, whether a passphrase protects it, fingerprint, comment, and whether it may log in here; a PuTTY key is converted to an OpenSSH key file first (the `.ppk` file stays). *Change passphrase* changes, adds or removes the passphrase with `ssh-keygen -p` (the old one is checked first; the file comes back as it was if anything fails). *Export* saves a copy for another computer or program: PuTTY `.ppk` version 3 or 2 (PuTTY, WinSCP, FileZilla), OpenSSH private key, OpenSSH public key, or RFC 4716 public key, with the same, a new or no passphrase; every copy is read back and checked before it is kept, and a file already there is kept as a backup. *Allow it to log in* adds a loaded key to your authorized keys. See [Keys for you](#keys-for-you). |
| **Client** | The ssh client of your account, for connections from this computer. The entries of `known_hosts` with their fingerprints: remove them, or *Add a server's keys*, which reads them with `ssh-keyscan` and adds them only after you compared the fingerprints. The `Host` blocks of `%USERPROFILE%\.ssh\config`: add, edit, remove, connect (ssh starts without administrator rights, since your configuration can run commands); other lines of a block are kept, and the file stays readable by you only. The keys in `ssh-agent`: add a key (its passphrase goes through `SSH_ASKPASS`), remove one, start the agent. |
| **Firewall** | Shows the inbound rule for `sshd.exe`; enable or disable it, choose Domain / Private / Public profiles and the port; create the rule if it is missing; remove it. Asks first when the rule would be switched off or would no longer allow the port `sshd` listens on. A rule with several ports keeps its port list; you are asked before a port is added or the list is replaced. Uses the Windows Firewall COM API, not `netsh` text parsing. |
| **Logs** | Events of the *OpenSSH/Operational* event log for the last hour, 24 hours, 7 or 30 days, or all, with a text filter, shortcuts for failed and accepted logins and for SFTP transfers, *Copy selected*, and *Export* to CSV, HTML or text. Reading can be cancelled. Enter or a double-click shows an event in full. *Failed logins by address* groups failed and abandoned logins by client address (count, first and last time, the account names tried) and keeps a firewall block list: *Block selected* adds addresses to one inbound block rule for `sshd`'s ports, *Unblock selected* removes them. This computer's own addresses are refused, and blocking an address that has an SSH connection open warns first. Also the tail of the file log when `SyslogFacility LOCAL0..7` is used. |
| **Alerts** | What runs while the window is closed, as two scheduled tasks that run the manager as SYSTEM: e-mail (SMTP with STARTTLS, optional login) and a webhook (Microsoft Teams Workflows, or `{"text": ...}` for Slack, Mattermost and others) when `sshd` stops or runs again, when failed logins pile up, when a partner's files arrive (to the people set for that partner), when the disk of the partners' folders runs low, and a monthly transfer report; automatic blocking of addresses with many failed logins (1 hour, then 24 hours, then 7 days), with a list of addresses never blocked; the incremental transfer archive. *Send a test e-mail* and *Send a test* check the settings. See [Alerts and automatic blocking](#alerts-and-automatic-blocking). |
| **Hardening** | 28 checks with OK / WARN / INFO results, 29 with SFTP-only accounts. Service, firewall and host keys; the binaries both services run; a security audit (only administrators can change the program folder, `sshd_config`, the logs, the registry key behind `DefaultShell` and the two services, and nobody else can read the private host keys); whether SSH is reachable on a network that is currently public; whether a Windows password alone is enough although administrator keys exist; keyboard-interactive; `MaxAuthTries`, penalties, throttling, idle timeout, login grace time, minimum RSA size, log level, algorithms, login restriction, banner, forwarding, SFTP (its program exists, transfers are logged) and the folders of SFTP-only accounts. *Fix selected* (or Enter on a warning) fixes the selected warnings: settings in one save with the preview and one restart; the service, host keys, key file permissions and public-network exposure each after a question. Login methods, login restrictions and SFTP open their tab instead of being changed. *Apply recommended settings* sets the idle timeout, `MaxAuthTries 4`, `LoginGraceTime 60`, `RequiredRSASize 2048`, `LogLevel VERBOSE` and `KbdInteractiveAuthentication no`. *Export report* writes the checks as CSV, HTML or text. |
| **About** | Product, version, publisher and licence, paths and versions of the server, the manager's own log file, links to this project's website, updates and support, *Copy details* (the lines above, for a problem report), *Check for updates* (see [Updates](#updates)), and the preferences of your account (`HKCU\Software\OpenSSH Server PN Manager`): the update check when the manager opens, appearance (like Windows, light or dark; high contrast always uses its own colours), the preview before a save, the keep-or-restore question after a restart, the icon in the notification area, minimizing to it, and when failed logins cause a notification. |

Keyboard: Ctrl+S saves the tab shown, F5 refreshes it, Ctrl+1 to Ctrl+9 open the tabs, Ctrl+F
finds in the `sshd_config` text, Enter opens the selected item of a list and Delete removes it.
Lists sort by a click on a column header, except the rules of the Authentication tab and the
hosts of the client configuration, whose order decides which one applies.

The icon in the notification area shows whether `sshd` runs and how many connections it has, and
has a menu to open the window, start, stop or restart `sshd`. It notifies when `sshd` stops
without the manager stopping it, and when failed logins cross a threshold (10 within 5 minutes by
default; the manager must be running for that). The Alerts tab sends alerts while it is closed.

![Keep the new settings?](../../docs/images/manager-keep-settings.png)

## Login methods

![Authentication tab with two example rules](../../docs/images/manager-authentication.png)

| On the Authentication tab | Written to `sshd_config` |
|---|---|
| Windows authentication | `PasswordAuthentication yes` or `no`. Windows checks the password (`LogonUser`), so the account's password, lockout and expiry policies apply |
| Public key | `PubkeyAuthentication yes` or `no` |
| Kerberos single sign-on | `GSSAPIAuthentication yes` or `no`. It needs an Active Directory domain, so the box is greyed out on a workgroup computer |
| Either one is enough | `AuthenticationMethods` left at its default, `any` |
| Both are required | `AuthenticationMethods publickey,password`. With Kerberos also ticked, `publickey,password gssapi-with-mic`: Kerberos stays a method on its own |
| Always, when you apply | `KbdInteractiveAuthentication no`. OpenSSH for Windows has no keyboard-interactive back end: a server that offers the method refuses it at once, and each attempt counts against `MaxAuthTries`, so a client with several keys can be cut off before its password prompt |

Rules are `Match User` and `Match Group` blocks in one marked section. The section goes before
any other `Match` block, so the rules take precedence, and ends with `Match all`:

```
# Login methods by user and group, managed on the Authentication tab of OpenSSH Server PN Manager.
# The first rule that matches an account applies; all other accounts use the methods set above.
Match Group administrators
	PasswordAuthentication no
	PubkeyAuthentication yes
	GSSAPIAuthentication no
	AuthenticationMethods any
Match User backup
	PasswordAuthentication yes
	PubkeyAuthentication yes
	GSSAPIAuthentication no
	AuthenticationMethods publickey,password
Match all
# End of login methods by user and group.
```

- Every rule sets all four keywords, so the first rule that matches an account decides for it.
- The rule dialog suggests local accounts and groups and checks that the name exists. It stores
  the name the way `sshd` compares it: lower case, `name` for local accounts and built-in groups,
  `DOMAIN\name` for domain accounts. Well-known groups such as *Everyone* are refused, because
  `sshd` matches only local, built-in and domain groups.
- A section edited by hand in a way the tab does not write is left alone, and the tab says why.
  `Match` blocks elsewhere in the file that set login methods are listed as a warning.
- *Show its login methods* runs `sshd -T` for the account against the settings on the tab. For
  another account, when the configuration has a `Match Group` block (the default one has), it runs
  `sshd` as SYSTEM through a one-off scheduled task. Run by an administrator, `sshd` cannot see
  another account's groups and would skip every group rule.
- *Apply* asks first. The question includes a warning, with *No* as the default, when your own
  account would be left without a method that works, for example public key only while no key is
  authorized for you.

![Rule dialog](../../docs/images/manager-rule-dialog.png)

## SFTP

![SFTP tab with two SFTP-only accounts](../../docs/images/manager-sftp.png)

| On the SFTP tab | Written to `sshd_config` |
|---|---|
| SFTP | `Subsystem sftp sftp-server.exe`, or no `Subsystem sftp` line. SFTP-only accounts need it, so it cannot be switched off while there are some |
| Log file transfers | `-l INFO` for `sftp-server` (on the subsystem and on every SFTP-only rule). The *OpenSSH/Operational* event log then has a line for each file opened and closed with the bytes read and written, each rename, removal and new folder, and each refused request, with the account. *SFTP transfers* on the Logs tab shows them. Without it, `sftp-server` logs errors only |
| SFTP-only account or group | A `Match User` or `Match Group` block with `ForceCommand internal-sftp`: no shell, no commands. Terminals and every kind of forwarding are switched off (`PermitTTY`, `AllowTcpForwarding`, `AllowAgentForwarding`, `AllowStreamLocalForwarding`, `PermitTunnel`, `X11Forwarding no`) |
| Confine to a folder | `ChrootDirectory`, a path with a drive letter; `%u` is the account name as `sshd` spells it (`domain\name` for a domain account), `%h` its profile folder. The account sees the folder as `/` and cannot leave it: `cd ..`, `/../..` and drive letters lead nowhere. Without a folder, `ChrootDirectory none`: the account reaches the disks as its Windows permissions allow |
| Download only | `-R` for `internal-sftp`: uploads, renames, removals and new folders are refused |

The rules are one marked section, like those of the Authentication tab, before the other `Match` blocks, so
the first rule that matches an account decides:

```
# SFTP-only accounts, managed on the SFTP tab of OpenSSH Server PN Manager.
# The first rule that matches an account applies. These accounts transfer files only: no shell, commands, terminal or forwarding.
Match User partner
	ForceCommand internal-sftp -l INFO
	ChrootDirectory C:\SFTP\%u
	PermitTTY no
	AllowTcpForwarding no
	AllowAgentForwarding no
	AllowStreamLocalForwarding no
	PermitTunnel no
	X11Forwarding no
Match Group "sftp readers"
	ForceCommand internal-sftp -l INFO -R
	ChrootDirectory D:\Published
	...
Match all
# End of SFTP-only accounts.
```

- On Windows, `internal-sftp` runs `sftp-server.exe` of the install folder, and `ChrootDirectory`
  applies to SFTP sessions only; the forced `internal-sftp` makes sure there is no other kind.
  Other commands get *This service allows sftp connections only.*
- *Apply* creates the folder of a user rule (with `%u` and `%h` worked out; `%h` only at the start)
  and of a group rule with one shared folder, with SYSTEM and Administrators in full control and the
  account or group with modify rights (read rights for download only); other accounts get no access
  to a new folder. Parent folders it has to create (`C:\SFTP` for `C:\SFTP\%u`) are for SYSTEM and
  Administrators only, so no account can create the folder of another one next to its own. An
  existing folder keeps its permissions and only gets the account or group added; the question
  before *Apply* names its owner when that is another account, and the other accounts that can open
  it. A group rule with `%u` needs one folder per member, which the tab does not create.
- *Apply* warns, with *No* as the default, when the rules make your own account SFTP-only (a rule
  for a group such as Users covers administrators too).
- *Show its SFTP access* works out, with `sshd -T`, what the settings on the tab mean for an account:
  SFTP-only or not, download only, and the folder it sees as `/` (and whether it exists).
- A section edited by hand in a way the tab does not write is left alone, and the tab says why.
  `ForceCommand` and `ChrootDirectory` elsewhere in the file are listed as a note.
- Subsystem names follow sshd's case-sensitive matching, including quoted names. Disabling SFTP
  removes every matching definition in the main file, so a duplicate cannot reactivate it.
  The logging toggle understands grouped flags, option arguments and `--`; other options are kept.
  Unsupported command options require a text edit when changing logging. An unchanged custom
  subsystem command stays intact when editing account rules.
- Speed: the client chooses the cipher. With LibreSSL's AES-NI code in use (10.5.3.0 and later),
  `aes128-gcm@openssh.com` and `aes256-gcm@openssh.com` move files over SFTP about 3.5 times as fast
  as with the 10.5.2.0 packages, and two to three times as fast as `chacha20-poly1305@openssh.com`, the first
  choice of OpenSSH clients. WinSCP and FileZilla use AES by default; with `sftp` and `scp`, tick
  *Faster transfers* on the SFTP tab (Manager 2.6.0 and later) or add
  `-c aes128-gcm@openssh.com`. [docs/SFTP-PERFORMANCE.md](../../docs/SFTP-PERFORMANCE.md) has the measurements, the
  settings for each client and a speed test.

## SFTP partners

The Partners tab is for exchanging files with customers, suppliers and auditors: each partner gets
a local account that can use SFTP only, in a folder of its own, and nothing else on the server.

![Partners tab with example partners](../../docs/images/manager-partners.png)

**Set up partner accounts** is done once. It creates three local groups and writes their rules,
first in the sections of the SFTP and Authentication tabs, with the usual preview, backup, restart
and keep-or-restore question:

| Group | Rule |
|---|---|
| `SFTP-Partners` | SFTP only, confined to `<folder>\%u`, upload and download |
| `SFTP-Partners-ReadOnly` | The same, download only (`-R`) |
| `SFTP-Partners-KeyOnly` | Public key only; the other partners log in with their Windows password, or with a key when they have one |

```
Match Group sftp-partners-readonly
	ForceCommand internal-sftp -l INFO -R
	ChrootDirectory D:\SFTP\%u
	AuthorizedKeysFile __PROGRAMDATA__/ssh/partner_keys/%u
	PermitTTY no
	...
Match Group sftp-partners
	ForceCommand internal-sftp -l INFO
	ChrootDirectory D:\SFTP\%u
	AuthorizedKeysFile __PROGRAMDATA__/ssh/partner_keys/%u
	...
```

The setup also switches SFTP and transfer logging on, and adds the groups to `AllowGroups` when
the file has one. The rules of other accounts and groups stay, after these. After the setup,
adding, changing or removing a partner changes the account, its groups, its folder and its keys,
never `sshd_config`, and `sshd` keeps running.

- **New partner.** Account name (letters, digits, `-`, `_` and `.`; it also names the folder),
  contact name, company, upload and download or download only, password or public key only, and
  optionally the last day it can log in and who is told when its files arrive. The account's
  password never expires and cannot be changed by the partner (over SFTP it could not anyway), and
  the account is hidden from the Windows sign-in screen. The folder is made with access for the
  partner alone (and SYSTEM and Administrators).
- **The password** has 20 characters (capitals, small letters, digits and symbols, none that is
  easy to confuse, such as `I`, `l`, `1`, `O` and `0`) from a cryptographic random source. It is
  shown once, with *Copy password* and *Copy login details* (server, port, account), and is not
  stored anywhere. *Reset password* makes a new one, which also ends a lockout.
- **Keys.** A partner's public keys are in `%ProgramData%\ssh\partner_keys\<account>`, which only
  administrators can change; the partner cannot add keys of its own. *Keys* adds them from a file
  or pasted text, removes them, and refuses a private key.
- **The last day.** The account can log in until the end of that day (Windows' account expiry).
- **Disable** and **Delete** end the partner's open sessions. *Delete* removes the account, its
  profile and its keys; its folder stays unless you tick *Also delete its folder*.

![Partner dialog](../../docs/images/manager-partner-dialog.png) ![A new password, shown once](../../docs/images/manager-partner-password.png)

**Transfer history.** `sftp-server` writes every file opened and closed (with the bytes read and
written), every rename, removal and new folder, and every refused request to the *OpenSSH/Operational*
event log. *Transfers* on the Partners tab lists them by period (today, yesterday, the last 7 days,
this month, last month, the last 30 or 365 days) and account, with the client address, and exports
them as CSV or as an HTML report with totals per account. The setup enlarges the event log to
100 MB (*Keep more history* in that window does the same on a server set up earlier); with the
Alerts tab switched on, both Watch and Daily advance a shared checkpoint and keep transfers in
`%ProgramData%\ssh\transfers\transfers-<yyyy-MM>.csv` for 365 days, so the history
retains events already collected when the event log is cleared or full. Missing events
are reported as a history gap; events lost before collection cannot be recovered. A CSV cell that starts with `=`, `+`, `-` or
`@` gets a `'` first, so that a spreadsheet does not run a file name as a formula.
New CSV files add a `TextEncoding` column with value `2`: a literal leading apostrophe is
doubled, allowing the Manager to recover it separately from a formula escape. Older seven-
and eleven-column archives remain readable and are upgraded when the month is next written;
their original ambiguous apostrophes cannot be reconstructed. Archive updates reject damaged
headers, incomplete rows and invalid event identifiers, preserving the original file for repair.
Earlier Manager versions do not decode the new apostrophe encoding.

## Alerts and automatic blocking

![Alerts tab with example settings](../../docs/images/manager-alerts.png)

With the box at the top of the Alerts tab ticked, *Save* sets up two scheduled tasks in the folder
*OpenSSH Server PN Manager* of Task Scheduler; both run the manager as SYSTEM:

| Task | Runs | Does |
|---|---|---|
| `Watch` | Every minute, and at startup | Advance and archive the journal; retry queued notifications; check service transitions, failed logins, automatic blocking, partner uploads and free disk space (once an hour) |
| `Daily` | Each night at 00:30:30 (00:30 for tasks registered before 2.3.2) | Advance and archive the journal; retry queued notifications; prune history; on the 1st, prepare the monthly report to the admins (HTML, with the transfers as a CSV attachment) |

There is no separate Windows service for these jobs. A pending configuration restart also
uses an independent recovery task, even if alerts are off. The alert tasks run the manager
installed next to `sshd.exe` (10.5.4.0 and later). Where there is
none, the manager copies itself to `%ProgramFiles%\OpenSSH Server PN Manager`, where only
administrators can change it, since the tasks run it as SYSTEM; once a package installs the
manager, the next run moves the tasks to that one. Uninstalling the package removes the tasks and
that copy.

- **E-mail.** An SMTP server with STARTTLS (port 587, with a login; Gmail needs an app password),
  or port 25 without a login to a relay or a Microsoft 365 connector that accepts the server's
  address. Implicit TLS (port 465) is not supported by .NET's mail client.
- **Webhook.** A Microsoft Teams Workflows address gets an Adaptive Card; the text format sends
  `{"text": "..."}`, which Slack, Mattermost and many others accept.
- **Alerts.** `sshd` stopped and running again; failed logins piling up (a number within the time
  counted for blocking, from all addresses together; at most one alert in 15 minutes) and each
  address blocked; the files of a partner, one message per partner per 5 minutes, to the addresses
  set in its dialog, else to the admins; free space on the drive of the partners' folders below a
  percentage (once a day).
- **Automatic blocking.** An address with at least 10 failed logins within 10 minutes (both
  numbers can be changed) goes into the firewall block rule of the Logs tab: for 1 hour, then 24
  hours, then 7 days when it is blocked again within a week. A login with an account name that does
  not exist counts twice, since `sshd` logs it twice. Never blocked: the addresses and networks on
  the allow list (`203.0.113.0/24`, IPv4 and IPv6), this computer, and addresses that have a
  logged-in SSH session. A session's address comes from the login `sshd` recorded for it
  ("Accepted ... from *address* port *n*") while that connection is still open; the TCP table
  cannot tell, since the listening `sshd.exe` owns every connection. Logins found are kept in
  `session-logins.ini`, because the OpenSSH event log overwrites them during long sessions; when a
  session's login is not known, blocking waits and agent health says why. The Logs tab lists the
  blocked addresses and unblocks them; a manual block or unblock there takes the address out of
  the agent's schedule, so a block you made never expires by itself.
- **Secrets.** The settings are in `%ProgramData%\ssh\manager\alerts.ini`, which only SYSTEM and
  Administrators can open; the SMTP password and the webhook address (it works as a password) are
  encrypted there with DPAPI for this computer. The agent's log is `agent.log` in the same folder
  (*Open the agent log*).

## Keys for you

The Key generator tab, and *Create a key for me* in the setup wizard, look after the keys of the
account that runs the manager: the keys you log in with, to this server or to others.

![Key generator with a key loaded](../../docs/images/manager-keygen.png)

- **Create.** *Generate key pair* (or *Create a key for me* in the wizard, which also allows the key
  to log in here and then offers to export it). Every key is checked with `ssh-keygen` before it
  is shown.
- **Load.** *Load key* reads OpenSSH keys, PuTTY `.ppk` files (versions 2 and 3) and the older PEM
  files. It needs no passphrase to show a key, since the public part is stored in the clear (a PEM
  key without its `.pub` file is the exception). A PuTTY key is converted to a new OpenSSH key file
  with the same passphrase, so that `ssh`, `scp`, `sftp` and this program can use it; the `.ppk`
  file stays as it is.
- **Change the passphrase.** Changes, adds or removes it with `ssh-keygen -p`. The key stays the
  same, so servers that accept it still do. A wrong current passphrase is refused before anything
  is written, and the file comes back byte for byte (with its permissions) if anything fails.
- **Export.** Saves a copy for another computer or program, with the key's passphrase, a new one,
  or none:

| Format | For |
|---|---|
| PuTTY `.ppk` version 3 | PuTTY 0.75 and later, WinSCP, FileZilla. With a passphrase: Argon2id (8 MiB, 24 passes) and AES-256, as PuTTYgen writes it |
| PuTTY `.ppk` version 2 | Older versions of PuTTY, WinSCP and FileZilla, and other programs that read `.ppk` files |
| OpenSSH private key | `ssh`, `scp` and `sftp` on Windows, Linux and macOS. With a passphrase: `bcrypt_pbkdf` and AES-256-CTR, as `ssh-keygen` writes it |
| OpenSSH public key | The `authorized_keys` file of a server |
| RFC 4716 public key | Servers that ask for the SSH2 format |

Where a `.ppk` file goes: PuTTY, *Connection > SSH > Auth > Credentials*; WinSCP, *Advanced >
SSH > Authentication*; FileZilla, the Site Manager with the logon type *Key file*.

![Export dialog](../../docs/images/manager-key-export.png) ![Setup wizard: a key for you](../../docs/images/manager-wizard-key.png)

How the key material is kept safe:

- Conversions happen in memory; a private key is never written to a temporary file without its
  passphrase. Keys in a format the manager does not read itself (PEM, or an OpenSSH key encrypted
  with another cipher) are first rewritten by `ssh-keygen`, with the same passphrase, as a copy in a
  folder only your account can open.
- Every file is read back and checked before it is kept: OpenSSH files with `ssh-keygen` (the same
  public key; it opens with the new passphrase and not without it), `.ppk` files by decrypting them
  again.
- A new private key file has the permissions ssh requires (your account, SYSTEM and
  Administrators) from its creation. A file already at the target is kept as `.bak-<date>`.
- A USB stick formatted with FAT32 or exFAT keeps no file permissions: an export there works, and
  the manager says that anyone who has the stick can read the file (protected only by its
  passphrase). Delete it from the stick once it is copied.
- A `.ppk` passphrase is limited to ASCII letters, digits, spaces and symbols, since PuTTY may read
  other characters differently. A PEM key is read from the key itself, with its passphrase, never
  from a `.pub` file next to it. Key files that ask for more than 2,000 `bcrypt_pbkdf` rounds, or
  for Argon2 settings beyond 256 MiB (or 16 GiB times passes), are refused rather than worked on
  for minutes.
- Checked against the programs themselves, with PuTTY 0.85 and WinSCP 6.5.7: every `.ppk` file the
  manager writes (Ed25519, ECDSA P-256, P-384 and P-521, RSA; versions 2 and 3; with and without a
  passphrase) logs in with WinSCP, and those without a passphrase with PuTTY's `plink` too. The
  `.ppk` files WinSCP's converter makes give back the key byte for byte, and `ssh` logs in with
  the OpenSSH file converted from them.

## Safety design

- The manifest uses `asInvoker`. Client work runs as the desktop user; `--server` and
  `--wizard` explicitly relaunch with a UAC prompt when necessary. Client commands
  opened from an elevated window use the desktop user's token and environment. When the desktop
  itself has a full administrator token of the same account (the built-in Administrator on
  Windows Server, or UAC switched off), client work runs with a reduced standard-user token of
  that account instead of being refused. Elevation with *another* account's credentials is not
  supported for client work: open *OpenSSH Client PN* from the Start menu in that user's session.
- Every configuration save is written to a temporary candidate first and validated with
  `sshd -t -f`. Only a configuration that `sshd` accepts replaces the live file. The new file is
  staged next to `sshd_config` with the original owner, group, access rules, streams and
  supported metadata. New bytes are flushed before a same-directory rename replaces the file;
  failures do not fall back to overwriting it in place. Read-only files, reparse points and
  metadata that cannot be preserved are refused. The previous file is kept as
  `sshd_config.bak.<date>-<time>` (a second save within the same second gets `-2`); the newest 50
  backups are kept.
- A save is refused, with a question, when `sshd_config` changed on disk after the window read it
  (SHA-256 of the file as read), so an edit made meanwhile in Notepad is not silently undone.
- Before a save, the changes are shown, and a warning comes when the account running the manager
  would be refused by `AllowUsers`, `DenyUsers`, `AllowGroups` or `DenyGroups`.
- *Save and restart*: if `sshd` does not start, the previous file is put back and `sshd` started
  again, without a question; the file that failed is kept as a backup. If it starts, the server is
  checked and you are asked to keep the new settings. Without an answer within 60 seconds (the
  time can be changed, and the question switched off, under About), the configuration `sshd` ran
  before this restart comes back (a file saved meanwhile without a restart stays among the
  backups), like the display settings of Windows: a setting that locks you out also keeps you from answering
  remotely. Restarts from the Dashboard or the tray that apply a saved file `sshd` has not run go
  through the same confirmation. A recovery that cannot finish (the file was edited meanwhile, or
  `sshd` does not start even with the previous settings) is shown when the manager starts and when
  a save is refused because of it, with *Restore now* and *Keep the files as they are*. The protected recovery journal and SYSTEM task survive closure of the GUI.
  The task is armed before restart and associated firewall mutations; it also runs after
  a reboot. Recovery preserves the prior file bytes and firewall scope, and refuses to
  overwrite a conflicting external edit. Included file contents and glob membership are
  checked; Include files themselves are not rewritten by rollback.
- Destructive actions (stop, restart, remove key, remove or switch off the firewall rule, reset to
  defaults, block an address) ask for confirmation. Nothing runs without a visible result in the
  status bar.
- Operation failures are reported and written to
  `%LocalAppData%\OpenSSH Server PN Manager\manager.log`.
- Firewall, ACL and service operations use Windows APIs (COM, `System.Security.AccessControl`,
  `ServiceController`) rather than parsing localized command output.
- Port changes offer to add the new port to the firewall rule; the old port is closed only when the new settings are kept, and a rolled-back restart also puts the rule back.

## Updates

When the window opens, at most once a day, the manager looks at the project's GitHub releases
(`api.github.com`, the list of releases; nothing about this computer is sent but the program name and
version in the User-Agent). Drafts and prereleases are ignored. When there is a newer regular release it
asks: *Yes* downloads and installs it, *No* asks again the next day, *Cancel* skips that version until
a newer one comes out. *Check for updates* on the About tab checks at once and offers a skipped version
too. The check is switched off with the first preference on the About tab. Nothing is downloaded or
installed without a *Yes*.

| Manager | What is updated |
|---|---|
| Installed by the package (in the install folder next to `ssh.exe`) | The package of the installed architecture (`OpenSSH-Win64`, `-Win32` or `-ARM64-v<version>.msi` of the newest `release-v` release), which also installs the matching manager. It is saved in a new folder under `%ProgramData%\ssh\manager\updates` that only SYSTEM and Administrators can change, and Windows Installer starts with its window and a log (`install.log` there); the manager closes. Like any upgrade, the installation stops sshd for a moment and ends open SSH sessions; `sshd_config`, keys and the manager's settings stay. Needs administrator rights: the client workspace points to the release page instead |
| Any other folder | The executable and its `.exe.config` of the newest `release-manager-v` release take the place of the running ones, which are kept as `*.old` until the next start, and the manager starts again. When a file cannot be replaced, the previous ones are put back |

Every downloaded file must match its line in the release's `SHA256SUMS.txt`, downloaded over HTTPS from
the same release (redirects only to HTTPS); otherwise nothing is installed. The releases are not
digitally signed, so this proves that the file is the one published with the release, not who
published it: an update is as trustworthy as a download from the release page.

## Command line

| Command | Purpose |
|---|---|
| `OpenSSHServerPNManager.exe` | Start the client workspace for a normal user, or server administration when already elevated |
| `OpenSSHServerPNManager.exe --client` | Open the desktop user's client workspace |
| `OpenSSHServerPNManager.exe --server` | Open server administration, requesting elevation if needed |
| `OpenSSHServerPNManager.exe --wizard` | Open server administration and its setup wizard, requesting elevation if needed; used explicitly by the installer and wizard shortcut |
| `OpenSSHServerPNManager.exe --uitest <folder>` | Run off-screen scale, navigation, keyboard, accessibility-property and layout checks against scratch configuration; save the report and PNG evidence |
| `OpenSSHServerPNManager.exe --recover-configuration` | Internal scheduled recovery entry point; reads the protected pending transaction |
| `OpenSSHServerPNManager.exe --agent watch` \| `daily` | What the scheduled tasks of the Alerts tab run, as SYSTEM: the checks of every minute, and those of each night. Writes to `%ProgramData%\ssh\manager\agent.log` |
| `OpenSSHServerPNManager.exe --agent uninstall` | What the package runs, as SYSTEM, when the Server feature is removed: deletes those tasks, their Task Scheduler folder, and the copy of the manager made for them |
| `OpenSSHServerPNManager.exe --agent open-wizard` | What the package runs, as SYSTEM, during a first installation with a window: leaves a request in `%ProgramData%\ssh\manager`, which the next start of the manager with administrator rights within 15 minutes takes, opening the setup wizard |
| `OpenSSHServerPNManager.exe --update-check [report.txt]` | Print what an update check finds (see [Updates](#updates)): the installed package or this manager, and a newer regular release if there is one. Downloads and installs nothing. Exit code 0 when this is the newest version, 2 when a newer one exists, 1 when GitHub could not be read |
| `OpenSSHServerPNManager.exe --check [report.txt]` | Print a status report (services, listeners, config test, firewall, host keys, hardening checks); exit code 0 when healthy. A service that runs the in-box binary instead of the installed package counts as a problem |
| `OpenSSHServerPNManager.exe --unittest [report.txt]` | Run the unit regression suite: the program logic alone (the package's request for the setup wizard; partners: generated passwords, account names, the rules the setup writes and reads back, `AllowGroups`, the partner dialog, the last day; transfers from `sftp-server` events with the client address, CSV that spreadsheets do not run as formulas, the report and its periods; alerts: networks and the allow list, settings with their secrets sealed, the blocking plan with longer blocks for repeat offenders, uploads batched per partner, an e-mail and a webhook sent to test servers on 127.0.0.1; key files in the OpenSSH and PuTTY formats with the test vectors of RFC 9106 and OpenBSD and keys made by `ssh-keygen` and WinSCP, damaged, tampered and crafted files, an export that must not lose the file at its place, the passphrase answers for `ssh-keygen -p`, SFTP settings, rules and folders, the rules and preferences of the earlier name, the activity of sessions, the file properties, config editing, comments after values, repeated and cumulative keywords, `ListenAddress` ports, `Include`, backups and guarded atomic replacement, changes on disk, differences between texts, the access check as `sshd` decides it, failed-login messages, the firewall block list, login-method rules, quoting of names as `sshd` reads them, including 5,000 random names, key parsing, the ssh client files, exports, hardening fixes, themes), using scratch storage and local test servers, with some read-only installed-component probes. It does not mutate live configuration, services, firewall rules or keys. Needs no administrator rights: the executable has an asInvoker manifest. CI runs these on every push that changes the manager or its workflow |
| `OpenSSHServerPNManager.exe --selftest [report.txt]` | Run the unit tests plus integration tests against the installed server. Window tests open the main window off-screen on a scratch `sshd_config` (unsaved changes, refused saves, a save that keeps other `Port` lines and joins the `AllowUsers` lines, a save refused because the file changed meanwhile, SFTP changes kept until Apply, reloads, fields checked as you type, the changes shown before a save, the dark and light palettes, text that does not fit at 100% and 150% on a 1024 x 768 screen, names for screen readers, the background refresh); a firewall test adds a disabled rule of its own and removes it. Also: config validation, login-method rules and their effect as `sshd -T` reports it, SFTP-only rules as `sshd -T` reads them, rule names with `'` and `\` against `sshd -T` (a configuration and host key of its own), account names, `sshd -T` as SYSTEM, the lock-out warning, key ACLs, key generation of every type through `SSH_ASKPASS`, changing, adding and removing a passphrase, export in every format and import from `.ppk` for every type PuTTY uses, a PEM key, the key dialogs filled in and confirmed as a user would (a wrong passphrase refused, then accepted), security audit probes, APIs. The live configuration, keys and service are not modified. Without administrator rights, the tests that read the live host keys or the security of the service fail and the ones that need them are skipped |
| `OpenSSHServerPNManager.exe --keytest [report.txt]` | End-to-end key test against this server: for every key type, with and without a passphrase, generate a key, authorize it for the current account, log in with it and remove it; then check that a wrong passphrase and an unauthorized key are refused. Keys that went through `.ppk` version 3 (Ed25519) and version 2 (RSA) and were converted back must log in too. Experimental types the server does not accept are reported as skipped. The `authorized_keys` file is restored byte for byte afterwards |
| `OpenSSHServerPNManager.exe --authtest [report.txt]` | End-to-end test of the Authentication, SFTP, Partners and Alerts tabs with real logins. Nine login-method settings: Windows authentication only, public key only, either one, both required, a group rule, a user rule, rule order, a rule for another group, Kerberos offered. Four SFTP settings, with real transfers: SFTP for all accounts (8 MiB up and down, byte for byte; commands still run), an SFTP-only account confined to its folder (upload, new folder, rename and download work and land in the folder; `cd ..`, `/../..`, a drive letter and an upload outside are refused; commands are refused), a download-only SFTP-only group with a shared folder, and SFTP off. Five partner tests, with partner groups of their own: a partner with a password (a key that is not its own and commands are refused; an upload with `scp` lands in its folder), a key-only partner with download only (its key downloads; an upload, leaving the folder and its password are refused), disable and enable, the last day and a new password (the old one is refused), access changed to download only, and delete (the folder stays unless asked). Four agent tests: an address (from TEST-NET-1) blocked after its failed logins and unblocked by the Watch run when its time is up, the partner test's transfers archived once, a uniquely named isolated event-log probe run by Task Scheduler as SYSTEM, and cleanup of that probe while preserving the operational watcher, daily and recovery tasks. Each setting is written the way the tab writes it into a copy of `sshd_config` and served by a temporary `sshd` service on 127.0.0.1, on a free port. A temporary local account (random name and password, member of Users) logs in with its password, its key and both; wrong passwords must be refused. The live `sshd`, its configuration and its keys are not touched. The service, the accounts, the test's partner groups and the test folder are removed at the end. The account's profile stays loaded, because `sshd` does not unload profiles, so a one-time startup task deletes it two minutes after the next restart, and at every restart until it is gone |
| `OpenSSHServerPNManager.exe [--ui-scale 1.5] [--theme dark] --screenshot <folder>` | Render every tab off-screen to PNG files (`--ui-scale` lays the window out as on a 150% display, `--theme` chooses the light or dark colours), plus the Authentication tab with example rules, the rule dialog, the dialogs around saving, the failed-login list, the pages of the setup wizard, the key dialogs (export, passphrase, a key for you), the Key generator tab with a key loaded, the Partners tab with example partners, the partner dialog, a partner's new password, and the Alerts tab with example settings, with example content (UI regression test, does not touch the desktop; `DrawToBitmap` leaves the comparison boxes empty, which the window tests check instead) |

The `--check`, `--selftest`, `--keytest` and `--authtest` reports are used for the verification
recorded in `docs/CHANGELOG.md`.

## Building

```powershell
.\build.ps1                       # produces .\bin\OpenSSHServerPNManager.exe
.\build.ps1 -Csc <path>\csc.exe   # with another Roslyn compiler, e.g. a pinned Microsoft.Net.Compilers.Toolset
```

Requirements: Windows with a runtime that can execute the pinned Roslyn compiler and
network access for its first restore. `build.ps1` verifies the SHA-256 of Roslyn 4.14.0
and .NET Framework 4.5 reference packages before extracting them. The resulting manager
still targets .NET Framework 4.5. `-Csc` and `-ReferenceDir` are explicit local overrides
and are recorded as unpinned in `build-info.json`. The compiler receives temporary UTF-8/LF
copies of text inputs, preserving explicit escape sequences and the binary icon. Metadata
records normalized input hashes. The build regressions compare different checkout paths,
LF/no-BOM and CRLF/BOM inputs. Warnings stop the build. CI compares independent builds,
then tests and packages those exact bytes.

| File | Contents |
|---|---|
| `Program.cs`, `UserProcessLauncher.cs` | Entry point, command line, client/server mode and desktop-user launch |
| `Updates.cs`, `MainForm.Updates.cs`, `UpdateTests.cs` | The update check, download, checksum verification and installation, the question, and their unit tests |
| `SelfTest.cs`, `SftpConfigurationTests.cs`, `RemainingAreaTests.cs` | `--unittest` and `--selftest`, including SFTP syntax, archive integrity, client editing, sorting and backup regressions |
| `UiRegressionTests.cs`, `AsyncOperationTests.cs` | Off-screen scale/layout checks and asynchronous operation regressions |
| `Platform.cs` | Elevation, log, process runner, ACLs and file owners |
| `Ssh.cs` | Paths and versions, the services, listeners, banners and sessions |
| `SshdConfig.cs` | The `sshd_config` model (comments, repeated and cumulative keywords, backups, safe writing) and `SshdArgs`, which quotes arguments the way `sshd` reads them |
| `ConfigurationTransaction.cs`, `ConfigurationDependencies.cs`, `ConfigurationRecovery.cs` | Atomic writes, Include snapshots, durable restart decisions and independent recovery |
| `ServerState.cs` | Verified effective configuration, service command and observed endpoint state |
| `Keys.cs`, `KeyGen.cs` | Authorized keys, host keys, the key generator (create, load, change the passphrase, export, import) and `--keytest` |
| `KeyFiles.cs` | Private key files in the OpenSSH and PuTTY (`.ppk` 2 and 3) formats, read and written in memory, with `bcrypt_pbkdf`, Argon2 and BLAKE2b |
| `Auth.cs`, `AuthTest.cs` | Login methods, account names, the access check, `sshd -T` as SYSTEM, and `--authtest` |
| `Sftp.cs` | SFTP: the subsystem and its log level, the section of SFTP-only accounts, their folders |
| `Partners.cs`, `PartnerDialogs.cs` | SFTP partners: the setup, the accounts and groups (NetAPI), passwords, keys; the partner dialogs and the Transfers window |
| `Transfers.cs` | The transfer history: `sftp-server` events, CSV, the report, the archive |
| `TransferJournal.cs` | Incremental parser context, event identity, checkpoints and retained-history gaps |
| `Agent.cs` | The Alerts tab's background work: settings, e-mail and webhook, automatic blocking, the scheduled tasks and `--agent` |
| `AgentStorage.cs`, `NotificationOutbox.cs`, `AgentHealthView.cs` | Protected agent state, persistent per-destination delivery and visible health |
| `WindowsSettings.cs` | Default shell, firewall rule and block list, event log and failed logins |
| `Hardening.cs` | Hardening checks and the security audit |
| `Sessions.cs` | Live sessions and what they do (SFTP, scp, shell or command) |
| `Client.cs`, `ClientFileSnapshot.cs`, `ClientWorkspace.cs` | The account's SSH files, guarded edits, profile search, effective settings, SFTP and agent keys |
| `MainForm.cs`, `Dialogs.cs`, `KeyDialogs.cs`, `Wizard.cs` | The window, its dialogs, the key dialogs and the setup wizard |
| `MainForm.Operations.cs`, `Navigation.cs` | Awaited operation lifetime, cancellation, grouped and compact navigation |
| `Theme.cs`, `Widgets.cs`, `Prefs.cs` | Colours (light, dark, high contrast), list sorting and export, preferences and text comparison |
| `icon\render.py` | The program icon: draws every size (16 to 256 px, small sizes by hand, pixel by pixel) and writes `icon\app.ico`, which `build.ps1` builds into the executable. Needs Python 3 with Pillow; running it again gives the same file |

Download [Manager 2.3.3](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.3),
also included in [product 10.5.9.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.9.0).
Keep the executable and its required `.exe.config` in one folder and verify the
release's `SHA256SUMS.txt`. These are unsigned hosted branch-build artifacts, with
no cryptographic attestation; the release notes identify their source and Actions run.
The published downloads and Manager's Latest designation were verified on 13 October 2026.

Earlier [Manager 2.2.1](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v2.2.1)
and [product 10.5.5.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.5.0)
remain available as historical regular releases. The `preview-*-r3` tags and files
remain unchanged testing prereleases.

Up to [manager-v1.6.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v1.6.0) and
[v10.5.2.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.2.0), the files are
`OpenSSHServerManager.exe` and `OpenSSHServerManager.exe.config`; from
[manager-v2.0.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v2.0.0) and
[v10.5.3.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.3.0) on,
`OpenSSHServerPNManager.exe` and `OpenSSHServerPNManager.exe.config`.

The built `bin\OpenSSHServerPNManager.exe` and its `.exe.config` remain tracked for local use.
After a change, rebuild them with the pinned toolchain and commit them with the source.
The GitHub workflow `.github/workflows/manager.yml` compares two fresh builds, runs the
unit and UI suites, and uploads those tested bytes as `manager-tested`. Product packages
and standalone manager releases consume that artifact, and package extraction verifies
the included manager hashes. A tag `manager-vX.Y.Z` requires signing, verifies and retests
the signed executable, then creates a draft release containing it, its configuration,
build provenance and `SHA256SUMS.txt`. The owner-authorized unsigned regular
`release-manager-v*` path publishes the exact green branch artifact manually, as
documented in [RELEASING.md](../../docs/RELEASING.md#unsigned-regular-releases); it does not
change the signed `manager-v*` workflow's requirements. The checked-in binary is not
the release input.

## Limitations

- Manages one server instance (the `sshd` service) on the local machine. For remote servers,
  run it over RDP or PowerShell remoting, or copy `sshd_config` with your configuration tool.
- Edits top-level directives and the login-method rules of the Authentication tab; other `Match`
  blocks are preserved and edited on the text tab. Files named by `Include` are not edited; the
  Settings tab says when there are some and reports a value they override.
- The window is DPI-aware for the display it starts on (system DPI). Moved to a monitor with
  another scale, Windows stretches it, so it looks blurry there. Per-monitor scaling would need
  every size to follow the monitor, and it was not done because it could not be tested here on
  monitors with different scales.
- The texts are in English and written in the code; there are no resource files for translations
  yet. Tabs are identified by their page, not their caption, so translated captions would work.
- Automatic blocking is checked approximately every minute. Scheduler delays or
  incomplete endpoint/session inspection can defer blocking; agent health explains
  those deferrals. `sshd`'s own `PerSourcePenalties` can slow attempts independently.
  Without the alert tasks, the block list of the Logs tab is kept by hand, and the
  failed-login notification works only while the window runs.
- Alerts by e-mail need an SMTP server that offers STARTTLS or none: .NET's mail client has no
  implicit TLS (port 465) and no OAuth login, so Microsoft 365 is reached through a connector that
  accepts this server's address, and Gmail through an app password.
- Partner accounts are local accounts of this computer. A domain controller has no local
  accounts, so the Partners tab refuses to work there (from 2.3.2); groups or accounts that
  earlier versions made on a domain controller are in Active Directory and are removed there.
- A partner created again with the name of a deleted one finds its old folder: the manager asks
  first, then resets the folder's permissions so that only SYSTEM, Administrators and the new
  partner have access, and every file in it becomes visible to the new partner. A folder that is
  or contains a link (junction, symbolic link, mounted drive, or a file with another name
  elsewhere) is refused. Keys left in `partner_keys` by an earlier account of the same name are
  moved to `partner_keys.removed` and never log in to the new one.
- `sshd` for Windows loads an account's profile at login and never unloads it, and Windows
  keeps it loaded (it could not be unloaded here), so the profile of an account that has logged
  in over SSH can be deleted only after a restart.
- A Kerberos login was not tested (no Active Directory domain was available); the tests show only
  that the server offers Kerberos when the box is ticked.
- Windows Server Core has no desktop, so use `--check` there and edit `sshd_config` directly.
- SFTP-only group rules with `%u` or `%h` in the folder need one folder per member; the SFTP tab
  does not create them, and the Hardening tab cannot check them.
- `ChrootDirectory` is enforced by the Windows port of OpenSSH (it checks every path `sftp-server`
  opens), not by the operating system; the account's NTFS permissions apply as well.
