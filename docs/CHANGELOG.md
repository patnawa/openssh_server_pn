# Changelog

All builds of this project, newest first. Each entry lists the source, the library versions,
every change to the packaging, and how the result was verified. The current regular
releases are [product 10.6.2.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.6.2.0)
and [Manager 2.6.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.6.0).
Both were published on **24 December 2026**, with **Manager 2.6.0 marked Latest**.
Earlier regular GitHub releases:
[release-v10.6.1.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.6.1.0) (with Manager 2.5.0),
[release-v10.6.0.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.6.0.0) (with Manager 2.5.0),
[release-manager-v2.5.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.5.0),
[release-v10.5.12.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.12.0) (with Manager 2.4.0),
[release-manager-v2.4.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.4.0),
[release-v10.5.11.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.11.0) (with Manager 2.3.5),
[release-manager-v2.3.5](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.5),
[release-v10.5.10.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.10.0) (with Manager 2.3.4),
[release-manager-v2.3.4](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.4),
[release-v10.5.9.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.9.0) (with Manager 2.3.3),
[release-manager-v2.3.3](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.3),
[release-v10.5.8.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.8.0) (with Manager 2.3.2),
[release-manager-v2.3.2](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.2),
[release-v10.5.7.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.7.0) (with
Manager 2.3.1), [release-manager-v2.3.1](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.1),
[v10.5.5.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.5.0) (with Manager
2.2.1), [manager-v2.2.1](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v2.2.1),
[v10.5.4.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.4.0) (with OpenSSH
Server PN Manager 2.2.0, which it installs), [manager-v2.2.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v2.2.0),
[manager-v2.1.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v2.1.0),
[v10.5.3.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.3.0) (with OpenSSH
Server PN Manager 2.0.0), [manager-v2.0.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v2.0.0),
[v10.5.2.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.2.0) (with Manager
1.6.0), [manager-v1.6.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v1.6.0),
[v10.5.1.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.1.0) (with Manager
1.5.0) and [manager-v1.5.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v1.5.0);
the builds before them were not published.

## 10.6.2.0 / Manager 2.6.0 (2026-12-24)

Manager 2.6.0: faster transfers with OpenSSH clients, and post-quantum key exchange made visible. The
server and its libraries are those of 10.6.1.0.

- **SFTP tab, *Faster transfers: offer AES ciphers only*.** OpenSSH clients choose
  `chacha20-poly1305@openssh.com` first, although AES-GCM is two to three times as fast with the x64
  package. The box writes `Ciphers` with sshd's default AES ciphers, so every client uses AES. It is off by
  default, applies to all SSH connections, and is offered only with this project's x64 packages from
  10.5.3.0 on. A `Ciphers` list of the administrator's own is left as it is.
- **Dashboard, *Post-quantum*.** Shows whether sshd's effective settings offer post-quantum key exchange,
  and which (`mlkem768x25519-sha256` and `sntrup761x25519-sha512` by default). A warning in red when
  `KexAlgorithms` leaves them all out.
- **Settings tab, *Post-quantum banner*.** Writes `post-quantum-banner.txt` next to `sshd_config` and fills in
  *Banner file*; saving applies it. Clients then see, before login, that the server supports post-quantum
  key exchange. The text is the same for every connection and does not say what that connection uses. It is
  not written when the server offers none, and does not replace another banner.

**Not changed: AES on ARM64 and x86.** LibreSSL 4.4.1 has no AES assembly for ARM64 or 32-bit x86 that
could be switched on. Faster AES there needs new code in LibreSSL.

**Verification before the push** (Windows 11 Pro x64, not elevated). Manager 2.6.0 built twice
byte-identically; 335 unit tests (six new) and 49 GUI checks passed. Loopback with the built x64 `sshd` and
`ssh` and default client settings: with the AES list the connection used `mlkem768x25519-sha256` and
`aes128-gcm@openssh.com`, showed the banner before login, and ran a command.

[GitHub Actions run 51555679427](https://github.com/patnawa/openssh_server_pn/actions/runs/51555679427) (source `d5ebfb6`;
merge commit `3d5d048` of pull request #29 with the identical tree) passed every required job: 335 Manager unit
tests, 49 GUI checks and 13 installer-fixture checks; x64, x86 and ARM64 with 767 native unit tests, 139
configuration round trips and 188 installer script checks each; four installation lanes (Server 2022, Server
2025, Server 2022 with PowerShell 2.0, Windows 11 ARM64) with 384 installed self-tests each. Pester: 159
passed, 0 failed, 1 skipped. Published as `release-v10.6.2.0` and `release-manager-v2.6.0` (Manager Latest).

Not tested: the new settings applied from an elevated Manager window to an installed service.

| File | SHA-256 |
|---|---|
| `OpenSSHServerPNManager.exe` (2.6.0) | `8900ce4407c65061db20944809efcb8909125c07272a23bebb1b6a71a592b1f1` |
| `OpenSSH-Win64-v10.6.2.0.msi` | `747e25b3cf5e3b9586a673148134699bb8f8b294b93954bf4d36cdf6ddbb449c` |
| `OpenSSH-Win32-v10.6.2.0.msi` | `9906f213d8f0af72518f15f27b326bc8d61be17c5a2fb9d457f24abe51b4c1f1` |
| `OpenSSH-ARM64-v10.6.2.0.msi` | `14fe33fd2430d603289fea4f51fe1fa3c665b80bab0345ddad554f51266d66a1` |

Product codes: Win64 `{0F4A0225-4C9E-48D8-BDC0-22D7623E97E1}`, Win32 `{E5A84AEC-305B-4CF3-8030-BAEE08DAC63D}`,
ARM64 `{48454313-B865-4DF5-A96D-45C80E84115E}`.

## 10.6.1.0 (2026-12-24)

libcbor 0.15.2, the one library that was behind upstream. OpenSSH stays at 10.6p2, and the package
installs the unchanged Manager 2.5.0 (no new Manager release). The product's third version field
advances for MSI upgrades.

**Libraries.** Checked against upstream on 2026-12-24. `libcrypto.dll`, the only DLL in the package, is
LibreSSL 4.4.1 as in 10.6.0.0: still the latest release, as are libfido2 1.17.0 and zlib 1.4.

- **libcbor 0.14.1 → 0.15.2.** Linked statically into `ssh-sk-helper.exe`, which handles FIDO security
  keys (`sk-` key types); no other program contains it. 0.15 no longer allocates memory for item counts
  an input only declares, and decodes and frees nested items without recursion. The advisories fixed since
  0.14.1 did not affect this project: GHSA-395p-m7q2-jqh7 needs a call libfido2 does not make, and
  GHSA-jjp4-73pq-ppx9 a build option (`CBOR_BUFFER_GROWTH` below 2) not used here.
- **libfido2 1.17.0 with one backport.** 0.15 was held back until now because it gives empty arrays, maps
  and strings no storage, which libfido2 1.17.0 treats as errors. libfido2 fixed this in commit
  `e1acca6c`, which no release contains yet; the overlay port now applies its `src/` changes as
  `accept-empty-cbor.patch`. It is to be dropped with the first libfido2 release that has the commit.
- vcpkg baseline `2f8bf7a5` → `e86fd5fc` (2026-12-21), for the libcbor port.

**Verification before the push** (Windows 11 Pro x64, not elevated). x64, x86 and ARM64 build with 0
errors. libfido2's regression tests, with upstream's new ones for empty items (`e1acca6c`, `8a30dcc7`),
built from the 1.17.0 source with this port's patches against libcbor 0.15.2: all nine programs pass; without
the backport `regress_cred`, `regress_dev` and `regress_largeblob` fail. Native unit tests, x64 and x86: 686
passed in seven binaries; `unittest-win32compat` stops at its symbolic-link test, which needs
administrator rights (CI runs it). Crypto probes and 139 configuration round trips passed on x64 and x86.

[GitHub Actions run 51552408268](https://github.com/patnawa/openssh_server_pn/actions/runs/51552408268) (source `065a5e4`;
merge commit `ca3906c` of pull request #28 with the identical tree) passed every required job: 329 Manager unit
tests, 49 GUI checks and 13 installer-fixture checks; x64, x86 and ARM64 with 767 native unit tests, 139
configuration round trips and 188 installer script checks each; four installation lanes (Server 2022, Server
2025, Server 2022 with PowerShell 2.0, Windows 11 ARM64) with 378 installed self-tests each. Pester: 159
passed, 0 failed, 1 skipped. Published as `release-v10.6.1.0`.

Not tested: a physical security key.

| File | SHA-256 |
|---|---|
| `OpenSSHServerPNManager.exe` (2.5.0, unchanged) | `cabfa746fec779ef09620a405adc4e99dc91aac7ec9f782b5042296de34b8a1c` |
| `OpenSSH-Win64-v10.6.1.0.msi` | `ca29330ad96b653638892f664f62c443b262dbc3fd235660186e8f6075842371` |
| `OpenSSH-Win32-v10.6.1.0.msi` | `41cdc234e6580fc9fad4fc621b4914b979f0e3e765e9f8b1e9fef7cc3755ec98` |
| `OpenSSH-ARM64-v10.6.1.0.msi` | `56587959ff4e60ad88a7834ee4c79f7e777f61e5fd08cf51b793fcf95fae0ab8` |

Product codes: Win64 `{8480C332-59A3-4570-B888-C46144CBF564}`, Win32 `{70FF7E27-926D-4565-A0AC-EF2144D29ED4}`,
ARM64 `{45215B5A-5E78-400E-82E1-6C6451D5B401}`.

## 10.6.0.0 / Manager 2.5.0 (2026-12-14)

OpenSSH 10.6p2 merged, with what an upgrade from 10.5.x needs on Windows. The libraries are unchanged.

**OpenSSH 10.5p1 → 10.6p2** (upstream tag `V_10_6_P2`, commit `d449e66`; three-way merge against
`V_10_5_P1`, [BUILDING.md](BUILDING.md), section 2). 136 files changed, all of them upstream's; six
conflicts, each in a place the Windows port changes:

| File | Resolution |
|---|---|
| `servconf.c` | The port's `#endif` for the `sshd-auth` path kept, upstream's defaults for `PubkeyAuthOptions` and `AgentSocketPath` after it |
| `ssh-add.c` | `-P` added to the Windows option string as well |
| `ssh-ed25519-sk.c` | Upstream's `crypto_sign_ed25519_verify_detached`; the port's buffer handling for the call it replaces dropped |
| `sshconnect2.c` | Upstream's `fatal_f` and `sshkey_fromb_allowlist`, with the port's telemetry calls around them |
| `sshd-session.c` | Upstream removed the unused `on`; the port's declaration without `devnull` kept |
| `version.h` | `OpenSSH_for_Windows_10.6`, `p2`, the banner `OpenSSH-Server-PN` kept; `version.rc` 10.6.0.0 |

No new source file is compiled on Windows (`port-linux-selinux.c` is Linux only) and `config.h.vs`
needs no new definition.

**What 10.6 brings** ([release notes](https://www.openssh.com/txt/release-10.6)). Security: sftp
validates the paths a server returns in a recursive copy; `restrict` in `authorized_keys` now covers
tunnel forwarding; options documented to take `none` (among them `AuthorizedPrincipalsFile`) no longer
take it for a file name inside `Match`; compressed packets cannot inflate past the packet limit; the
compression dictionary is disabled against the plaintext recovery of arXiv 2609.07709, so `Compression`
compresses less. New: `ssh-mldsa44-ed25519` is a regular key type; `WarnWeakCrypto` in `sshd_config`
(on by default) logs a client that negotiates a key exchange that is not post-quantum;
`AgentSocketPath`; `PubkeyAuthOptions max-pk-ok`; `TCPKeepAlive all`; `sftp` `mkdir -p` and
`lmkdir -p`; `ssh-add -P`; `ssh-keygen -em hexdump`. 10.6p2 changes 16 files of 10.6p1, among them
`auth-passwd.c`, `channels.c`, `misc.c` and the default algorithm list.

**Post-quantum key exchange.** Unchanged from 10.5 and complete for what OpenSSH implements:
`mlkem768x25519-sha256` (first in the default list of server and client), `sntrup761x25519-sha512`
with its `@openssh.com` name, and `mlkem768nistp256-sha256`, which is compiled in and, as upstream, not
in the default list (`KexAlgorithms +mlkem768nistp256-sha256`). Upstream `master` of 2026-12-14 has no
further one (no ML-KEM-1024 hybrid). New with 10.6 is the server's warning for the others.

**ML-DSA was renamed, and 10.6 does not read the 10.5 kind.** OpenSSH 10.5 had it as the experimental
`ssh-mldsa44-ed25519@openssh.com`, which this project enabled; 10.6 calls it `ssh-mldsa44-ed25519`,
accepts it by default and refuses the old name and the old key files. Checked with a key made by the
installed 10.5.12.0: `ssh-keygen -l` "is not a key file", `sshd -t` "Unable to load host key ...
unknown or unsupported key type", and `PubkeyAcceptedAlgorithms +ssh-mldsa44-ed25519@openssh.com` ends
`sshd` and `ssh` with "Bad key types". Every 10.5.x server has such a host key (`ssh-keygen -A` made
it), and the Manager wrote that `sshd_config` line when asked to enable the key type. So:

- `sshkey.c`: the two old names are taken for names that match nothing in `PubkeyAcceptedAlgorithms`,
  `HostKeyAlgorithms` and the other key-type lists of `sshd_config` and `ssh_config`. A file that has
  them loads; any other unknown name is refused as before.
- `wmain_sshd.c`: before `ssh-keygen -A`, the service moves a default ML-DSA host key of the old kind to
  `ssh_host_mldsa44_ed25519_key.experimental` (and `.pub.experimental`), so that a new one is created.
  OpenSSH 10.5 did not offer that host key unless `HostKeyAlgorithms` listed it.
- User keys of the old kind cannot be converted: generate them again and replace their
  `authorized_keys` lines ([INSTALL.md](INSTALL.md#public-key-authentication)).

**Windows adjustments to new upstream code.**

- `readconf.c`: 10.6 refuses `\` and `$` in a user name given on the command line. `\` is allowed
  again on Windows, where it separates domain and account (`ssh DOMAIN\user@host`, also with `-l` and
  `-J`) and is no escape character; `$` stays refused.
- `misc.c` `mkdir_path` (new; `sftp` `lmkdir -p` and the agent socket folder): a path with a drive or
  UNC prefix or backslashes was taken for a relative one and created below the working directory.
- `misc-agent.c`, `servconf.c`: `AgentSocketPath` accepts Windows absolute paths. (Agent forwarding
  into a session of this server is unsupported as before: the port has no Unix-domain listeners.)

**Manager 2.5.0.** Required with 10.6: Manager 2.4.0 passes the old ML-DSA name to `ssh` in every
*Test login with this key* and in `--keytest`, which OpenSSH 10.6 refuses, so each test login failed.
The Manager now asks the installed `ssh` which ML-DSA name it has (`ssh -Q key`) and follows it for
the generator, the acceptance check and the test login, so it works with a 10.5.x and a 10.6 server.
With 10.6, ML-DSA keys need no `PubkeyAcceptedAlgorithms` change and `--keytest` includes them; a key
of the old kind is named as such and reported as unable to log in. The setup wizard still offers only
the key types every client reads.

**Libraries.** Checked against upstream on 2026-12-14: LibreSSL 4.4.1, libfido2 1.17.0 and zlib 1.4
are the latest releases; libcbor stays at 0.14.1 until a libfido2 release accepts 0.15's empty
containers ([BUILDING.md](BUILDING.md), section 6).

**Verification before the push** (Windows 11 Pro x64, Visual Studio 2022 Build Tools 14.44, SDK 10.0.26100, vcpkg at
the pinned baseline; not elevated). x64, x86 and ARM64 build with 0 errors and the warnings of 10.5;
a build with C4013 enabled shows no undeclared function among those 10.6 adds. Native unit tests, x64
and x86: 686 passed in seven binaries; `unittest-win32compat` stops at its symbolic-link test, which
needs administrator rights. Crypto probes x64 and x86 passed; 139 `AuthorizedKeysFile` round trips
passed; the upstream inventory check passed. Loopback, built `sshd -d` and `ssh` on x64: login with each
of `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, `mlkem768nistp256-sha256` and
`curve25519-sha256` (the server logged its warning for the last only), with an ML-DSA user key, and
with the ML-DSA host key; `sftp` `mkdir -p`, `lmkdir -p` with drive, backslash and relative paths, and
an upload and download with equal hashes. The host-key step was compiled on its own and run on an
old-kind pair, a new-kind pair and no key. Manager 2.5.0 with the pinned toolchain: built twice
byte-identically, 329 unit tests (one new) and 49 GUI checks passed.

Without elevation the workstation run stopped `unittest-win32compat` at its symbolic-link test and
installed nothing; CI ran both.

[GitHub Actions run 49282653871](https://github.com/patnawa/openssh_server_pn/actions/runs/49282653871)
(source `5d82a86`; merge commit `6bf1e52` of pull request #26 with the identical tree) passed every
required job: the Manager built twice byte-identically in CI with the hash below, 329 unit tests, 49 GUI
checks, 13 installer-fixture checks; x64, x86 and ARM64 with 767 native unit tests each in 8 binaries (the
count of 10.5), crypto probes, 139 configuration round trips and 188 installer script checks; four
installation lanes (Server 2022, Server 2025, Server 2022 with PowerShell 2.0, Windows 11 ARM64) each with
378 installed self-tests (one new: the ML-DSA name of the installed OpenSSH), `--keytest` with ML-DSA
keys, `--authtest`, SSH/SFTP, recovery and upgrade/repair/rollback/downgrade/session/uninstall checks.
Pester: 159 passed, 0 failed, 1 skipped. Published as `release-v10.6.0.0` and `release-manager-v2.5.0`
(Manager Latest); all 19 assets matched the staging files from the drafts and again from the public URLs.
After publication, `--update-check` of the Manager 2.4.0 installed with 10.5.12.0 (x64) reported
`OpenSSH-Win64-v10.6.0.0.msi` as available.

Not tested: the service's host-key step as SYSTEM in a real upgrade from an installed 10.5.x (the CI
upgrade lane starts from a package of the same source); an update installed through the Manager's
question; the bash regression suite; the items [RELEASING.md](RELEASING.md), section 3, leaves to a
person.

| File | SHA-256 |
|---|---|
| `OpenSSHServerPNManager.exe` (2.5.0) | `cabfa746fec779ef09620a405adc4e99dc91aac7ec9f782b5042296de34b8a1c` |
| `OpenSSHServerPNManager.exe.config` | `38607418bb4655c3c736572f52da1f35d926ccbf91ad1102f0dcda164e798451` |
| `OpenSSH-Win64-v10.6.0.0.msi` | `59cd3503d04769fa91fc2fd0808f00bab123df597a5769100af41ce832ebf0e3` |
| `OpenSSH-Win32-v10.6.0.0.msi` | `05ada3ec018f6ab2f046617442332c52da5a55ef5877c33ec79ee7f678c81d30` |
| `OpenSSH-ARM64-v10.6.0.0.msi` | `ef4b0aca3955dbe7ceaf159e460a9d6a084c1f98393a14b20709e470f977c4d9` |

Product codes: Win64 `{A28CA4F4-FA51-4055-AD4C-CE23BBAABC8C}`, Win32 `{B6F1B719-DEBD-4A73-A680-A29D8D068BCB}`,
ARM64 `{903163CB-C695-4E56-AC58-E4C67BF12807}`.

## 10.5.12.0 / Manager 2.4.0 (2026-12-08)

Updates from within the Manager, and a fix for settings that were saved but not put into effect.
OpenSSH stays at 10.5p1 (10.6p2 is available upstream and is not merged here). The product's third
version field advances for MSI upgrades; the product changes only by the Manager it installs.

**Updates (new).** When its window opens, at most once a day, the Manager reads the project's GitHub
releases and, when a newer regular release exists, asks: upgrade now, ask again tomorrow, or skip that
version. *About, Check for updates* checks at once. A Manager installed by the package downloads the
package of the installed architecture (from the PE header of `ssh.exe`) into a new folder only SYSTEM
and Administrators can change, starts Windows Installer with its window and a log, and closes; any
other copy replaces its own executable and `.exe.config` (the previous ones stay as `*.old` until the
next start, and come back when a file cannot be replaced) and starts again. Every file must match the
release's `SHA256SUMS.txt`; drafts and prereleases are never offered. The releases are unsigned, so
the check proves a file is the one published with the release, not who published it. The client
workspace, without administrator rights, opens the release page for a package update. The automatic
check is a preference on the About tab (on by default). `--update-check` prints what a check finds
without downloading. Builds now also reference `System.Runtime.Serialization` and `System.Xml` of
.NET Framework 4.5 (the list of releases is JSON).

**Manager.** When configuration recovery (the scheduled task that brings the previous settings back
without an answer) could not be armed, the setup wizard, the Authentication, SFTP and Hardening tabs,
partner setup, *Save and restart sshd* and *Restore* stopped with an error after `sshd_config` had
been saved: sshd kept running the previous settings, and the wizard skipped its firewall step, until
sshd was restarted by hand. Only the Dashboard's *Restart* offered to go on without recovery. Every
restart now offers that: sshd restarts with the saved settings, the firewall step runs, and the
previous file still comes back when sshd does not start or on *Restore* in the confirmation dialog.
A refusal from the recovery journal itself (another change pending, the file changed meanwhile,
another operation running) still stops without a restart.

**Libraries.** Checked against upstream on 2026-12-08: LibreSSL 4.4.1, libfido2 1.17.0 and zlib 1.4
are the latest releases. libcbor stays at 0.14.1: 0.15.x returns no storage for empty arrays, maps and
strings, which libfido2 1.17.0 treats as errors, so `sk-` keys would fail; its advisory
GHSA-395p-m7q2-jqh7 is not reachable from libfido2 or OpenSSH ([BUILDING.md](BUILDING.md), section 6).

**Investigated, not changed.** A first silent installation of 10.5.11.0 on Windows 11 x64 started sshd
listening on port 22 within two seconds, with host keys and permissions as expected, and the installed
Manager's `--keytest` passed (16 checks: Ed25519, ECDSA P-256/384/521, RSA 3072/4096, with and without
a passphrase, logged in with each). Twenty stop-and-start cycles as the Manager does them left sshd
listening every time, although the old process was usually still exiting when the new one started.
Two causes of "cannot connect after installing" that are behaviour, not defects: on Windows 10 and 11
the firewall rule covers Domain and Private networks only, so a computer whose network is Public is
not reachable from others (`FIREWALL_PROFILES=all`, or make the network Private); and sshd's per-source
penalties (`PerSourcePenalties`, on by default since OpenSSH 9.8) refuse an address for up to 10
minutes after repeated failed logins, also with a key that would now be accepted, until they expire or
sshd restarts.

**Verification.** On Windows 11 Pro x64, Manager 2.4.0 compiled with the pinned toolchain (warnings as
errors): 328 unit tests passed (nine new ones for updates: choosing the release and the package of an
architecture, tag forms, prereleases and drafts, `SHA256SUMS.txt`, the PE header, the daily schedule, and
replacing the executable with its roll-back when a file cannot be replaced), 49 GUI checks passed.
Against the live GitHub releases: `--update-check` of 2.4.0 outside the install folder found no newer
Manager; copied into the install folder of an installed 10.5.11.0 it recognised the x64 package
10.5.11.0 and found no newer package; a build that reported itself as 2.3.0 was offered
`release-manager-v2.3.5`, downloaded both files and matched them with its `SHA256SUMS.txt` (the
executable's hash is the published 2.3.5 hash). Not tested: the question and the installation of a
package through Windows Installer, which need a newer published release. Elevated, against the installed
10.5.11.0 server: `--check` OK, `--selftest` 377 passed, `--keytest` and `--authtest` passed. Built twice
byte-identically, SHA-256 `E542529E5E27B3F859591BDFC8CEA778916081DB797670D1B0FCD10A82F1302F`.

[GitHub Actions run 47987953427](https://github.com/patnawa/openssh_server_pn/actions/runs/47987953427)
(source `03c1243`; merge commit `fdee712` with the identical tree) passed every required job: the Manager
built twice byte-identically in CI with the same hash, 328 unit tests, 49 GUI checks, 13 installer-fixture
checks; x64, x86 and ARM64 with 767 native unit tests each, crypto probes, 139 configuration round trips
and 188 installer script checks; four installation lanes (Server 2022, Server 2025, Server 2022 with
PowerShell 2.0, Windows 11 ARM64) each with 377 installed self-tests, `--keytest`, `--authtest`, SSH/SFTP,
recovery and upgrade/repair/rollback/downgrade/session/uninstall checks. Pester: 159 passed, 0 failed,
1 skipped. Published as `release-v10.5.12.0` and `release-manager-v2.4.0` (Manager Latest); all 19 assets
matched the staging files from the drafts and again from the public URLs. After publication, the update
check of 2.4.0 in the install folder of 10.5.11.0 offered the x64 package 10.5.12.0, and a build reporting
2.3.0 was offered and downloaded Manager 2.4.0 with matching hashes.

| File | SHA-256 |
|---|---|
| `OpenSSHServerPNManager.exe` (2.4.0) | `e542529e5e27b3f859591bdfc8cea778916081db797670d1b0fcd10a82f1302f` |
| `OpenSSHServerPNManager.exe.config` | `38607418bb4655c3c736572f52da1f35d926ccbf91ad1102f0dcda164e798451` |
| `OpenSSH-Win64-v10.5.12.0.msi` | `65caf2a1d6e1457e0b7b1e035cb0dbed3ead8a3baa58cd7cfc475dad5b897c66` |
| `OpenSSH-Win32-v10.5.12.0.msi` | `0b117d6556fed1fe1b149726794d43711cbd05a5506dd09b9cda9caee0c9f414` |
| `OpenSSH-ARM64-v10.5.12.0.msi` | `68d3152baa24b74f342b2483d4df9eb265d6f66517e64dc187a4a18966714ce7` |

Product codes: Win64 `{09374481-B89F-49E1-85B2-6E2A7BC6C383}`, Win32 `{989D9F13-245B-4501-83F8-3B5A6B9E7F5F}`,
ARM64 `{126085B0-5CE9-4307-8800-CD623F677EBA}`.

## 10.5.11.0 / Manager 2.3.5 (2026-11-28)

A key-generator fix, LibreSSL 4.4.1 and three fixes from a security review of the Manager. OpenSSH
stays at 10.5p1 (10.6p2 is available upstream and is not merged here). The product's third version
field advances for MSI upgrades.

**Release.** Published as unsigned regular releases
[release-v10.5.11.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.11.0) and
[release-manager-v2.3.5](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.5) (Latest) from source
[0754aa6](https://github.com/patnawa/openssh_server_pn/commit/0754aa616e1eed8b1dd783dc3b73ff5488ae70ff), with the exact artifacts of
[run 46109397192](https://github.com/patnawa/openssh_server_pn/actions/runs/46109397192) (pull request #23; the run's merge commit has the
same tree). All 19 assets were compared byte for byte with the staging files, from the drafts and
again from the public URLs.

| File | SHA-256 |
|---|---|
| `OpenSSHServerPNManager.exe` (2.3.5) | `64e89000b9d83a485533d1cb5e54301ab8e020e8a4c4a2222964c0855b7c11da` |
| `OpenSSH-Win64-v10.5.11.0.msi` | `afa8a59fed9ed2226fb406987ae0d149c795d7e4a1c4c2c5854d9f26e67fb282` |
| `OpenSSH-Win32-v10.5.11.0.msi` | `59b984960948f1565af14a80d10c5f5f370ceb43dfa7d95083f70f324e3df0dc` |
| `OpenSSH-ARM64-v10.5.11.0.msi` | `9a5b9fdc557db2f38cdce99020e1809e8c8d33a291a5654fb3230502df1b9760` |

**Verification.** Before the push, the Manager was compiled on Linux with the pinned compiler
(Roslyn 4.14.0 `csc.dll` on .NET 9) and reference assemblies, warnings as errors; the same procedure
applied to the 2.3.4 source gives the published 2.3.4 executable byte for byte, and CI built the
same 2.3.5 bytes twice on Windows. The hosted run then passed every required gate: 319 Manager unit
tests (the three new regression tests among them), 49 GUI checks and 13 installer-fixture checks;
x64, x86 and ARM64 builds with `libcrypto.dll` 4.4.1.0, 767 native unit tests, the crypto probes,
139 configuration round trips and 188 installer script checks each; and four installation lanes
(Server 2022, Server 2025, Server 2022 with PowerShell 2.0, Windows 11 ARM64) with 368 installed
self-tests, the key and login-method tests and the installer lifecycle each. Informational Pester:
159 passed, 0 failed, 1 skipped. Not tested, as before: signing, an actual reboot, GUI-click
recovery, other-account UAC, mixed monitors and screen readers, a failed or cancelled uninstall.

**Key generator**

- **A key made on the Key generator tab did not log in from another computer.** *Allow this key to
  log in to this server* was unticked by default, so *Generate key pair* created and verified the
  pair, reported it in green, and never added the public key to the account's authorized keys: the
  server refused the key wherever its private key was copied to. The box is now ticked by default
  (untick it for a key meant for other servers only). A key that is not allowed to log in is shown
  in orange and says so, and the result names what the other computer needs: the private key
  (*Export*) and the login name.
- **A failed authorization hid the new key.** When adding the key to the authorized keys failed
  (`AuthorizedKeysFile none`, an unreadable file), the error replaced the result: the key existed
  on disk but the tab did not show it and *Export* and *Allow it to log in* stayed disabled. The
  key is now shown with the reason, as the setup wizard does.

**Library** (`libcrypto.dll`)

- **LibreSSL 4.3.5 → 4.4.1**, the current stable series (both were published on 2026-11-11 and carry
  the same security fixes; 4.4 adds the Windows compatibility-layer fixes and is the series that gets
  further patch releases). `libcrypto` exports the same 3263 symbols with the same ABI version
  (57:2:0). `modify-cmakelists.patch` is rebased with identical changes; the other five overlay
  patches apply unchanged (checked with `git apply --ignore-whitespace` on the 4.4.1 archive,
  SHA-512 `0a77f737…c3d49`, identical from ftp.openbsd.org and the GitHub release). zlib 1.4,
  libfido2 1.17.0 and libcbor 0.14.1 are current (libcbor 0.15.0 is still not taken: ABI).

**Security review of the Manager** (read-only review of key handling and of the code that runs
elevated or as SYSTEM; three fixes, each with a regression test)

- **A local account could have any address blocked.** Any account can write events under the
  OpenSSH provider's name (`sftp-server` and session processes do so as the signed-in user). The
  failed-login scan read the text of every event, so ten forged "Invalid user x from <address>"
  events made the SYSTEM agent block that address. Failures now count only from events written by
  SYSTEM, by sshd's virtual account (`S-1-5-111-…`) or by a service account.
- **A squatted lock silently stopped the agent and configuration rollback.** The agent's state
  lock and the configuration lock are named `Global\` mutexes that any account can create first
  and hold: every Watch run then "deferred" with exit code 0 (no blocking, no expiry, no alerts)
  and the recovery task treated the busy lock as success. A lock that exists already is now
  accepted only when SYSTEM, Administrators or the account running the program owns it; anything
  else is an error that is reported.
- **`%ProgramData%\ssh` could be created with inherited permissions.** Where sshd had never
  started, *Generate host keys*, adding an administrator key or saving `sshd_config` created the
  folder with the permissions of `%ProgramData%`, in which every account may create files (an
  `sshd_config` planted before the first start). The Manager now creates it as sshd does: SYSTEM
  and Administrators full control, signed-in accounts read only.

Reported by the review and **not fixed here** (each needs a decision or a Windows test):
forged `sftp-server` events can add false rows to the transfer journal of another account; the
SFTP tab checks only the last component of a rule's folder for links (the Partners tab checks every
level); an `authorized_keys` file that starts with a UTF-16 byte order mark can show no keys on the
Keys tab while sshd reads one from it; *Allow it to log in* for a loaded, encrypted OpenSSH key
trusts the public key stored in the clear next to it; a very large `authorized_keys` file slows the
Keys tab.

## 10.5.10.0 / Manager 2.3.4 (2026-11-24)

Security maintenance release: updated native libraries and three fixes from a security review.
OpenSSH stays at 10.5p1. The product's third version field advances for MSI upgrades.

**Libraries** (`libcrypto.dll` and the statically linked libraries of every native executable):

- **LibreSSL 4.3.2 → 4.3.5.** Includes the security fixes of 4.3.3 and 4.3.4: OCSP responder
  authorization bypass (libtls/ocspcheck), DTLS fragment size checks and handshake buffering limits,
  hostname-mismatch visibility for verify callbacks, removal of CRL distribution point
  RelativeDistinguishedName support, and removal of the emSign ECC Root CA - G3 from `cert.pem`.
  4.3.3 also ships the MSVC ARM64 constant-time bignum workaround (libressl/portable#1403), so the
  overlay patch `msvc-arm64-bn-ct-ne-zero.patch` is removed; `modify-cmakelists.patch` is rebased
  with identical changes. The x64 CPU-capability patch is kept.
- **libcbor 0.14.0 → 0.14.1.** Security release: GHSA-frh9-3gqx-pqg2 and GHSA-pj89-8hch-p7vp
  (`cbor_stream_decode` length checks). 0.15.0 was not taken: it breaks the ABI.
- **zlib 1.3.2 → 1.4.** Security fixes including CVE-2026-85091 (non-blocking `gzwrite` overflow),
  the `inflateGetDictionary` overflow after a header with an invalid window size, and bounds fixes in
  `inflateSync`, `inflatePrime` and `deflatePrime`. The MSVC static library is now `libzs.lib`
  (`libzsd.lib` for Debug); `paths.targets` links it under the new name.
- libfido2 stays at 1.17.0 (latest). vcpkg baseline `10541e31` → `2f8bf7a5` (2026-11-24) for the
  zlib 1.4 and libcbor 0.14.1 ports. `tools/release/upstream-patches.json` lists eight overlay patches.
- **OpenSSH 10.6p2** ("avoid password authn bypass") was reviewed: the fix is in the Unix
  `crypt()` password path (`sys_auth_passwd`), which the Windows build never reaches; password
  logins go through `windows_password_auth` (LogonUser). Merging OpenSSH 10.6 remains separate work.

**Manager 2.3.4:**

- **Automatic blocking could be aimed at any address.** The failed-login pattern accepted the
  failure text after any `": "` in a message, including text that a client chooses: the reason of a
  disconnect message (`Received disconnect from <client> port <n>:11: Invalid user x from <victim>
  port 22`) or the algorithm list in `Their offer: ...`. An unauthenticated client could make the
  agent, running as SYSTEM, count failures for, and block, an address of its choice (an administrator
  or a partner). The failure must now start the message, after nothing but `word: ` prefixes
  (process name, `error: `). The same parser drives the failed-login dialog and the tray counter.
- **SFTP folder permissions could land on a junction's target.** When a rule's folder already
  existed, Apply on the SFTP tab granted the account Modify on it by name, following a junction or
  symbolic link. A standard user who made `C:\SFTP\<name>` or `%h\sftp` a junction to a system
  folder got Modify rights there once an administrator applied the rule. `SftpConfig.PrepareFolder`
  now refuses a folder that is a link, mount point or an entry it cannot examine, as the Partners
  path already did.

**Native (win32compat):**

- `fileio_open` freed an uninitialized security descriptor when the flags or mode were refused
  before `CreateFile` (for example `O_WRONLY|O_RDWR`, or mode `04755`), and closed the file handle
  twice when memory ran out. `cf_flags` is now zero-initialized and the handle is closed once.
  Unit test added to `file_tests.c`.

**Known, not changed in this release (next release):** a standard user who creates
`%ProgramData%\ssh` with their own `sshd_config` before the server is first installed is trusted by
sshd (inherited from the Windows port: an existing folder only produces a permissions warning). Until
the installer checks this, on multi-user machines confirm before installing that `%ProgramData%\ssh`
either does not exist or is owned by SYSTEM or Administrators and not writable by other users.

**Published** on 24 November 2026 as unsigned regular releases
[release-v10.5.10.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.10.0) and
[release-manager-v2.3.4](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.4)
(Manager marked Latest), from source `f600c2187ffa00203a87e65ae6814f46a23939c1`: the exact artifacts of
[run 45421491647](https://github.com/patnawa/openssh_server_pn/actions/runs/45421491647). The first run
(45416776414) passed every build, unit and Manager gate but failed one install check in each lane because
the committed Manager executable was still 2.3.3; the tested 2.3.4 executable was committed and the full
run repeated.

Verification: Manager 317 unit tests and 49 GUI checks, reproducible build, 13 installer-fixture checks;
x64/x86/ARM64 767 native unit tests, crypto probes (ARM64 bignum/EC/RSA/Ed25519 with LibreSSL 4.3.5 and
without the removed local patch), 139 configuration round trips and 188 installer script checks each;
four installation lanes (Server 2022, Server 2025, PowerShell 2.0, Windows 11 ARM64) with 366/366
installed self-tests, independent SYSTEM recovery, SSH/SFTP integrity and upgrade, repair, rollback,
downgrade, session and uninstall checks. Pester (informational): 159 passed, 0 failed, 1 skipped. Every MSI
carries `libcrypto.dll` 4.3.5.0 and the tested Manager. All 19 assets were compared byte for byte with the
staging files as drafts and again after publication.

| File | SHA-256 |
|---|---|
| `OpenSSH-Win64-v10.5.10.0.msi` | `6cba7abe29cf145d06cd2537545a0fa35fdfa85439c8bedf27970bc33634416a` |
| `OpenSSH-Win32-v10.5.10.0.msi` | `e3aa0b1e76a20e4343ceade8c6772ebcde8e7266bde03dc8eb602d90eb6592f5` |
| `OpenSSH-ARM64-v10.5.10.0.msi` | `edc6c1009f63e47d8dfa0f9982de45a45077f8fa5d327420ce73310dc9281e1c` |
| `OpenSSHServerPNManager.exe` (2.3.4) | `710ab22f1d482d0e95e46e80a7825ff5531300d6f9aebf4387a9476ad1b20bb6` |

Product codes: Win64 `{06C7DBBC-9F0E-4C23-8AE5-BE0DA2E4ADA1}`, Win32 `{2D18F310-9C32-4B50-8C11-BF89B1E0114E}`,
ARM64 `{5A9B19B6-C069-4135-A3B6-8F9A4E735341}`. Not signed; no cryptographic build attestation.

## 10.5.9.0 / Manager 2.3.3 (2026-10-13)

The maintenance fixes below follow the published 10.5.8.0 / Manager 2.3.2 releases.
The product's third version field advances for MSI upgrades; OpenSSH and native dependencies
are unchanged. The final versioned artifacts were rebuilt, validated and published as unsigned regular releases.

- **SFTP configuration.** Recognize quoted subsystem names and match their case exactly as sshd
  does. Disabling SFTP removes duplicate definitions from the main file. Editing a subsystem
  keeps its inline comment and leaves differently named subsystems alone.
- **Transfer logging.** Read and rewrite the same option grammar as `sftp-server`: grouped flags,
  option operands, repeated log levels and argument terminators. Toggling logging no longer
  deletes a directory such as `-landing` or adds an ignored `-l INFO` after `--`. Unsupported
  options are refused when changing logging; unchanged custom commands still permit rule edits.
- **Settings GUI.** Display quoted numeric and choice values without false validation errors or
  pending edits; preserve the original lines until a field is changed.
- **Transfer archive.** Reject torn CSV quoting, incomplete identity metadata, invalid record
  IDs and damaged headers before rewriting a month. Check each row against its header so a
  truncated new record cannot be read as an older format. New rows declare `TextEncoding=2`
  and escape literal leading apostrophes separately from spreadsheet formula escapes, fixing
  changed file names and duplicate transfers after replay. Older seven- and eleven-column
  archives remain readable and upgrade on write; their ambiguous apostrophes cannot be recovered.
- **Client editor.** Validate Host argument quoting and reject empty arguments before closing
  the editor or writing the file. Keep valid wildcards, negations, quotes and inline comments.
- **GUI sorting and recovery.** Use a consistent order for mixed numeric/text columns and retain
  precision for large integer counters. Ignore backup names with overflowing sequence numbers
  or invalid calendar dates, preventing recovery-selector failures and accidental pruning.
- **Cleanup.** Share option parsing between the logging reader and writer, remove unused config
  imports, correct stale build/elevation and atomic-write comments, and ignore generated local
  build metadata. Add focused configuration and GUI regressions to the normal unit suite.

Verification on Windows x64: **315 unit tests**, **49 GUI checks**, **186 installer-script
checks** and **13 installer-fixture checks** passed. The 10 initial focused regressions failed
before the fixes; an additional compatibility check protects unchanged custom SFTP commands.
The continued audit added 14 regressions: 10 reproduced failures before the second set of fixes,
and four protect valid client patterns, legacy archives and encoding migration/truncation.
Independent pinned builds and LF/CRLF checkout builds produced identical executable, config
and metadata files. The tracked manager executable was replaced with those tested bytes.
The upstream patch inventory also passed.

The initial [candidate rebuild before the version bump](https://github.com/patnawa/openssh_server_pn/actions/runs/38360329356)
from `a601cb6077b8381058c87758329c5b9d15f7eaec` passed **14 jobs**, with the two release-only
jobs intentionally skipped. x64, x86 and ARM64 each passed **767 native tests**, **139 configuration
dump checks** and the required crypto probes. All four installation environments (Server 2022,
Server 2025, Server 2022 with PowerShell 2.0, and Windows 11 ARM64) passed **364 installed
self-tests each**, key and authentication checks, SSH/SFTP integrity, SYSTEM recovery after process
termination, client-only coexistence and the install/upgrade/repair/rollback/downgrade/uninstall
scenarios. Pester passed **159 tests**, with **0 failures and 1 skipped**. The rebuilt unsigned
10.5.8.0 MSIs contain the exact tested Manager bytes; no release was published. See
[validation evidence and package hashes](VALIDATION.md). Actual reboot/pending-file-replacement
tests remain pending because no disposable Windows VM was found. Physical mixed-monitor,
screen-reader, GUI-click recovery and other-account UAC acceptance remain untested.

The final **10.5.9.0 / Manager 2.3.3** [release run](https://github.com/patnawa/openssh_server_pn/actions/runs/38365470440), from
source [6674bc3](https://github.com/patnawa/openssh_server_pn/commit/6674bc3c8e8999e1e22eefba2ce9997723281a74), also passed all **14 expected jobs** after the version
bump: **315 Manager unit tests**, **49 GUI checks**, **767 native tests and 139 configuration
checks per architecture**, and **364 installed self-tests in each of four environments**.
The authentication, SSH/SFTP integrity, recovery, coexistence and installer lifecycle gates passed.
Pester reported **159 passed, 0 failures and 1 skipped**. The exact hosted Manager and configuration
were verified in all three MSIs, and the local deterministic build matched the hosted artifact.

Published [product 10.5.9.0](https://github.com/patnawa/openssh_server_pn/releases/tag/release-v10.5.9.0) and
[Manager 2.3.3](https://github.com/patnawa/openssh_server_pn/releases/tag/release-manager-v2.3.3) as unsigned regular releases,
with Manager marked Latest. All **19 assets** were downloaded before publication and publicly
afterward; every hash matched the accepted staging files. No cryptographic build attestation is
supplied. Manual test limitations listed above remain pending. Winget manifests are not updated.

| Release file | SHA-256 |
|---|---|
| `OpenSSHServerPNManager.exe` (2.3.3) | `7d29c4f1f2cd70d946d8400dc08e4fed7815b94537deec6fde8269525fb49aa0` |
| `OpenSSH-Win64-v10.5.9.0.msi` | `cb27cf66bce46554525e95a411eb6a01416295e6391e4693718d100bedf4990b` |
| `OpenSSH-Win32-v10.5.9.0.msi` | `8c4e2655dda04e439de54e989f9eeab2299e8af21038fd070c49ce812a0e3fa7` |
| `OpenSSH-ARM64-v10.5.9.0.msi` | `77fd636ab5563305f2ab05c5482ed474d10a13d52ebea6f30f7cce625b9ee73a` |

## 10.5.8.0 / Manager 2.3.2 (2026-10-09)

Corrections from the [follow-up review](AUDIT-2026-10-08-FOLLOWUP.md) of the 10.5.7.0 / 2.3.1
sources. OpenSSH remains 10.5p1; the only native change is the `AuthorizedKeysFile` dump.

- **Automatic blocking.** The exemption for addresses with a logged-in session never matched,
  because the listening `sshd.exe` owns every connection in the TCP table; it now follows the
  login `sshd` recorded for each session, and a session whose login has left the event log spares
  every connected address instead of turning blocking off. A firewall rule that cannot be read is never rewritten
  as if it were empty; additions merge with the rule as it is just before the write; the block
  schedule is saved before the firewall changes and restored if the write fails; expiry of a
  block no longer stops the rest of the minute's work when the firewall service is down; manual
  blocks never expire by themselves; `sftp-server` events no longer crowd failures out of the scan.
- **Alerts.** Client-chosen names and file names cannot act as links, mentions or Slack controls;
  webhook redirects are not followed; a receipt waits up to two minutes for the state lock instead
  of one second (fewer duplicates); a failing destination is skipped for the rest of a run; exhausted
  alerts are kept 30 days, at most 200 per destination; the monthly report states gaps and archive
  problems; the daily task starts at 00:30:30. State files are replaced safely on classic NTFS.
- **Keys.** `authorized_keys` is parsed as `sshd` parses it (quoted options, `rsa-sha2-*` names);
  removing a key no longer removes other lines. Key files are replaced by rename with their final
  permissions from creation, retried while `sshd` reads them, and refused behind junctions or hard
  links. PuTTY Ed25519 keys with a short private integer load; PEM keys on drives without
  permissions are inspected; RFC 4716 exports carry the key's own comment; the setup wizard counts
  only keys `sshd` can use and warns before key-only login.
- **SFTP partners.** Setup no longer rewrites the login methods of every account; editing a partner
  rule keeps its keys file; a new partner never adopts an existing folder (reuse asks and resets
  its permissions) and never inherits an earlier account's keys; an unsafe partner root is
  reported; domain controllers are refused; delete disables first, then disconnects; expired
  partners can be edited; dates after 2106 are refused.
- **Configuration and restarts.** `Services.Start/Stop` tolerate status races and fail at once when
  a service stops while starting. Dashboard and tray restarts of a saved, never-run file go through
  the confirmation and recovery; rollback restores what `sshd` actually ran; a recovery that cannot
  finish can be resolved from the window; recovery is no longer a minute late; task definitions are
  staged in an administrators-only folder; non-UTF-8 `sshd_config` text is never overwritten;
  errors after a save no longer say "not saved"; saving only the default shell does not rewrite
  `sshd_config`.
- **Server window.** The wizard never narrows the firewall rule to a port `sshd` does not use; when
  a `ListenAddress` port or an `Include` decides the port, it says so, and its summary names the
  ports `sshd -T` reports for the new settings. *Fix selected* applies every selected fix; the tray stays current on the Sessions tab; F5 asks
  before discarding unsaved Firewall and Alerts edits; destructive questions default to No;
  Ctrl+1…9 follow the navigation; stored numbers outside a field's range no longer stop the window.
- **Client workspace.** Works on a full-token administrator desktop (the built-in Administrator on
  Windows Server) with a reduced token; ssh and sftp start in the profile folder and keep a failed
  connection's console open; non-UTF-8 files no longer blank the tab; `%` in host names and paths
  is handled as `ssh` expands it; trust and host edits keep unrelated lines.
- **Dates** use Gregorian years under cultures with another calendar (th-TH showed 2569).
- **Installer.** A failed upgrade or repair starts the services that ran before and undoes an
  `SSHD_PORT` change, and so does a cancelled or failed uninstall or `REMOVE=Server` for the
  services; an administrator's *Disabled* or delayed start type is kept; `ssh-agent` gets
  its privilege restriction in client-only installs; the `SSHD_PORT` check requires `sshd` itself
  on the port; `sshd_config` is replaced by rename with its permissions; `install-sshd.ps1` runs on
  PowerShell 2.0. CI: the MSI signing-target check reads the MSI File table (it could never pass
  on a signed tag before), and every release upload is checked.
- **Native.** `sshd -T` quotes an `AuthorizedKeysFile` value that starts with `=`.

Local validation: **290 manager unit tests**, **49 GUI checks**, **188 preinstall checks** and the
build-reproducibility checks pass.

The [hosted manager run](https://github.com/patnawa/openssh_server_pn/actions/runs/37915311314)
and the [full product run](https://github.com/patnawa/openssh_server_pn/actions/runs/37915311883)
on source `ec50173df04ece893ea486aae26d385fd8d9d8c5` passed all **14 expected jobs**, with
tag-only signing/release jobs skipped for the branch build: **290 unit tests, 49 GUI checks and
13 installer-fixture checks**, **188 installer script checks** on each architecture, the
x64/x86/ARM64 native build, unit, crypto and configuration gates, and all four installation lanes
(Server 2022, Server 2025, PowerShell 2.0 and Windows 11 ARM64) with **339/339 installed
self-tests** each, actual SYSTEM process-termination recovery, wizard launch, client-only
coexistence, authentication, SSH/SFTP, upgrade, repair, rollback and uninstall. Informational
Pester: **159 passed, 0 failures, 1 ignored**. The hosted manager matches the local pinned build
byte for byte, and the manager in each MSI matches it.
Manager SHA-256: `AA95AB26CD9DE297A37D90D55D55F31566637353F52A128B5A9852E40AA516E6`.

The exact hosted branch artifacts were published on **9 October 2026** under
`release-v10.5.8.0` and `release-manager-v2.3.2` as regular unsigned releases, Manager Latest.
All 11 product and 8 Manager assets were downloaded afresh from the drafts before publication
and anonymously afterward; all 19 hashes matched the staging files. They have no Authenticode
signature or cryptographic attestation; the signed `v*` / `manager-v*` workflows remain
unchanged. Actual reboot recovery, GUI-click recovery, other-account UAC, manual
accessibility/multiple-monitor acceptance and a failed or cancelled uninstall (no hosted lane
makes one fail) remain pending.

| Release file | SHA-256 |
|---|---|
| `OpenSSH-Win64-v10.5.8.0.msi` | `2790ab3930cf1987254c26191ec8ee5891919b56e93a8626d93f04be80558707` |
| `OpenSSH-Win32-v10.5.8.0.msi` | `53808db1df1d9ec4e947854544e204ab5ecc326a8ca1f6a4ccbb70464287c91b` |
| `OpenSSH-ARM64-v10.5.8.0.msi` | `f6a9356243e365d16fc1dff324a796e7adcefdb5919962ff2d613426999ed31b` |

## 10.5.7.0 / Manager 2.3.1 (2026-10-08)

Repairs the three kinds of installer acceptance failures found in the 10.5.6.0
preview. OpenSSH remains 10.5p1; native source and dependency versions are unchanged
apart from the Windows product version resource.

- Off-screen installed-manager tests now dispatch the posted window-start event
  before waiting for asynchronous initialization. Their background-refresh hook
  restores the WinForms synchronization context before starting work, and fixtures
  restore their caller's context afterward. The original six failing assertions
  remain intact. New startup and cross-thread regressions catch both causes, and
  scratch fixtures refuse any attempted default-shell registry write.
- The recovery test's Windows PowerShell child prioritizes its own modules instead
  of inheriting PowerShell 7's module precedence. This restores `Get-FileHash` and
  other required commands before the transaction is armed. Restoration checks for
  the actual SYSTEM task, configuration, firewall and listeners remain required.
- The first-run wizard test checks asynchronous MSI launch records correctly.
  Missing, cancelled and failed action records still fail. The wizard must also
  open, run as the installing user and consume its request.
- Thirteen fast installer-fixture checks now run before the manager build in CI,
  including the original child-process failure and captured MSI log regressions.

Local validation passes **164 manager unit tests, 49 GUI checks and 13 installer-fixture
checks**, plus all six original isolated installed-window cases. Independent pinned builds
match byte for byte. The [hosted manager run](https://github.com/patnawa/openssh_server_pn/actions/runs/37773127926)
passed the same checks for source `098e124122438ae9b123af881a3897ba6487d8b4`.
Manager SHA-256: `EF1B84B5A1D5D3FE63579CEB50E614795DE77C95B1090042BE044B81B3090EA3`.

The [full product run](https://github.com/patnawa/openssh_server_pn/actions/runs/37773128497)
passed all **14 expected jobs**, with tag-only signing/release jobs intentionally skipped
for the branch build. x64/x86/ARM64 native build, unit, crypto and configuration gates
passed. All four installation lanes (Server 2022, Server 2025, PowerShell 2.0 and Windows 11
ARM64) passed **212/212 installed self-tests**, actual SYSTEM process-termination recovery,
wizard launch, client-only coexistence, authentication, SSH/SFTP, upgrade, repair, rollback
and uninstall. The release-files gate passed. Informational Pester: **159 passed, 0 failures,
1 ignored**.

The exact accepted hosted branch artifacts were published on **8 October 2026** under
`release-v10.5.7.0` and `release-manager-v2.3.1` as regular unsigned releases, Manager Latest.
All 11 product and 8 Manager assets were downloaded afresh before publication and publicly
afterward; all 19 hashes matched the accepted staging files. Both regular-release flags and
Manager's Latest destination were verified. They have no Authenticode signature or cryptographic attestation;
the signed `v*` / `manager-v*` workflows remain unchanged. Actual reboot recovery,
GUI-click recovery, other-account UAC/client identity and manual accessibility/multiple-monitor
acceptance remain pending. The r3 preview assets are retained unchanged.

| Release file | SHA-256 |
|---|---|
| `OpenSSH-Win64-v10.5.7.0.msi` | `03659f8895cd400b0838209ae59ff0db36f2842fafe13daf80fedd3e377678a1` |
| `OpenSSH-Win32-v10.5.7.0.msi` | `ba7eb6b3d45d8b1e4f119f7a15b30f834aeec33d1db26df2bdeb2f1a6fab8dc7` |
| `OpenSSH-ARM64-v10.5.7.0.msi` | `ce5022c4047d70452b0c87cea167ac99585e1f53e23714b3b7f30fbc848d8beb` |

## Historical 10.5.6.0 / Manager 2.3.0 testing preview (2026-10-08)

October audit follow-up. OpenSSH remains 10.5p1. Available as **unsigned,
testing-only prereleases**:
[preview-v10.5.6.0-r3](https://github.com/patnawa/openssh_server_pn/releases/tag/preview-v10.5.6.0-r3)
and [preview-manager-v2.3.0-r3](https://github.com/patnawa/openssh_server_pn/releases/tag/preview-manager-v2.3.0-r3).
The artifacts were built and tested locally; these previews have no GitHub-hosted
build provenance or artifact attestations. At preview publication, 10.5.5.0 / Manager 2.2.1
remained the regular release. The r3 tags, assets and historical release records remain unchanged.
See [the audit](AUDIT-2026-10-08.md) and [acceptance plan](IMPROVEMENT-PLAN.md).

- Client config and known-host edits detect external changes and use atomic writes.
  Repeated identity files, profile precedence, quoted authorized-key paths and
  percent tokens are preserved. Profiles have search, effective-settings preview
  and SFTP launching. The native authorized-key path dump quotes values so multiple
  paths can be read back without ambiguity.
- The client workspace runs as the desktop user; server administration explicitly
  elevates. Client-only packages include the shared GUI and do not perform server
  cleanup. The wizard and server shortcuts pass their requested modes explicitly.
- Restart recovery is recorded independently of the GUI, with protected state,
  expected-content checks and a scheduled recovery task. Included-file changes are
  checked for conflicts. Atomic replacement failures preserve the original file.
  Replacement files preserve the original owner, primary group and DACL, including
  inherited entries, before data is written. Same-directory rename avoids the ACL
  merging that hosted CI exposed. Original streams and supported metadata are staged
  and checked; preservation failures leave the destination unchanged.
- Endpoint inspection uses `sshd`'s configuration resolver and observed listeners.
  Automatic blocking defers when endpoint or logged-in peer inspection is incomplete.
- Incremental transfer parsing preserves open-file context across polls and days,
  distinguishes separate same-second events, and reports log clear/retention gaps.
  A durable outbox retries each failed destination without holding the shared state
  lock during network delivery. Agent health and explicit delivery retry are visible.
- Navigation groups related tasks and adapts to narrow windows. Alert save controls
  stay visible while scrolling. Foreground operations and dialog callbacks use
  awaited completion; cancellation and window-close behavior have explicit checks.
  Off-screen GUI tests explicitly size their windows on small hosted desktops and
  verify compact-to-wide navigation recovery at each scale and palette.
- Compiler and .NET reference packages are pinned by SHA-256. CI passes the tested
  manager artifact to packaging and verifies the extracted MSI payload. Source
  changes trigger integration tests. Release signing is required by tag workflows,
  and local upstream patches have a checked inventory.
  Compiler text inputs are normalized to UTF-8/LF without modifying the checkout;
  LF/no-BOM and CRLF/BOM checkouts at different paths must produce identical bytes.

At preview publication, local validation passed **162 manager unit tests and 49 automated GUI checks**,
native x64, x86 and ARM64 compilation, focused native parser/dumper and crypto probes,
installer-script and extracted-package checks. The full counts and commands are
maintained in the acceptance plan. Elevated symlink, authentication/SFTP, install/upgrade,
pending-reboot and recovery-after-reboot execution is pending a disposable VM, as
requested by the owner. ARM64 binaries were cross-compiled on x64; they were not
executed locally. No signing identity is configured, so signed release execution
is also pending. Manual keyboard, screen-reader, high-contrast and multiple-monitor
acceptance remains pending. Automated [VM drivers](VALIDATION.md) are prepared;
static checks do not establish that those scenarios passed.

| Preview file | SHA-256 |
|---|---|
| `OpenSSH-Win64-v10.5.6.0.msi` | `431C7536E1C15DCA5CBAABA72B1788194B5FD714B46790DB3E0427A31D6E6BC5` |
| `OpenSSH-Win32-v10.5.6.0.msi` | `581849CA68B5AE52A736FE4E2CEC1913C17D657ECDCEB4843A40A4B11912EA19` |
| `OpenSSH-ARM64-v10.5.6.0.msi` | `F2AC4A7A3E826A4E0C6957E95E3717C200277540C0334B5363F2DDA8331A3521` |
| `OpenSSHServerPNManager.exe` (2.3.0) | `86AE48A2D5EBF97D51391A1505E04247C4FCA3A78665E82F7E5DEA75EADA25FD` |

The preview releases include `SHA256SUMS.txt`. Keep the manager's `.exe.config`
beside its executable. These r3 files remain testing prereleases with their original
acceptance record; the new regular release uses separate tags and does not relabel them.

## 10.5.5.0 / Manager 2.2.1 (2026-09-29)

Audit maintenance release. The packages include Manager 2.2.1; OpenSSH 10.5p1 and the bundled
cryptographic libraries are unchanged. The release files were built by
[tag run 36585898657](https://github.com/patnawa/openssh_server_pn/actions/runs/36585898657).
That run passed every job, including Pester, the three native unit suites, and all four
installation configurations. Uploaded release files matched the build artifacts and their
SHA-256 manifest; the three MSI provenance attestations were verified against the release tag.
The preceding [PR run](https://github.com/patnawa/openssh_server_pn/actions/runs/36583305646)
passed all required jobs and Pester, including 767 native tests per architecture and 148 manager
self-tests plus key/authentication suites on all four Windows configurations.

| Package | SHA-256 |
|---|---|
| `OpenSSH-Win64-v10.5.5.0.msi` | `65C0CEF5C666D344C51E670F4AF8F431254444BC31EAD5089F90C5A6CC3A8A12` |
| `OpenSSH-Win32-v10.5.5.0.msi` | `43405B185408AAF330A16DA90BBF71CB8503AE66ACA7C1D8C74B126223A64A9D` |
| `OpenSSH-ARM64-v10.5.5.0.msi` | `C3B3479C476E6D8754F04C19C4A4203D3C5048742443D0655861BDFBDEC71ECE` |

Manager executable SHA-256: `88D2C3F7BCCEBF925406FC365498B8ABE193485DF08024B0A15A763302EB1FA2`.

The GUI follow-up fixes partner radio-button grouping and drive-root input, preserves disabled
firewall rules in the wizard, rejects stale background refresh results, warns about unsaved
Alerts and Firewall edits, and saves the edited default-shell option. High-contrast transitions,
scaled dark tabs, and dark group headings now render correctly. Added 15 GUI regressions; the
manager unit suite now passes 100 tests. See [the GUI audit](GUI-AUDIT-2026-09-29.md).

Fixed configuration edits overridden by Includes, authentication requirements inherited after
choosing any method, escaped SFTP folder tokens, drive-root partner folders, reserved partner
names, webhook control characters, and overlapping Watch/Daily state updates. Transfer history
now retains concurrent empty uploads and interrupted-transfer byte counts and avoids attributing
a directory refusal to an open file. Installer rollback ports follow ListenAddress semantics,
port editing recognizes `Match=all`, and the manager build honors `-Csc`.

Added regression coverage and rebuilt the manager executable. The initial manager audit passed 85
tests; installer helpers pass 126 checks and compiler selection passes two. Native x64 tests
pass 686 cases; the symbolic-link suite and elevated manager integration remain limited by the
non-admin session. See [the audit record](AUDIT-2026-09-29.md) for evidence and remaining work.

## 10.5.4.0 (2026-09-27)

The packages install OpenSSH Server PN Manager 2.2.0 (next entry) with the server. OpenSSH 10.5p1,
LibreSSL 4.3.2, libfido2 1.17.0, libcbor 0.14.0 and zlib 1.3.2 are unchanged from 10.5.3.0. The
pull request's CI (run 36318071657) built x64, x86 and ARM64 and passed the unit tests, Pester E2E
and every install test on Windows Server 2022, on Windows Server 2022 with the PowerShell 2.0
engine and on Windows Server 2025, with the elevated `--selftest`, `--keytest` and `--authtest`
(partners and agent) of the new manager, the uninstall that removes its tasks, and the first
installation with a window that opens the wizard. On Windows 11 on ARM64 that last scenario
failed, which led to the request for the wizard described below; the rest passed there too. The
next run of the pull request (36319435919), on the release commit, passed everything on all four
machines.

Built, tested and packaged by the CI from the tag `v10.5.4.0` (`.github/workflows/openssh.yml`, run
36320527427), which also created the draft release with `SHA256SUMS.txt`, the SBOM and the
attestations: 767 unit tests on x64, x86 and ARM64; on each of the four machines 275 install and
manager checks, 280 with PowerShell 2.0, none failed (`--selftest` 122, `--keytest`, `--authtest`
with the SFTP settings, the partners and the agent, the uninstall that removes the manager's tasks,
the first installation that opens the wizard), no `preinstall: warning` line; Pester E2E 159
passed, 0 failed, 1 skipped. On Windows Server 2022 the first attempt of the install job failed
in `--authtest`: between two SFTP settings the test could not stop its temporary `sshd` service
("Cannot stop OSMAuthTest... service"), a service-state race in the test's stop helper (it reads
the state, then asks to stop; a change in between makes Windows refuse the request). The job ran
again and passed; the helper is to wait instead in the next manager version. OpenSSH Server PN
Manager 2.2.0 also has a release of its own, `manager-v2.2.0` (the same executable).

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSH-Win64-v10.5.4.0.msi` | 7,401,472 bytes | `187B2EAF3D8DB2CEF056EDCB37087E122B8D1C7F9313B55FF67CBF3EBBFD7C18` |
| `OpenSSH-Win32-v10.5.4.0.msi` | 6,619,136 bytes | `58CFD7882B08BC424C666070C9C31A6BF38DFBFB254EB69F578705ADC0BBDBFD` |
| `OpenSSH-ARM64-v10.5.4.0.msi` | 7,135,232 bytes | `B85157439DFAA966DAE3560C390BC976347E8588DEC6BC02EAD5FC0680571BE6` |
| `OpenSSH-Server-PN-v10.5.4.0.cdx.json` | 14,383 bytes | `D2633ECE772E08AA7F1F185ADA5DCBD741B673A0679E39153F895C187F00B5DB` |
| `OpenSSHServerPNManager.exe` (2.2.0) | 1,171,456 bytes | `80F4A90F6EF903DBE523D1452C4CD08A18D8B57F7AFE4975302B7FBAF305BEC8` |
| `OpenSSHServerPNManager.exe.config` | 371 bytes | `38607418BB4655C3C736572F52DA1F35D926CCBF91AD1102F0DCDA164E798451` |

Product codes: x64 `{731AF16B-10A7-4B35-9D16-0779ECBF35A5}`, x86
`{76646AE1-D2CB-4416-9CD1-69254072F183}`, ARM64 `{417398AF-E298-4622-AACA-7A7135A2F3AA}`. Each
package carries `sshd.exe` 10.5.4.0 and `OpenSSHServerPNManager.exe` 2.2.0.0; the attestations of
the three packages and the manager verify with `gh attestation verify ... --signer-workflow
patnawa/openssh_server_pn/.github/workflows/openssh.yml --source-ref refs/tags/v10.5.4.0`.

Installer:

- **The manager is part of the Server feature.** `OpenSSHServerPNManager.exe` and its
  `.exe.config` go next to `sshd.exe`: the committed build in `tools/OpenSSH-Server-PN-Manager/bin`
  (`openssh.wixproj` binds that folder), one file for x64, x86 and ARM64, the same as the
  manager's own release. Two Start-menu shortcuts for all users, *OpenSSH Server PN Manager* and
  *OpenSSH Server PN setup wizard* (`--wizard`); not advertised, so starting one never starts a
  repair (which would restart `sshd`). Their component has an HKMU key path, HKLM in this
  per-machine package; ICE57, which takes the Start-menu folder for per-user data, is suppressed.
- **The setup wizard after installing.** After a first installation of the server run with a
  window (a double-click, or `msiexec /i` with `/qr` or no UI switch), the manager opens its setup
  wizard. While the files are installed, a deferred step runs `OpenSSHServerPNManager.exe --agent
  open-wizard` as LocalSystem, which leaves a request in `%ProgramData%\ssh\manager` (readable by
  administrators only); after `InstallFinalize` the package starts the installed manager through the
  shell as the installing user (`WixShellExec`), and the manager takes a request younger than 15
  minutes and opens the wizard. Neither step ever fails the installation. Not after a silent or
  `/passive` installation, an upgrade, a downgrade or a repair; `OPEN_WIZARD=0` turns it off. Why
  a request: `WixShellExec` passes no arguments; it cannot start the wizard's shortcut, because
  the WiX custom action DLL is 32-bit and a 32-bit process resolves a shortcut into the 64-bit
  Program Files as Program Files (x86) ("path not found" in CI run 36316791081); and whether
  `msiexec.exe` started the manager cannot be told reliably, since that process may have ended
  when the manager looks (Windows 11 on ARM64 in CI run 36318071657).
- **The manager's tasks go with the server.** When the Server feature is removed (an uninstall or
  `REMOVE=Server`, not the removal of the old package by an upgrade), the package runs
  `OpenSSHServerPNManager.exe --agent uninstall` from the install folder as LocalSystem, before the
  pre-install step and before the files are removed: the scheduled tasks of the Alerts tab, their
  Task Scheduler folder and the copy a portable manager made for them are deleted; the settings and
  the transfer archive in `%ProgramData%\ssh\manager` stay, like `sshd_config`.
- Both manager steps run only when .NET Framework 4.5 or later is installed (the `Release` value of
  its setup): without it the manager cannot start, and the uninstall step would wait for ever on
  the .NET message that nobody can close under LocalSystem.
- `preinstall.ps1` also ends the runs of those tasks (`OpenSSHServerPNManager.exe` from the install
  folder with `--agent` on its command line) that would hold the file during an upgrade or
  removal; a manager window someone has open is left alone. `tests\preinstall.Tests.ps1`: 126
  checks pass.
- `tests\package.Tests.ps1` checks the manager's files and shortcuts in the Server feature, the key
  path, the order, type and condition of the uninstall step and of the two wizard steps, and their
  conditions for a first installation with a full or reduced window, `/passive`, `/quiet`,
  `OPEN_WIZARD=0`, no .NET Framework 4.5, and an upgrade or repair: 119 checks (120 on ARM64), all
  passing on the x64, x86 and ARM64 packages built here with WiX 3.14.1.

CI (`.github/workflows/openssh.yml`, `.github/scripts`):

- The install checks compare the installed manager with the committed build (SHA-256) and read both
  shortcuts (target and arguments); *Install* checks that a silent installation opens no wizard.
- *Uninstall* first sets up the manager's two tasks, as the Alerts tab does (with a trigger a year
  away), and checks after `msiexec /x` that they are gone with their folder, that the agent log
  records the step, and that the manager and its shortcuts are removed.
- A new scenario, *FirstRun*, installs the package with `msiexec /qr` on the machine the uninstall
  left, waits for the manager's log to say that it opened the wizard, checks that the manager runs
  as the installing user and that it took the request, ends it and uninstalls again.
- The workflow also runs when the committed manager (`tools/OpenSSH-Server-PN-Manager/bin`)
  changes, since the packages carry it.

## OpenSSH Server PN Manager 2.2.0 (2026-09-27)

File exchange with partners outside the company, and a server that reports and defends itself
while the window is closed. The packages of 10.5.4.0 install it; it is also published on its own,
as `manager-v2.2.0` by the CI (`.github/workflows/manager.yml`), and runs with the 10.5.3.0
packages and earlier ones.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerPNManager.exe` | 1,171,456 bytes | `80F4A90F6EF903DBE523D1452C4CD08A18D8B57F7AFE4975302B7FBAF305BEC8` |
| `OpenSSHServerPNManager.exe.config` | 371 bytes | `38607418BB4655C3C736572F52DA1F35D926CCBF91AD1102F0DCDA164E798451` (unchanged) |

A fresh build of the source gives the same SHA-256.

Added:

- **Partners tab.** SFTP accounts for customers, suppliers and auditors, each with a folder of its
  own and nothing else. *Set up partner accounts* is done once: it creates the local groups
  `SFTP-Partners`, `SFTP-Partners-ReadOnly` and `SFTP-Partners-KeyOnly` and writes their rules first
  in the sections of the SFTP and Authentication tabs (SFTP only, confined to `<folder>\%u`,
  download only for the second group, public key only for the third, keys in
  `%ProgramData%\ssh\partner_keys\%u`), switches SFTP and transfer logging on, adds the groups to
  `AllowGroups` when the file has one, and reports `AllowUsers`, `DenyGroups` and sections edited by
  hand instead of overwriting them; the usual preview, backup, restart and keep-or-restore question
  apply. From then on, partners come and go without a change to `sshd_config` or a restart:
  - *New partner*: account name, contact, company, upload and download or download only, password
    or key only, a last day, and who is told when its files arrive. The password has 20 characters
    from a cryptographic random source, without characters that are easy to confuse; it is shown
    once, with *Copy password* and *Copy login details*, and stored nowhere. It never expires and
    the partner cannot change it; the account is hidden from the sign-in screen, and its folder is
    open to it (modify, or read) and to SYSTEM and Administrators only. When a step fails, the
    account is removed again.
  - *Edit*, *Reset password* (which also ends a lockout), *Disable* and *Enable*, *Unlock*, *Keys*
    (public keys only; a private key is refused), *Delete* (the account, its profile and its keys;
    the folder only when ticked) and *Open folder*. Disabling and deleting end the partner's open
    sessions.
  - The list shows contact, company, access, login method, status (active, disabled, expired,
    locked out), last day, last logon and this month's uploads and downloads.
- **Transfer history.** *Transfers* on the Partners tab lists the uploads and downloads, and on
  request the renames, removals and refused requests, from the `sftp-server` events of the
  *OpenSSH/Operational* log, with the client address of the session: today, yesterday, the last 7
  days, this month, last month, the last 30 or 365 days; all accounts or one. *Export CSV* (UTF-8,
  for Excel; a cell that starts with `=`, `+`, `-` or `@` gets a `'` first, so that no file name
  runs as a formula) and *Report* (HTML with totals per account). The partner setup and *Keep more
  history* enlarge the event log to 100 MB.
- **Alerts tab.** Two scheduled tasks run the manager as SYSTEM, *Watch* every minute and at
  startup, *Daily* each night at 00:30; there is no service of its own. They send e-mail (SMTP with
  STARTTLS and an optional login) and webhook messages (a Microsoft Teams Workflows card, or
  `{"text": ...}`) when `sshd` stops or runs again, when failed logins pile up (at most once in 15
  minutes), when an address is blocked, when a partner's files arrive (one message per partner per
  5 minutes, to the addresses set for the partner, else to the admins), when the disk of the
  partners' folders runs low (checked every hour, once a day), and on the 1st a monthly transfer
  report (HTML, with the transfers as a CSV attachment). *Send a test e-mail* and *Send a test*
  check the settings. The settings are in `%ProgramData%\ssh\manager\alerts.ini`, readable by SYSTEM
  and Administrators only, with the SMTP password and the webhook address encrypted by DPAPI for
  this computer; the agent writes `agent.log` next to it.
- **Automatic blocking.** An address with 10 failed logins within 10 minutes (both adjustable) goes
  into the firewall block rule of the Logs tab for 1 hour, then 24 hours, then 7 days when it comes
  back within a week, and out again when its time is up. Never blocked: the allow list (addresses
  and networks, IPv4 and IPv6), this computer, and addresses with a logged-in SSH session.
- **Transfer archive.** Each night the day's transfers are added to
  `%ProgramData%\ssh\manager\transfers\transfers-<yyyy-MM>.csv` (without duplicates), kept for 365
  days; the Transfers window reads the archive together with the event log.
- `--agent watch`, `--agent daily` (what the tasks run) and `--agent uninstall` (what the packages
  run when the server is removed). Tasks set up while the manager ran from another folder run a
  copy in `%ProgramFiles%\OpenSSH Server PN Manager`; once a package installs the manager next to
  `sshd.exe`, their next run moves them to that one.
- `--agent open-wizard` leaves a request for the setup wizard, which the packages do during a first
  installation with a window: the next start of the manager within 15 minutes, with administrator
  rights, takes it and opens the wizard, as with `--wizard`, and writes a line to its log.

Tests:

- `--unittest` 74 (59 before): passwords, account names, the rules the partner setup writes and
  reads back, `AllowGroups` and hand-edited sections, the partner dialog, the last day; transfers
  from `sftp-server` events, CSV that spreadsheets do not run, the report and its periods; networks
  and the allow list, settings with their secrets sealed, the blocking plan, uploads batched per
  partner, an e-mail and a webhook sent to test servers on 127.0.0.1, and the package's request
  for the setup wizard (taken once, and only within 15 minutes).
- `--selftest` 122 (74 and 48). The window test now lays the window out as on a 1024 x 768 screen,
  at 100% and 150%, wherever it runs: CI run 36315515987 found that the Alerts tab ran past its
  width at 150% on the runners' screens, and the tab now wraps its rows.
- `--authtest`: five partner tests with partner groups of their own and real logins and transfers
  (password, a foreign key and commands refused, an upload landing in the folder; key only with
  download only; disable and enable, the last day and a new password; access changed to download
  only; delete, with and without the folder) and four agent tests (an address from TEST-NET-1
  blocked and unblocked, the partner test's transfers archived once, the Watch task run by Task
  Scheduler as SYSTEM, `--agent uninstall` removing the tasks and their folder).
- `--screenshot` adds the Partners tab with example partners, the partner dialog, a new password
  and the Alerts tab with example settings.

Verified:

- Here, on Windows 11 Pro 26200: `--unittest` 74 of 74; `--selftest` without administrator rights
  119 of 122, the 3 that need them failing as expected (an earlier build of this version passed
  121 of 121 elevated); `--screenshot`. The build is reproducible: a fresh build gives the
  committed file byte for byte.
- The transfer parser against the events of a local `sshd`: 39 events read in 12 ms with the
  event log query the manager uses.
- Elevated, on GitHub's runners (Windows Server 2022, the same with the PowerShell 2.0 engine,
  Windows Server 2025, Windows 11 on ARM64): the five partner tests passed on all four in run
  36314606201; partners log in without being members of Users. In the release run 36320527427
  of `v10.5.4.0`, with the manager installed by the packages, `--selftest` passed 122 of 122 on
  each, and `--keytest` and `--authtest` (the partner and agent tests included) passed; on Windows
  Server 2022 after a second attempt of the job (see 10.5.4.0).

## OpenSSH Server PN Manager 2.1.0 (2026-09-27)

Keys for you, from start to finish: the setup wizard creates one, and the Key generator tab loads
the keys you have, changes their passphrase and exports them for PuTTY, WinSCP and FileZilla. The
server packages do not change: 2.1.0 is published on its own, as `manager-v2.1.0` by the CI
(`.github/workflows/manager.yml`), and runs with the 10.5.3.0 packages and earlier ones.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerPNManager.exe` | 1,003,520 bytes | `6E8C3DD3C1E9DDD373D7FA29927E2F60CB9D6B075B4AFB207F84926189A887A3` |
| `OpenSSHServerPNManager.exe.config` | 371 bytes | `38607418BB4655C3C736572F52DA1F35D926CCBF91AD1102F0DCDA164E798451` (unchanged) |

A fresh build of the source gives the same SHA-256.

Fixed:

- **The setup wizard could not create a key.** Its page *A key for you* could only add the `.pub`
  file of an existing key and sent you to the Key generator tab after the wizard, so the key-only
  choices on the next page stayed unavailable to anyone without a key. *Create a key for me* makes
  a key pair there (Ed25519 by default, protected by a passphrase, never over an existing key),
  allows it to log in as you, and offers to export the private key for the computer you connect
  from; the next page then offers key-only login.

Added:

- **Load key.** Reads OpenSSH keys, PuTTY `.ppk` files (versions 2 and 3) and PEM files, and shows
  type and size, format, whether a passphrase protects the key, the fingerprint, the comment and
  whether the key may log in here. No passphrase is needed for that. A PuTTY key is converted to a
  new OpenSSH key file with the same passphrase (the `.ppk` file stays), checked with `ssh-keygen`.
- **Change passphrase.** Changes, adds or removes the passphrase of a key with `ssh-keygen -p`. The
  current passphrase is checked before anything is written, the result is checked (the same key,
  it opens with the new passphrase and not without it), and the file comes back byte for byte,
  with its permissions, when anything fails. The askpass helper now tells the old passphrase from
  the new one, and passes an empty one ("no passphrase") on as well.
- **Export.** PuTTY `.ppk` version 3 (Argon2id, 8 MiB, 24 passes, AES-256) or version 2, OpenSSH
  private key (`bcrypt_pbkdf` and AES-256-CTR, as `ssh-keygen` writes it), OpenSSH public key and
  RFC 4716 public key; with the key's passphrase, a new one or none. Every copy is read back and
  checked before it is kept; a new private key file has the permissions ssh requires from its
  creation; a file already at the target is kept as `.bak-<date>`. On a drive that keeps no
  permissions (FAT32 or exFAT, as on most USB sticks) the export works and says that anyone with
  the drive can read the file. A `.ppk` passphrase is limited to ASCII characters, which PuTTY
  reads the same way on every system; a `.ppk` file with a passphrase in the ANSI code page is read
  as well.
- **Allow it to log in** for a loaded key, and the Key generator tab shows the key it works on.
- **Starting the setup wizard.** Besides the Dashboard: a button on the Key generator tab, an entry
  in the menu of the notification area icon, and `OpenSSHServerPNManager.exe --wizard` (also
  through the elevation prompt).

How the key files are handled: `KeyFiles.cs` reads and writes the OpenSSH and PuTTY formats in
memory, with `bcrypt_pbkdf` (Blowfish tables from `openbsd-compat/blowfish.c`), Argon2 and BLAKE2b
written for it, and AES and the SHA hashes of Windows (which FIPS mode allows). A private key never
goes to a temporary file without its passphrase; keys in other formats (PEM, or an OpenSSH key
encrypted with another cipher) are first rewritten by `ssh-keygen` with the same passphrase, in a
folder only the account can open, where every OpenSSH file is also checked before it is written to
its place. A PEM key is read from the key itself, never from a `.pub` file next to it. Crafted
files cannot keep the program busy: more than 2,000 `bcrypt_pbkdf` rounds, Argon2 above 256 MiB or
above 16 GiB times passes, and more Argon2 lanes than the memory allows are refused before any
work. When a file at the target cannot be moved aside, it stays where it is.

A review of the new code before release found the last three points and these, fixed as well:
the wizard's key creation reports a step that fails (allowing the key to log in, say) next to the
key it made instead of hiding it, and warns on its page while the new key exists on the server
only; allowing a key to log in no longer runs `sshd -T` on the window's thread; two backups in the
same second get distinct names; the wizard offers the key types clients use without extra
settings (ML-DSA stays on the Key generator tab).

Verified:

- `--unittest` 59 of 59 (51 before): BLAKE2b (RFC 7693) and Argon2d, Argon2i and Argon2id (RFC
  9106) test vectors, OpenBSD's `bcrypt_pbkdf` test vector, keys made by `ssh-keygen` 10.5.3.0 and
  the `.ppk` files WinSCP 6.5.7 made of them (the same key material), 18 write-and-read round
  trips, tampered, damaged and crafted files, an export onto a file that cannot be moved aside
  (the file stays), the askpass answers.
- `--selftest` without administrator rights, 104 of 107: the 11 new tests pass (changing, adding and removing
  a passphrase; export in every format and import from `.ppk` for Ed25519, ECDSA P-256, P-384,
  P-521 and RSA; a PEM key; the three key dialogs filled in and confirmed as a user would, a wrong
  passphrase refused and then the right one accepted). The three tests that need administrator
  rights fail as they do with 2.0.0 run the same way.
- Elevated, in the full build of this source (`.github/workflows/openssh.yml`, run 36313157331, started by hand on
  the branch): installed on Windows Server 2022, on Windows Server 2022 with the PowerShell 2.0
  engine, on Windows Server 2025 and on Windows 11 on ARM64, `--selftest` passed 107 of 107 on each,
  `--keytest` passed (an Ed25519 key through `.ppk` version 3 and an RSA 3072 key through version 2
  logged in after the round trip), and so did `--authtest`.
- Against the other programs, on Windows 11 with a private `sshd` 10.5.3.0 on 127.0.0.1: WinSCP
  6.5.7 logged in with all 20 `.ppk` files the manager wrote (five key types, versions 2 and 3,
  with and without a passphrase), PuTTY 0.85's `plink` with the 10 without a passphrase; `ssh`
  logged in with the OpenSSH files it wrote and with the keys it converted from WinSCP's `.ppk`
  files (Argon2id, 21 passes), which gave back the key byte for byte; a wrong passphrase was
  refused every time.

## 10.5.3.0 (2026-09-27)

The build that makes SFTP with AES about 3.5 times as fast on x64, with OpenSSH Server PN Manager
2.0.0, the management console under the project's name. OpenSSH 10.5p1, libfido2 1.17.0, libcbor
0.14.0 and zlib 1.3.2 are unchanged; LibreSSL stays 4.3.2, now with the CPU detection for MSVC and
the ARM64 workaround. The pull request's CI (run 36303283512) built x64, x86 and ARM64 and passed
the unit tests and the install tests on Windows Server 2022 and 2025, on Windows 11 on ARM64, and
on Windows Server 2022 with the PowerShell 2.0 engine, with the elevated `--selftest` (96 of 96), `--keytest` and
`--authtest` (including the four SFTP settings) of the new manager. Built, tested and packaged by
the CI from the tag `v10.5.3.0` (`.github/workflows/openssh.yml`, run 36304755653), which also
created the draft release with `SHA256SUMS.txt`, the SBOM and the attestations: 767 unit tests on
x64, x86 and ARM64; on each of the four machines 209 install and manager checks, 213 with
PowerShell 2.0, none failed (`--selftest` 96, `--keytest`, `--authtest` with the SFTP settings);
Pester E2E 159 passed, 0 failed, 1 skipped. OpenSSH Server PN Manager 2.0.0 also has a release of
its own, `manager-v2.0.0` (the same executable).

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSH-Win64-v10.5.3.0.msi` | 6,922,240 bytes | `ABE05A74E68C76ED051CABB7E86A8209F61770384431B4494FEBA45C76C0E920` |
| `OpenSSH-Win32-v10.5.3.0.msi` | 6,144,000 bytes | `C6C3645808FFA49455A9FA6C1FE488AFC1A838D8CC0D28DCDE496C85296BBAA6` |
| `OpenSSH-ARM64-v10.5.3.0.msi` | 6,660,096 bytes | `C8255A5A0A91FC26E49A29528606E56744570BE319830A55C58C461575BA5E3C` |
| `OpenSSH-Server-PN-v10.5.3.0.cdx.json` | 14,382 bytes | `8BD8FA26D0EB2E20BC1327984B773929F43438B5EA0C8C8700AC37B698AD76E8` |
| `OpenSSHServerPNManager.exe` (2.0.0) | 891,904 bytes | `E6CDF9BF6DA7A958731E498372CBBE1F84426B3EE96B6D0A47713C8672C968F8` |
| `OpenSSHServerPNManager.exe.config` | 371 bytes | `38607418BB4655C3C736572F52DA1F35D926CCBF91AD1102F0DCDA164E798451` |

Product codes: x64 `{3D8F440D-091D-4408-957A-C916E4335059}`, x86
`{705D2AD7-117F-4D56-AA7A-2FD651890EA4}`, ARM64 `{EAC16FF5-B702-428F-A72E-F0353B76461A}`. The
x64 `libcrypto.dll` of the release (artifact `bin-x64` of the run) encrypts with AES-128-GCM at
4.66 GB/s (`openssl speed -evp aes-128-gcm`, 16 KB blocks, Windows 11 Pro 26200). The owner
installed the release package on Windows Server 2008 R2 (the machine of the 10.5.1.0 hang report),
Windows Server 2019, Windows Server 2025 and Windows 11, and it passed on each (2026-09-27).

LibreSSL:

- **AES-NI and PCLMULQDQ are used on x64, so SFTP with AES is about 3.5 times as fast.** LibreSSL
  4.x built with Visual Studio never detected a CPU feature, for two reasons: its CPU detection
  (`crypto/arch/amd64/crypto_cpu_caps.c`, since 4.0 C with GCC inline assembly instead of the
  `cpuid-masm-x86_64.S` of 3.9) is compiled out for MSVC by LibreSSL portable ("disable cpu caps on
  windows for now"), and it runs from a function marked `__attribute__((constructor))`, which
  `opensslfeatures.h` defines away for MSVC, so nothing called it. The x64 build contains the AES-NI
  and GHASH assembly (`aesni-masm-x86_64.S`, `ghash-masm-x86_64.S`), but `aes_amd64.c` and
  `gcm128_amd64.c` never selected it, and every AES cipher ran on the table-based code. The same
  holds for Microsoft's official 10.0.0.0 package, which ships LibreSSL 4.2.0. The new overlay patch
  `msvc-x64-cpu-caps.patch` adds `__cpuidex` and `_xgetbv` (MSVC intrinsics) as the third branch of
  the detection and registers the initializer in the C runtime's `.CRT$XCU` table, which runs at
  load time as constructors do elsewhere. x86 and ARM64 run the initializer too; it has nothing to
  switch on there, because their MSVC builds have no assembly. Verified on 2026-09-27 on Windows 11
  Pro 26200 (x64, not elevated): LibreSSL 4.3.2 built with the patch, `-DLIBRESSL_TESTS=ON`, passed
  all 134 regression tests (`aes_test`, `aeadtest`, `gcm128test`, `evptest` and `testenc` now on
  the AES-NI and CLMUL paths). `openssl speed -elapsed -evp`, 16 KB blocks, one `openssl.exe` with
  the old and the new `libcrypto.dll`: aes-128-gcm 205 to 4,717 MB/s, aes-256-gcm 160 to 4,210
  MB/s, aes-128-ctr 263 to 16,263 MB/s. vcpkg applies the patch (`Install-VcpkgDependencies.ps1
  -Architecture x64`). SFTP of a 512 MiB file over the loopback, between the installed 10.5.2.0
  (port 22, its own client) and this repository's binaries with that `libcrypto.dll` (a second
  `sshd` run by the same user on 127.0.0.1:2222, its own client), median of 3 runs in each of two
  interleaved rounds, MB/s upload / download:

  | Cipher | 10.5.2.0 | With the patch |
  |---|---|---|
  | `aes128-gcm@openssh.com` | 154 / 162, 153 / 157 | 466 / 559, 507 / 635 |
  | `aes256-gcm@openssh.com` | 125 / 126, 119 / 125 | 510 / 428, 494 / 569 |
  | `aes256-ctr` | 144 / 153, 142 / 135 | 500 / 484, 500 / 460 |
  | `chacha20-poly1305@openssh.com` | 298 / 284, 294 / 276 | 292 / 321, 290 / 329 |

  A patched client with the unpatched server, and the other way round, transferred every file byte
  for byte with each AES cipher. With AES this fast, `ssh` and `sshd-session` each use about 0.8 s
  of CPU per 512 MiB, most of it outside the cipher. Larger buffers for the pipes between
  `sshd-session` and `sftp-server` (64 KiB instead of 4 KiB) were measured and left out: interleaved,
  505 / 582 MB/s with 4 KiB and 502 / 530 MB/s with 64 KiB. Larger SFTP requests (`-B 261120`) and
  more of them (`-R 256`) did not help either.

Installer:

- `preinstall.ps1` puts a new `Port` line before the sections that OpenSSH Server PN Manager keeps
  in `sshd_config` under both names (the Authentication tab's rules, under the new and the earlier
  name, and the new section of SFTP-only accounts), as it did before the first `Match` block.
  `tests\preinstall.Tests.ps1`: three new cases; 120 checks pass on PowerShell 5.1 and with
  `-Version 2`.

OpenSSH Server PN Manager 2.0.0:

- **The project's name.** The console is now OpenSSH Server PN Manager: `OpenSSHServerPNManager.exe`
  in `tools/OpenSSH-Server-PN-Manager`, product OpenSSH Server PN, company and copyright patnawa in
  the file properties. What the earlier name left on a machine carries over: the preferences
  (copied once from `HKCU\Software\OpenSSH Server Manager`), the Authentication tab's rules section
  (its earlier start line is read, and written under the new name at the next *Apply*), and the
  firewall block list (the rule "OpenSSH Server Manager: blocked addresses" is still read and kept
  up to date). The version is 2.0.0 because the file name changed.
- **About**: product, version, publisher, licence, the server's paths and versions, links to this
  project's website, releases and issue tracker only (the link to the Win32-OpenSSH wiki is gone),
  and *Copy details* for a problem report.
- **SFTP tab.** SFTP on or off (`Subsystem sftp`); *Log file transfers* (`sftp-server -l INFO`: the
  *OpenSSH/Operational* log gets each file opened and closed with its bytes, each rename, removal,
  new folder and refused request, with the account); and **SFTP-only accounts and groups**, one
  marked section of `Match` blocks like the Authentication tab's: `ForceCommand internal-sftp`,
  terminals and every kind of forwarding off, optionally `ChrootDirectory` (a folder the account
  sees as `/`, `%u` for one folder per account) and download only (`-R`). *Apply* creates the
  folders of user rules and shared group folders with SYSTEM, Administrators and the account only
  (parent folders it has to create with SYSTEM and Administrators only, so that no account can
  create the folder of another next to its own), or adds the account to an existing folder and
  names in its question an owner or other accounts that can open it. It warns, with *No* as the
  default, when the rules would make your own account SFTP-only. Then it saves with the preview,
  `sshd -t`, the backup and the keep-or-restore question. *Show its SFTP access* works out with `sshd -T` what the settings
  mean for any account. A section edited by hand is left alone; SFTP cannot be switched off while
  there are SFTP-only accounts.
- Sessions: an *Activity* column (SFTP, scp, or the shell or command a session runs, from the
  programs it started) and the number of SFTP sessions. Dashboard: an SFTP line. Logs: *SFTP
  transfers*. Hardening: *SFTP* (its program exists, transfers logged) and *SFTP-only accounts*
  (the folder of every user rule exists); *Fix selected* opens the SFTP tab.
- Fix: the firewall rule of the package ("OpenSSH SSH Server Preview (sshd)") missing, the rule the
  manager creates in its place ("OpenSSH SSH Server (sshd)") was never found: through `dynamic`, the
  COM error of a missing rule arrives as `FileNotFoundException`, not `COMException`, and ended the
  lookup. The block list dialog had the same fault.
- Tests: `--unittest` 51 (7 new: SFTP logging, rules written and read back, a hand-edited section,
  folders and `%u`/`%h`, the earlier name's rules section, session activity, file properties and
  links); `--selftest` 96 (also `sshd -T` of SFTP-only rules, the permissions of the folders it makes, and SFTP changes kept until *Apply*);
  `--authtest` with four SFTP settings and real transfers: SFTP for everyone (8 MiB each way, byte
  for byte), an SFTP-only account confined to its folder (the files land there; `cd ..`, `/../..`,
  a drive letter and an upload outside are refused; commands are refused), a download-only group
  with a shared folder, and SFTP off. Verified here, not elevated: `--unittest` 51 of 51;
  `--selftest` 93 of 96, the 3 that need administrator rights failing as expected; `--screenshot`.
  The SFTP-only settings exactly as the tab writes them were tried by hand against a second `sshd`
  run by the same user: `sshd -t` and `sshd -T` accept them; in the folder, upload, `mkdir`, rename
  and download work and every escape fails; download only refuses upload, removal, `mkdir` and
  rename; a command gets *This service allows sftp connections only.*; the event log has the
  transfer lines.

## 10.5.2.0 (2026-09-26)

The build that repairs the ARM64 package and makes the installer work on Windows 7 and Windows
Server 2008 R2, with the other installer changes and the CI below and OpenSSH Server Manager
1.6.0. OpenSSH 10.5p1, libfido2 1.17.0, libcbor 0.14.0 and zlib 1.3.2 are unchanged; LibreSSL
stays 4.3.2 with the ARM64 workaround. Built, tested and packaged by the CI from the tag
`v10.5.2.0` (`.github/workflows/openssh.yml`, run 36242773841), which also created the draft
release with `SHA256SUMS.txt`, the SBOM and the attestations. The tag first pointed at the commit
before the Windows 7 fix (run 36238981664). That draft was never published, and the tag was moved
to the fix and the release built again.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSH-Win64-v10.5.2.0.msi` | 6,922,240 bytes | `4E80A1A5960E8F4BC79CEC0858E53B9BC824F28216BB87CBB0004EF448FF4975` |
| `OpenSSH-Win32-v10.5.2.0.msi` | 6,139,904 bytes | `5765CC556406478C4CE8901FA5B4ABECB80613E7B599461B05C39C8B5D4FECC9` |
| `OpenSSH-ARM64-v10.5.2.0.msi` | 6,660,096 bytes | `35F6A258760C0FB8ADB0DCC8D91E189F71D92E50D38D26653913B7B7EFA9B4FC` |
| `OpenSSH-Server-PN-v10.5.2.0.cdx.json` | 14,357 bytes | `4DC2DBFF1AEE57FFF0CB93FFB1D55F114C2AF2FEEEAFB3FD48712FE96665DC77` |
| `OpenSSHServerManager.exe` (1.6.0) | 818,688 bytes | `3DE33B00C2965077870F61833B2139F13B95DDD5BBF663F448B92A37492E1C8D` |

Product codes: x64 `{C4C6F50F-9551-403F-9B28-E36B16383154}`, x86
`{DBEA3D60-9B23-4E9F-89DA-07D631FB4E9E}`, ARM64 `{87F1C4D6-7A71-4555-BA6D-F0BBEDEF2240}`.

Installer:

- **The installation no longer hangs on Windows 7 and Windows Server 2008 R2.** Reported on
  2026-09-26 on Windows Server 2008 R2 with Microsoft's OpenSSH 10.0.0.0 installed: the
  installation stopped without an error. Once `msiexec.exe` had been ended in Task Manager, the
  next attempt failed with *another installation is already in progress*. The installer runs its
  steps through WiX's `WixQuietExec`, which gives `powershell.exe` a pipe as standard input and
  keeps it open until the process has ended. Windows PowerShell 2.0, the version these systems
  ship with, reads a redirected standard input to its end before it exits, so the first step
  never ended, while the installation went on waiting in the Windows Installer service.
  PowerShell 3.0 and later read standard input only for a command that uses `$input`, which is
  why Windows 8 and later, and Windows 7 with WMF 3.0 or later, were not affected. Every
  `powershell.exe` command line now has `-InputFormat None`. The firewall step no longer passes
  `REMOVE` and `KEEP_INBOX_OPENSSH`, which it does not use, so that its command line still fits
  the 255 characters of `CustomAction.Target`. The pre-install step logs the PowerShell version
  on its `mode=` line. `tests\package.Tests.ps1` checks the switch on every command line and the
  length of every target. The CI runs every install scenario a fourth time, on Windows Server 2022
  with both packages starting the PowerShell 2.0 engine (`-Version 2`), and ends and fails any
  `msiexec` that runs longer than 20 minutes. docs/INSTALL.md, section 8, says how to end a hung
  installation. Verified on GitHub's `windows-2022` runner, which has the PowerShell 2.0 engine
  (feature PowerShell-V2), on 2026-09-26. `powershell.exe` 2.0, 64-bit and 32-bit, with a
  standard input pipe held open, hung until it was killed after 30 s. With `-InputFormat None` it
  exited in 0.2 s. 5.1 exited in either case, unless the command used `$input`. The x64 package
  of the first `v10.5.2.0` tag run, with `-Version 2` added to its command lines, hung at its
  first step with a PowerShell 2.0 process running as SYSTEM, and a second `msiexec` meanwhile
  returned 1618, as reported. Ending `powershell.exe` four times let it finish with exit code 0 and
  nothing missing, because each step had done its work before it started waiting. Its uninstall
  hung once in the same way. The same package with `-InputFormat None` on PowerShell 2.0
  installed in 6 s and uninstalled in 1 s. It also installed over Microsoft's
  `OpenSSH-Win64-v10.0.0.0.msi` in 6 s and kept the Private network of Microsoft's rule. In the
  CI of the fix (pull request #2) and of this release (run 36242773841), every install scenario
  passed with the steps on PowerShell 2.0, and every pre-install step reported PowerShell 2.0:
  199 checks, none failed. The owner then installed the release package on the Windows Server
  2008 R2 machine of the report, and it passed.
- **The firewall rule keeps its settings on upgrade.** 10.5.1.0 removed the rule with the old
  package and created it again with port 22 and the default networks, so a server moved to port
  2222 lost remote access after an unattended upgrade. The rule's ports, networks, enabled state
  and allowed remote addresses are now saved before the old package is removed and put back on
  the new rule; a rollback puts them back on the old package's rule. `FIREWALL_PROFILES` and
  `SSHD_PORT` take precedence. To make room for the save step, `InstallExecute` now comes
  before `RemoveExistingProducts` (Windows Installer allows no deferred action between
  `InstallInitialize` and `RemoveExistingProducts`, ICE63).
- **`SSHD_PORT=<n>`** sets the port of the firewall rule and of `sshd_config` (after the services
  started; backup kept; restored when `sshd` does not listen there) and restarts `sshd`.
- **`ACTIVE_SESSIONS=abort`** stops the installation before anything changes (exit code 1603)
  while SSH sessions are open; `close`, the default, ends them as before.
- **Error control Normal** for `sshd` and `ssh-agent` (it was Critical).
- **Native PowerShell for the custom actions** of the x64 and ARM64 packages (`WixQuietExec64`).
  `WixCA` is an x86 binary, and `WixQuietExec` started the 32-bit PowerShell of `SysWOW64`; on
  GitHub's Windows 11 ARM64 runner that emulated PowerShell took about 75 seconds to start, so
  the four steps of an install cost five minutes and a rollback several more.
- **ARM64**: the package scheduled the x86 WiX firewall actions a second time, so the rule was
  created and removed twice; it uses the ARM64 action now.
- The script is embedded as two smaller scripts without comments and with LF line ends, so both
  fit `powershell.exe`'s command line and the package no longer depends on the line endings of
  the checkout; `.gitattributes` pins `preinstall.ps1` to CRLF.
- Verified here without administrator rights: x64, x86 and ARM64 packages built with full ICE
  validation (0 warnings); `tests\preinstall.Tests.ps1` 118 checks passed (the record of the
  live firewall rule read without changing it, `sshd_config` edits including the real
  `sshd_config_default`, ReplaceFile keeping permissions); `tests\package.Tests.ps1` 79 to 80
  checks per package passed (sequence, action types, ErrorControl 32769, launch conditions
  evaluated by Windows Installer: 22, 65535 and 0022 accepted; 0, 65536, `+22`, ` 22` and
  `22' ; calc ; '` refused); the session check started as the package starts it: exit 0 with no
  session, exit 1 with a connection open. Then on GitHub's runners (2026-09-26, Windows Server
  2022 and 2025): install, upgrade with the rule at 2222/Private kept, repair, a forced failure
  after `StartServices` rolled back with the rule and the previous package restored, downgrade
  refused (1603) and allowed with `SSHD_PORT=2200` (`sshd` on 2200, rule and `sshd_config`
  updated), `ACTIVE_SESSIONS=abort` refused with the session alive and `close` ending it,
  uninstall: 182 checks per machine, all passed.

Libraries:

- **The ARM64 package of 10.5.1.0 does not work, and the cause is fixed.** The first time the
  ARM64 binaries ran, on GitHub's `windows-11-arm` runner on 2026-09-26, `unittest-sshbuf` and
  `unittest-hostkeys` crashed at their first elliptic-curve operation, `unittest-kex` and
  `unittest-sshkey` hung, and the MSI ended with error 1920: `sshd` generates the host keys
  before it reports itself started, and never did. The Visual Studio 2022 ARM64 optimizer emits
  an arithmetic instead of a logical right shift when LibreSSL's generic `bn_ct_ne_zero()` is
  inlined, so the constant-time masks of the Montgomery multiplication are wrong and every EC,
  RSA and DH operation fails ([libressl/portable#1403](https://github.com/libressl/portable/issues/1403);
  Microsoft fixed the compiler in Visual Studio 2026 v18.8.2). The overlay port now applies
  LibreSSL's own workaround, `msvc-arm64-bn-ct-ne-zero.patch` from their pull/1355:
  `bn_ct_ne_zero()` through the `_CountLeadingZeros64` intrinsic on MSVC ARM64. No LibreSSL
  release carries it yet (4.3.2 is the newest); drop the patch with one that does. x64 and x86
  use assembly and 32-bit limbs there and were never affected; 10.5.1.0's x64 and x86 packages
  passed every test on the same day. The crypto probes on the unpatched ARM64 build, in a native
  ARM64 process: `BN_mul` and `BN_mod_exp` correct, `RAND_bytes` fine, the ed25519 key (OpenSSH's
  own arithmetic) and `sshd -t` fine; P-256 `EC_KEY_new_by_curve_name` NULL with "point is not on
  curve", a P-384 key generated but failing `EC_KEY_check_key`, P-521 fine, ECDSA generation
  failed, RSA generation still running after 180 s. **Verified with the patch** on the same
  runner, 2026-09-26: all 767 unit tests pass (`unittest-kex` 332, `unittest-sshkey` 98,
  `unittest-sshbuf` 121, `unittest-hostkeys` 18 among them), every probe is fine (RSA generation
  in one second), and the ARM64 package installs (101 s), passes the manager's `--check`,
  `--selftest` (86 tests), `--keytest` and `--authtest`, and the upgrade (rule kept), repair,
  rollback, downgrade with `SSHD_PORT=2200`, `ACTIVE_SESSIONS` and uninstall scenarios: 195
  checks, none failed. That is the first ARM64 build of this project that runs.

Build:

- **Reproducible executables.** `Directory.Build.targets` next to the Visual Studio projects adds
  `/Brepro` (compiler and linker) and `/PDBALTPATH:%_PDB%` (linker): no time stamps in the
  objects and PE headers, no build-folder path in the debug directory. Two clean x64 builds of
  `ssh-keygen.exe` made minutes apart here were byte-identical (SHA-256 `40BCB7EC…97C9`). The
  vcpkg libraries are not covered yet.

CI and releases:

- `.github/workflows/openssh.yml` builds x64, x86 and ARM64, runs the OpenSSH unit tests
  (ARM64 binaries run for the first time, on windows-11-arm), installs the packages on Windows
  Server 2022 and 2025 and Windows 11 on ARM, runs the manager's `--check`, `--selftest`,
  `--keytest` and `--authtest`, and tests upgrade, repair, a failed installation rolled back (a
  copy of the package with a custom action that fails after `StartServices`), downgrade,
  `SSHD_PORT`, `ACTIVE_SESSIONS` and uninstall. A tag creates a draft release with an SBOM and provenance
  attestations; Authenticode signing when configured.
- `manager.yml`: actions pinned to commit SHAs, a reproducibility report, attestations.
- Weekly upstream version check, Dependabot for actions, winget manifests, Intune notes,
  a pull request template, CODEOWNERS, and issue routing that sends bugs of this build here.
- Verified here: `actionlint` 0 errors in the three workflows; the scripts parse; the unit-test
  runner on the local binaries (7 of 8 binaries pass without administrator rights, 686 tests;
  `unittest-win32compat` needs them); the SBOM of 10.5.1.0 against the CycloneDX 1.5 schema;
  `winget validate`. First runs on GitHub, 2026-09-26 (pull request #1): the manager workflow
  and, in `openssh.yml`, the x64, x86 and ARM64 builds, the x64 and x86 unit tests (767), the
  x64 install tests on Windows Server 2022 and 2025 and the release files all passed; the two
  ARM64 jobs found the LibreSSL defect above. The Pester job first ran with Pester 4.9.0: 113 of
  160 tests passed, and the 46 failures were its file assertions, which Pester 4 reads as
  collection checks; it installs 3.4.6 now. With 3.4.6 it reached the certificate tests and
  waited there for a key passphrase until the job timeout, in all three runs. The tests set
  `SSH_ASKPASS` only when `$IsWindows` is true, and Windows PowerShell does not define it. The
  workflow now sets it (pull request #3, after the release). In that pull request's CI the suite
  ran to the end for the first time, in 12 minutes: 143 passed, 16 failed, 1 skipped. 13 of the 16
  failures came from Windows PowerShell 5.1: upstream runs the suite in PowerShell 7
  (`src/.azdo/ci.yml`). The affected features were `Join-Path` with several child paths, empty and
  quoted native arguments, and pipes to native commands with a byte order mark. The job runs in
  `pwsh` now, which no longer needs the `$IsWindows` workaround (pull request #5). The other 3, the
  `Include` tests of `SSHDConfig.tests.ps1`, looked for `loglevel DEBUG3` case-sensitively. Since
  upstream commit f2b815e4 (2026-05-31), `sshd -T` prints `LogLevel DEBUG3`; `Include` itself
  worked. The tests compare with `-contains` now, as upstream made its own tests case-insensitive.
  Result: 159 passed, 0 failed, 1 skipped (run 36247314582). The step also exits 0 explicitly;
  before, it ended with the exit code of the last native command a test ran.

## OpenSSH Server Manager 1.6.0 (2026-09-26)

A safety pass over every save of `sshd_config`, and the window a daily administrator asked for:
a setup wizard, dark mode, a client tab, failed logins by address with a firewall block list,
fixes per hardening check, and an icon in the notification area. Published with the release
`v10.5.2.0` and in a release of its own, `manager-v1.6.0`, by the CI.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerManager.exe` | 818,688 bytes | `3DE33B00C2965077870F61833B2139F13B95DDD5BBF663F448B92A37492E1C8D` |

Rebuilt from a fresh CRLF checkout with the same compiler, the executable has the same SHA-256.

Fixed:

- **A restart that locked you out was kept.** *Save and restart* rolled back only when `sshd`
  did not start. A configuration that passes `sshd -t` and starts can still refuse everyone new:
  a typo in `AllowUsers`, a `ListenAddress` this computer does not have, a port the firewall
  blocks. After a restart the server is now checked (every configured port listens and answers
  with an SSH banner, the firewall rule admits the ports, the `AllowUsers`/`DenyUsers`/
  `AllowGroups`/`DenyGroups` of your own account), and you are asked to keep the new settings.
  Without an answer within 60 seconds, or with *Restore*, the previous file comes back and `sshd`
  restarts. When `sshd` does not start, the previous file now comes back without a question (it
  asked before, and *No* left `sshd` stopped).
- **Editing a list removed the lines it did not show.** `sshd` adds up every `AllowUsers`,
  `AllowGroups`, `DenyUsers` and `DenyGroups` line (`servconf.c`: "appends to list"). The field
  showed the first line and a save commented out the others, which changed who may log in. The
  fields now show every line together and a save writes them as one line.
- **Editing Port or ListenAddress removed the other ports and addresses.** The hint said the other
  lines stay; the save commented them out, so `sshd` stopped listening there. Only the first line
  is edited now.
- **`ListenAddress ::1` meant port 1.** The port was read from the text after the last colon, so
  a bare IPv6 address without a `Port` line gave port 1 to the dashboard, the firewall suggestion
  and the checks. Only `[address]:port` and `host:port` carry a port now.
- **A comment after a value blocked saving.** `MaxAuthTries 4 # policy` was read with its comment,
  so the field showed `4 # policy`, and every save of the Settings tab failed its number check.
  Comments after a value are now separated the way `sshd` does it (a `#` at the start of an
  argument, outside quotes) and stay on the line when the value changes. Only changed fields are
  checked.
- **Prose was taken for a commented example.** Setting `Port` could replace a comment such as
  `# Port forwarding is used by ...`; only `#Port 22` (no space after the `#`, as in
  `sshd_config_default`) counts as an example now.
- **Included files.** A new setting is written before the first `Include`, so it wins over an
  included file (`sshd` takes the first value). The Settings tab says when the file includes
  others, and after a save it reports every changed value that `sshd -T` does not show.
- **Changes made meanwhile were overwritten.** A save wrote over `sshd_config` even when another
  program or Notepad had changed it since the window read it. The SHA-256 of the file as read is
  compared first; a changed file is written only after a question, and it is kept as a backup.
- **Backups.** Two saves within one second shared a backup name, so the first backup was lost;
  the second now gets `-2`. The newest 50 backups are kept. The live file is written next to
  `sshd_config` and swapped in with `ReplaceFile`, which keeps its permissions, so a crash or a
  full disk never leaves half a file.
- **The owner of authorized_keys.** `sshd` refuses a key file whose owner is not the account,
  SYSTEM or Administrators. A file written by an administrator whose objects are owned by the
  account (not the Administrators group) was refused; every write now sets such an owner to
  Administrators.
- **The window froze.** Starting and stopping the service (up to 40 seconds each), `sshd -t` and
  `sshd -T`, the SYSTEM check (up to 60 seconds), reading events and the hardening checks ran on
  the window's thread, which then showed "Not Responding". They run in the background now, with
  a progress bar; reading events can be cancelled. Fingerprints of authorized keys are worked out
  once per key instead of by one `ssh-keygen` per key on every reload.
- **The default shell was written at every save.** A save of the Settings tab wrote the default shell
  to the registry every time; it is written only when it changed.
- **The inbox C# 5 compiler could not build the source**, although `build.ps1` fell back to it
  (the source uses exception filters of C# 6). The script now requires the Roslyn compiler, and
  warnings stop the build.

New:

- **Preview before every save**: the lines added and removed, with their context; *Save* or
  *Cancel*. It can be switched off.
- **Access check before every save**: a warning when the account running the manager would be
  refused by `DenyUsers`, `AllowUsers`, `DenyGroups` or `AllowGroups`, decided in the order of
  `allowed_user` in `auth.c`: the lists lower-cased and `DOMAIN/name` read as `domain\name` as
  `servconf.c` does on Windows, and groups matched like `ga_match` in `win32_groupaccess.c` (one
  entry with `*` or `?` makes sshd compare the whole list by name, so `sshusers` then no longer
  matches the domain group `corp\sshusers`).
- **Backups**: a list of the backups with what restoring each one would change; restore or
  delete.
- **Setup wizard**: port and network profiles, your key, key-only login for administrators or
  everyone (offered only once a key is authorized for you), the recommended settings, and
  `AllowGroups`; applied in one save and one restart with the keep-or-restore question.
- **Client tab**: `known_hosts` with fingerprints (remove entries; add a server's keys from
  `ssh-keyscan` after comparing fingerprints), the `Host` blocks of `.ssh\config` (add, edit,
  remove, connect; other lines of a block are kept), and the keys in `ssh-agent` (add with the
  passphrase through `SSH_ASKPASS`, remove, start the agent).
- **Logs tab**: a period (last hour, 24 hours, 7 or 30 days, all), multi-select, *Copy selected*,
  *Export* (CSV, HTML, text), event details with Enter, and *Failed logins by address*: failed and
  abandoned logins by client address with their count, time span and the account names tried
  (the address is read from the end of each message, so a user name such as
  `x from 10.1.2.3 port 22` cannot put an innocent address on the list),
  and a firewall block rule for `sshd`'s ports kept by hand (block, unblock; this computer's own
  addresses are refused, an address with an open SSH connection warns first).
- **Hardening tab**: *Fix selected* (settings in one save and one restart; service, host keys, key
  file permissions and public-network exposure after a question; login methods and login
  restrictions open their tab) and *Export report*.
- **Notification area**: an icon with the service state and a menu; notifications when `sshd`
  stops without the manager stopping it, and when failed logins cross a threshold (10 within 5
  minutes by default).
- **Dark mode and high contrast**: like Windows, light or dark (About tab); dark title bars, lists,
  tabs, status bar and dialogs; high contrast always uses the system colours.
- **Keyboard**: Ctrl+S saves the tab shown, F5 refreshes it, Ctrl+1 to Ctrl+9 open the tabs,
  Ctrl+F, F3 and Shift+F3 find in the text tab, Enter opens and Delete removes the selected item
  of a list. Lists sort by a click on a column header (not the lists whose order matters).
- **Sessions**: several sessions can be selected and disconnected at once.
- **Firewall tab**: asks before the rule is switched off or would no longer allow `sshd`'s port.
- **A new port and the firewall rule**: after a port change the rule gets the new port *added*;
  a rule that had a single port drops the old one only when the new settings are kept, and when
  they are not kept (or `sshd` does not start) the rule gets its old ports back with the old file.
  1.5.0 moved the rule to the new port at once and left it there when the file was rolled back.
- **Connect** (Dashboard and Client tab) starts `ssh` without administrator rights
  (`runas /trustlevel:0x20000`): `ssh` reads the user's own configuration, which can run
  commands, and those must not run with the manager's rights. A host alias that starts with `-`
  is refused, and `--` ends the options.
- **Restart** on the Dashboard asks first, like Stop.
- **Preferences** on the About tab, stored in `HKCU\Software\OpenSSH Server Manager`.
- `--screenshot` also renders the new dialogs and the wizard pages, and takes `--theme dark|light`;
  `build.ps1 -Csc` builds with another Roslyn compiler.

Verification (Windows 11 Pro 26200, not elevated: no administrator rights were available in this
session):

- `--unittest`: all 44 tests passed (20 before), on the fresh build and on the committed executable.
- `--selftest`: 83 of 86 passed. The three failures read the live host keys (`sshd -t` and
  `sshd -T` on the live configuration: "no hostkeys available") and the security of the services,
  which needs administrator rights; they passed elevated with 1.5.0 and the code under them did
  not change. The new window tests pass: a Settings save that keeps the second `Port` line and
  writes the two `AllowUsers` lines as one, a save refused because the file changed meanwhile
  (with a host key of its own, so `sshd -t` runs without administrator rights), the preview's
  added and removed lines, and the dark and light palettes; text still fits at 100% and 150%,
  and every new input has a name for screen readers.
- `--screenshot` in light and dark: every tab, the dialogs and the wizard pages were looked at.
- On GitHub's runners (2026-09-26, Windows Server 2022 and 2025, elevated): `--selftest` all 86
  tests, `--keytest` every key type with and without a passphrase (ML-DSA skipped: not enabled
  on the server), `--authtest` all nine login-method settings with real logins. Still manual:
  the paths that restart the live service through the window (keep or restore after a restart,
  the failed start).

## OpenSSH Server Manager 1.5.0 (2026-09-26)

A review of the window: three bugs fixed, and the window now keeps unsaved changes, checks fields
as you type, stays responsive while it refreshes, scales on high-DPI displays and names its
controls for screen readers. The program has its own icon. Tested against the installed
10.5.1.0 package, which also found a cleanup bug in `--authtest`.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerManager.exe` | 652,800 bytes | `B4BCA5D3EE5AF2E3501D6B47B03F9BE228CD5C610CC3C75C5B56144D26D5573E` |

The size grew with the icon, which the executable carries twice: as its Windows icon, and as a
resource the window loads with all ten sizes.

Published in the releases [manager-v1.5.0](https://github.com/patnawa/openssh_server_pn/releases/tag/manager-v1.5.0) and
[v10.5.1.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.1.0), each with `SHA256SUMS.txt`. The first publication, earlier the same day, had an
`.exe.config` that differed between the two releases in its line endings and `SHA256SUMS.txt`
files with CRLF line endings; both releases were published again with one `.exe.config`
(SHA-256 `38607418...98451`, as in `bin`) and LF sums, which `sha256sum -c` reads.

Fixed:

- **A refused save reached the file through another tab.** The Settings tab wrote its fields into
  the configuration all tabs share before checking them. When the save was refused (a field that
  is not a number, an unclosed quotation mark, or `sshd -t`), those edits stayed. The next save of
  another tab then wrote them without showing them: *Apply* on the Authentication tab, *Apply
  recommended settings*, or enabling an ML-DSA key type. For example, *Permit empty passwords*
  **yes** with a mistyped *Max auth tries* was refused, and a later *Apply* of login methods wrote
  `PermitEmptyPasswords yes`. Every save now edits a copy and adopts it only after it was saved.
- **The Authentication tab wrote old rules over the file.** After *Reload*, a save on the text
  tab, *Restore a backup* or *Reset to shipped defaults*, the tab kept its rules. *Apply* then
  wrote them over the rules in the file. All tabs now show the file after such a change. Login-method
  changes not applied yet are kept when the file's login methods did not change.
- **Replacing a key could lose the old one.** The key generator moved an existing key aside before
  it made the new one; when that failed, the old key stayed under its `.bak-` name. It now goes
  back to its place.
- **Headings were smaller than the text.** Thirteen bold headings (the Dashboard captions, section
  titles) used the system default font of 8.25 pt instead of the window's 9.5 pt.
- **`--authtest` left its test profiles behind.** `sshd` keeps a profile loaded, so `--authtest`
  registers a one-time startup task that deletes the profile of its temporary account after the
  next restart. The task ran about ten seconds after boot, when WMI or the User Profile Service
  did not answer yet; it ignored every error, deleted nothing, kept itself and reported success
  (result 0). Two profiles from 25 September survived the restart of 26 September. Run on demand
  once Windows was up, the same task deleted its profile and removed itself. The task now starts
  two minutes after boot, retries for six minutes, and ends with 1 while the profile remains, so
  its result is no longer 0 when nothing happened. The two leftover profiles were cleaned up
  here.
- **Restart and Stop said sessions are disconnected.** They are not: on a service stop, `sshd`
  closes its listening sockets and exits (`sshd.c`), and each connection is a separate
  `sshd-session.exe` process. The texts now say that connected sessions stay connected.

New:

- **Unsaved changes.** The Settings, Authentication and text tabs show `*` when they have changes
  not saved. When another tab saves, typed values stay; the text tab says the file changed and
  that *Save* would write over it. *Reload* on a tab discards that tab's changes only. Closing the
  window lists the tabs with unsaved changes and asks first.
- **Fields checked as you type.** Numbers and the Allow and Deny lists show an error icon and the
  error in red next to the field; *Save* refuses the same errors.
- **Background refresh.** The Dashboard and Sessions refresh every 5 seconds on a background
  thread. Starting one takes under 1 ms of the window's time. Found on the way: the firewall query
  walked every firewall rule through COM, which took about 150 ms per rule on a background thread
  (1,100 rules on the test machine); it now asks for the rule by name, in 6 ms.
- **High-DPI displays.** All sizes scale with the display (the manifest declares system DPI
  awareness, so Windows does not scale the window itself), and buttons are never narrower than
  their text. `--ui-scale 1.5` lays the window out as on a 150% display.
- **Program icon.** A blue Windows 11 style tile with a white key whose head is a small terminal
  showing a `>_` prompt: SSH keys and the shell in one shape. The 16, 20, 24 and 32 px images are
  drawn pixel by pixel, so the title bar and the taskbar show a sharp icon, not a shrunken one.
  The executable carries it for Explorer and the taskbar; the window, its dialogs and the About
  tab use it too. `icon\render.py` draws every size and writes `icon\app.ico`; running it again
  gives the same file. It was chosen from four concepts (key tile, shield, secure tunnel, server
  with lock), each drawn at every size and compared on light and dark backgrounds.
- **Screen readers.** Every text box, list and number field has an accessible name; field errors
  are in its accessible description.

Verification, with the final binary above, against the installed OpenSSH Server PN 10.5.1.0 x64
package (`OpenSSH-Win64-v10.5.1.0.msi`, the hash listed under 10.5.1.0 below):

- **Install:** `msiexec /i ... /qn` from a prompt that was not elevated failed with 1603, Error
  1925 (*You do not have sufficient privileges*), and rolled back, as INSTALL.md says. Elevated,
  it returned 0: `sshd` and `ssh-agent` running with automatic start, port 22 on IPv4 and IPv6,
  the firewall rule for the Domain and Private networks.
- **`--unittest`:** all 20 tests passed, also from a prompt that was not elevated, with
  `__COMPAT_LAYER=RunAsInvoker`.
- **`--selftest`:** all 59 tests passed. The new ones were first seen failing: the three window
  bugs with their reported symptoms (the refused save left `PermitEmptyPasswords yes`, *Reload*
  kept rule `bob` over `carol`, a failed replacement left only `id_old.bak-20260926-120000`); text
  that does not fit (41 places at 150%, then 13 headings in a smaller font, then none); the
  background refresh (it did not finish in 30 s until the firewall query asked for the rule by
  name); the icon test (before `app.ico` existed). The window tests use a scratch `sshd_config`,
  the firewall test a disabled rule of its own, removed afterwards.
- The test with random names ran for the first time and at first claimed too much: `sshd` cannot
  match a `Match User` name that starts with `#`, quoted or not (`match_cfg_line` in
  `servconf.c` reads it as a comment). The Authentication tab already refuses `#` in names. The
  test now checks the Allow and Deny path with all characters (37 names read back by `sshd -T`)
  and the Authentication tab with the names it accepts (22 rules).
- **`--check`:** OK. It warns about keyboard-interactive, which this machine's `sshd_config`
  still leaves on.
- **`--keytest`:** all passed: twelve key pairs (Ed25519, ECDSA P-256, P-384, P-521, RSA 3072 and
  4096, each with and without a passphrase) logged in; a wrong passphrase and an unauthorized key
  were refused. ML-DSA was skipped: not enabled on this server.
- **`--authtest`:** all nine settings passed with real logins.
- **Sessions during Restart and Stop:** a key login to this server printed one line a second for
  40 seconds. It went on through a restart of `sshd`, through 7 seconds with `sshd` stopped, and
  through the start; its two `sshd-session.exe` processes kept their IDs, a new login worked after
  the start, and `ssh` ended with 0 and all 40 lines.
- **The profile-removal task:** re-registered with the fix and run on demand, it deleted the
  profile of an account whose profile was not loaded, then removed itself (0); for the account
  whose profile `sshd` still held, it kept the profile and itself and ended with 1.
- After all runs the live `sshd_config` had its original hash and time stamp;
  `administrators_authorized_keys` was absent, as before; the services, the local accounts and
  the number of firewall rules were unchanged.
- **`--screenshot`:** all tabs, the About tab with the icon, and the rule dialog, at 100% and 150%.
- **CI on GitHub** (`.github/workflows/manager.yml`, its first runs): the first run stopped at the
  build step, because PowerShell does not expand `$env:TOOL` in a bare command name; fixed with
  the call operator. It then passed: all 20 unit tests on the runner's build and on the committed
  executable, and the version check. The runner's compiler (Visual Studio 18) built the same
  bytes as the one here (Visual Studio 2022 Build Tools): SHA-256 `B4BCA5D3...D5573E` on both, so
  the committed executable can be checked against the source.

Not tested here:

- The fixed profile-removal task at a real startup. One task, for the profile `sshd` still
  holds, waits for the next restart of this machine.
- A real 150% or 200% display. `--ui-scale` simulates one; the status bar keeps the system font
  there.
- A screen reader.
- A Kerberos login: no Active Directory domain.

## OpenSSH Server Manager 1.4.0 (2026-09-26)

Account names with an apostrophe work in login rules and in the Allow and Deny fields. The
dashboard says when saved settings are not in effect yet. There is a fast unit-test mode for CI,
and the source is split into one file per area.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerManager.exe` | 254,464 bytes | `D74BC261405C3AEAD4958DB1F73A04CD037A2D81F026682CD21AA982C9FB6E35` |

The executable is now committed in `tools/OpenSSH-Server-PN-Manager/bin/`. With the Roslyn compiler
the build is deterministic: two builds here gave the same hash.

Fixed:

- **Rules for names with an apostrophe.** Windows allows `'` in account names (`o'brien`). A rule
  for one was written as `Match User o'brien`, and `sshd` rejected the whole file with
  `invalid quotes`, so *Apply* could not save it. `sshd` splits `sshd_config` lines like a shell
  (`argv_split` in `misc.c`): `'` quotes as well as `"`, and `\'`, `\\`, `\"` are escapes. Names
  are now written with the quoting `sshd` expects, and read back the same way. A domain account
  whose name starts with an apostrophe (`contoso\'neil`) was also affected: `sshd` read `\'` as an
  escape and dropped the backslash, so the rule was accepted but never matched. Plain names such
  as `contoso\bob` are written exactly as before.
- **Allow users, Allow groups, Deny users, Deny groups.** These fields were written as typed, with
  the same problem for `o'brien`. They now take names separated by spaces, with "double quotes"
  around a name with spaces, and write each name the way `sshd` reads it.
- **A trailing backslash in a list.** Found by the new random-name test: an argument ending in
  `\` followed by another one was read by `sshd` as an escaped space, which joined the two names.
  A trailing backslash is now doubled.

New:

- **Restart notice.** The dashboard and `--check` say when `sshd_config` was saved after the
  running `sshd` started, so the saved settings take effect only after a restart.
- **`--unittest`.** Runs the 17 tests of the program logic without `sshd`, without the service
  and without administrator rights (set `__COMPAT_LAYER=RunAsInvoker` to skip the elevation
  prompt). `--selftest` runs these plus the tests against the installed server, 45 in all.
- **Property tests of the quoting.** 5,000 random names, from all characters Windows allows plus
  those `sshd` treats specially, must read back unchanged. In `--selftest`, 44 names, fixed ones
  and random ones including Thai letters, are written as rules into a configuration with its own
  host key, and `sshd -T` must apply each rule to its account and to no other.
- **CI.** `.github/workflows/manager.yml` builds the source on every push and pull request that
  touches the manager. It runs `--unittest` on the new build and on the committed executable, and
  fails when the committed executable's version differs from the source. A tag `manager-vX.Y.Z`
  publishes the committed executable with `SHA256SUMS.txt` as a GitHub release.
- **Source layout.** `OpenSSHServerManager.cs` is split into 14 files, one per area (see the
  manager README); no code changed in the move. `build.ps1` compiles every `.cs` file in the folder.

Verification, with the final binary above:

- **`--unittest`:** all 17 tests passed, both elevated and from a non-elevated shell with
  `__COMPAT_LAYER=RunAsInvoker`.
- **The fix, against `sshd -T` of the installed 10.5.1.0 x64 package:** `Match User o'brien`
  failed with `invalid quotes`, and `"o'brien"` applied to `o'brien`. `"contoso\'neil"` did not
  apply to `contoso\'neil`, and `"contoso\\'neil"` did. `contoso\bob` and `"a b"` applied, and a
  rule for `bob` did not apply to `alice`. With the fix, the regression test (rules for `o'brien`,
  `contoso\'neil`, `contoso\bob` and `o'brien smith`, checked with `sshd -T`) and the other 36
  self-tests passed.
- **`--screenshot`:** all tabs rendered; the Settings tab loaded its values.

Not tested here:

- The final `--selftest` run, including the `sshd -T` test with 44 names, could not run: the
  OpenSSH Server PN package was uninstalled from this machine while the work was in progress. The
  server tests that remained failed with `sshd.exe` missing.
- `--keytest`, `--authtest` and `--check`, for the same reason.
- The CI workflow has not run yet; it runs on the first push.
- Saving the Allow and Deny fields from the window. The quoting they use is covered by the unit
  tests, but the fields were not saved against the live server.

## OpenSSH Server Manager 1.3.0 (2026-09-25)

Choose how accounts log in: Windows authentication, public key, Kerberos, or key and password
together, for everyone and per user or group. The tests grew from 28 to 36, and a new end-to-end
login test was added.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerManager.exe` | 243,200 bytes | `C73796D9CC81CA411B18DB4017CA3BAD44B34DA7ED7B9DED18626A73EFBEF6F2` |

New:

- **Authentication tab.** Tick *Windows authentication* (the account name and the Windows
  password), *Public key* and, on domain members, *Kerberos single sign-on*. With Windows
  authentication and public key both ticked, either one is enough, or both are required, key
  first (`AuthenticationMethods publickey,password`).
- **Rules for users and groups.** An ordered list of `Match User` and `Match Group` blocks in one
  marked section of `sshd_config`, placed before any other `Match` block. The first rule that
  matches an account applies. The rule dialog suggests local accounts and groups, checks that the
  name exists, and stores it the way `sshd` compares it. It refuses well-known groups such as
  *Everyone*, which `sshd` cannot match. A section edited by hand is left alone with an
  explanation. Other `Match` blocks that set login methods are pointed out.
- **Check an account.** *Show its login methods* uses `sshd -T` to work out the methods of any
  account from the settings on the tab, before they are applied. *Ask the running server* shows
  what the server offers an account, through a connection that sends only the user name.
- **Safe apply.** *Apply* asks first. When the new settings would leave your own account without
  a method that works, the question carries a warning and *No* is the default; for example,
  public key only while no key is authorized for you. Then come the usual `sshd -t` check,
  backup, and restart with rollback. At the end, the tab checks that the running server offers
  what was configured.
- **Keyboard-interactive off.** *Apply* on the Authentication tab and *Apply recommended
  settings* write `KbdInteractiveAuthentication no`. OpenSSH for Windows has no
  keyboard-interactive back end. The server offered the method, refused it at once, and counted
  the attempt against `MaxAuthTries`, so a client with several keys could be cut off before its
  password prompt. A new Hardening check reports it (27 checks).
- **`--authtest`**: real logins for nine settings against a temporary `sshd` on 127.0.0.1; see the
  verification below. `--check` now prints the login methods.
- The raw login-method fields left the Settings tab; the Authentication tab replaces them.

Fixed:

- **Name case in `sshd -T` checks.** Checks for your own account passed the login name in its
  original case (`Alpha`). `sshd -T` then skipped a `Match User alpha` block, although the running
  server, which lower-cases the name, applies it. *Allow this key to log in* and the ML-DSA check
  now pass the name as `sshd` sees it.

Found while testing, and handled:

- **Group rules and `sshd -T`.** Run by an administrator, `sshd` cannot create a token for another
  account. It logs "unable to generate user token ... as i am not running as system" and applies
  no `Match Group` block to that account (`get_user_token` in `win32_usertoken_utils.c`). The
  service, which runs as SYSTEM, does apply them. Checks for other accounts therefore run
  `sshd -T` as SYSTEM through a one-off scheduled task whenever the configuration has a
  `Match Group` block. The task runs only `cmd.exe` and the installed `sshd.exe`, from a folder
  that only SYSTEM and Administrators can change.
- **Profiles stay loaded.** `sshd` for Windows loads the account's profile at login
  (`LoadUserProfileW`) and never unloads it. Here the profile was still loaded minutes after the
  last session ended, `reg unload` was refused for Administrators and for SYSTEM, and the profile
  could not be deleted. `--authtest` therefore deletes its temporary account at once and registers
  a one-time startup task. After the next restart, the task deletes the profile, then removes
  itself. The task was run on demand here: it kept the loaded profile and itself, as intended.
  Its boot trigger has not fired yet.
- **Group membership of a new account.** `New-LocalUser` left a new account outside *Users* in a
  test here. `--authtest` adds its account to *Users* explicitly, so that its group rule is
  tested on an ordinary member.

Verification against the installed 10.5.1.0 x64 package, with the final binary above:

- **`--selftest`:** all 36 tests passed. The new tests cover:
  - the login-method round trip through `sshd_config`, and a section edited by hand being left
    alone;
  - the `AuthenticationMethods` logic, and rule order as `sshd -T` applies it;
  - account names in `sshd`'s form, and `sshd -T` as SYSTEM giving the same answer as run by the
    administrator;
  - the lock-out warning, and the running server offering what `sshd -T` works out.
- **`--authtest`:** all nine settings passed with real logins by a temporary account over a
  temporary `sshd` on 127.0.0.1:

  | Setting | Server offers | Password | Key | Key, then password |
  |---|---|---|---|---|
  | Windows authentication only | password | logs in; a wrong password is refused | refused | logs in |
  | Public key only | publickey | refused | logs in | logs in |
  | Either one | password, publickey | logs in | logs in | logs in |
  | Both required | publickey | refused | refused | logs in; a wrong password is refused |
  | Rule for group *users*: public key only (others: Windows authentication) | publickey | refused | logs in | logs in |
  | Rule for the user: Windows authentication only (others: public key) | password | logs in | refused | logs in |
  | User rule (both required) before a group rule (Windows authentication only) | publickey | refused | refused | logs in |
  | Rule for *administrators* only | password | logs in | refused | logs in |
  | Kerberos ticked | gssapi-with-mic, password | logs in | refused | logs in |

  In every case the list the server offered matched what `sshd -T` worked out for the account.
- **`--keytest`:** all key types passed; ML-DSA was reported as not enabled on this server.
- **`--check`:** OK. The new keyboard-interactive check warns on this server, which still runs
  the `sshd` default.
- **`--screenshot`:** all eleven tabs, the example rules and the rule dialog rendered.
- After all runs the live `sshd_config` had its original hash, `administrators_authorized_keys`
  was still absent, and no test account, service or folder remained. The test profiles and their
  one-time removal tasks wait for the next restart, as described above.

Not tested here:

- A Kerberos login: no Active Directory domain was available. The tests show only that the
  server offers `gssapi-with-mic` when the box is ticked.
- Domain accounts and domain groups in rules.
- Clicking *Apply* against this machine's live server. Its steps are covered by the tests above,
  but it would have changed the live configuration.

## 10.5.1.0 (2026-09-25)

The first build of **OpenSSH Server PN** as its own product. OpenSSH 10.5p1 and the libraries are
the same as in 10.5.0.0. Published on 26 September 2026 in the release [v10.5.1.0](https://github.com/patnawa/openssh_server_pn/releases/tag/v10.5.1.0),
with OpenSSH Server Manager 1.5.0; `src/` is unchanged since these packages were built.

- **Source in the project.** The server source moved from `openssh-portable/` to `src/` and is
  built from there. Its history, including the upstream history, was kept for future merges; since 26 September 2026 it is kept outside the repository ([BUILDING.md](BUILDING.md#2-layout)).
- **Identity.** The product and manufacturer are *OpenSSH Server PN*, with support links in
  *Apps & features*. The binaries' file properties show the project, and the banner comment is
  `OpenSSH-Server-PN`. The file version is 10.5.1.0. The upgrade codes are unchanged, so earlier
  builds and the official Microsoft packages are still recognised and replaced.
- **Installer.** It now checks what is installed and removes it before installing; see
  [INSTALL.md section 3](INSTALL.md#3-upgrade-reinstall-downgrade). It also has a safer firewall
  default and validates its public properties.

**Packages.**

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSH-Win64-v10.5.1.0.msi` | 6,901,760 bytes | `5BC5FD7CCFC27940AA2F9377F066DBE4F48421F3422E432AEB6CEEACEF2326B8` |
| `OpenSSH-Win32-v10.5.1.0.msi` | 6,119,424 bytes | `4F8E1BB626238E11BC7DDBE7B18A3086924A00592CBA4AD571AAD67F8D00671F` |
| `OpenSSH-ARM64-v10.5.1.0.msi` | 6,791,168 bytes | `A7107F66AA73B284D3454B2AB4477E19A1008CB75D29A4720B68B1F4EB98DF70` |

All three build from `src/` with zero warnings and zero errors in the packaging step. The
OpenSSH compile shows the same 17 known warnings as 10.5.0.0 and no errors.

**What changed in the installer.**

| Change | Reason |
|---|---|
| `MajorUpgrade` replaced by explicit `Upgrade` rows for all three upgrade codes. Older and same versions of any architecture are removed before the install | A rebuilt package of the same version failed with 1638, and an x86 package could sit next to an x64 one with both registering `sshd` |
| A newer installed version of any architecture stops the install with a clear message; `ALLOWDOWNGRADE=1` overrides it | Accidental downgrades stay blocked, also across architectures; a deliberate rollback no longer needs a manual uninstall |
| New deferred action `OpenSSHPreInstall` right after `RemoveExistingProducts`. It stops the services and ends the OpenSSH processes that would keep files locked | Locked files made upgrades end with "restart required" and a mix of old and new binaries |
| The action keeps the process tree that runs the installation, so an upgrade over SSH keeps its own session | An administrator must not cut the session that is running the upgrade |
| Processes are ended only when they run from this package's folder, the in-box folder or the registered `sshd` folder | Other OpenSSH builds, such as Cygwin, MSYS2 or Git, must not be touched |
| The in-box *OpenSSH Server* capability is removed with DISM; `KEEP_INBOX_OPENSSH=1` keeps it. A DISM failure is logged and the install continues | The capability registers the same `sshd` service, and servicing it points the service back at the in-box binary |
| The `sshd.exe` process mitigation under *Image File Execution Options* is re-applied after that removal. If Windows finishes the removal only at the next restart, a one-time startup task re-applies it after the restart and deletes itself | The capability owns that key and deletes it on removal. The package's own component had skipped writing it because the key existed when the install began |
| The action runs for install, upgrade, repair and removal, and is skipped for a maintenance run that only adds a feature. `REMOVE=Client` or `REMOVE=Server` touch only that feature | Adding a feature replaces no file and must not end sessions |
| **Firewall profiles by edition.** A second action sets the rule's networks after WiX creates it: all networks on Windows Server, Domain and Private on Windows 10 and 11. `FIREWALL_PROFILES` overrides this | The rule applied to every network since 10.2.0.0, so a workstation on public Wi-Fi exposed SSH, with password logins allowed by default |
| **Property validation.** Launch conditions accept only known values for `FIREWALL_PROFILES` and `KEEP_INBOX_OPENSSH`, and refuse an apostrophe in `INSTALLFOLDER` | These values reach a single-quoted PowerShell command that runs as LocalSystem. On a machine with the unsafe `AlwaysInstallElevated` policy, a crafted value could otherwise have run code as SYSTEM |
| The actions never fail an install: the script always exits 0 and both actions use `Return="ignore"` | The cleanup improves an upgrade; it must never become a reason for an upgrade to fail |
| The script is PowerShell 2.0 compatible, embedded as base64 by a build step in `openssh.wixproj`, and run in PowerShell of the package's bitness. Every line it prints goes to the MSI log with the prefix `preinstall:` | No native custom action DLL to build or sign, and readable diagnostics |
| `ALLOWDOWNGRADE`, `KEEP_INBOX_OPENSSH` and `FIREWALL_PROFILES` are secure custom properties; the script text lives in a private property | Command-line properties reach the elevated part of the install; the script cannot be replaced from the command line |
| ARM64 package declares Windows Installer 5.0 | WiX raised the value itself with warning CNDL1143 |
| Package builds use `/t:Rebuild` | WiX's MSBuild targets track only file inputs, so a rebuild with a new `ProductVersion` silently produced the previous package |

Windows Installer allows nothing between `InstallInitialize` and `RemoveExistingProducts`; it
fails with error 2613. The cleanup therefore runs right after the previous package is removed.
That is enough: files the previous package could not delete because a process still held them
are moved aside and deleted at the end of the transaction, which succeeds once the cleanup has
ended those processes. Every uninstall, including the nested one in a later upgrade, runs the
same cleanup before it stops services and removes files.

**Build tooling fixes** in `src/`, needed to build from a subfolder and useful for any fresh
checkout:

- The build helpers found the source root by the nearest `.git` folder, which is the repository
  root when the source lives in `src/`. They now look for `version.h` and `contrib\win32\openssh`.
- `Install-VcpkgDependencies.ps1` let vcpkg install into its flat default layout and then checked
  the nested layout that MSBuild uses, so it failed on every fresh tree. It now passes
  `--x-install-root` and produces the nested layout.

**Security review of an installed server** (Windows 11 Pro, this package). Only administrators,
SYSTEM and TrustedInstaller can change the program folder and its files. The same holds for
`%ProgramData%\ssh`, `sshd_config`, the logs, `HKLM\SOFTWARE\OpenSSH` (which holds `DefaultShell`)
and the two services. Only SYSTEM and Administrators can read the private host keys. Both
service paths are quoted, and the `sshd.exe` process mitigation is in place. The effective
configuration offers no weak ciphers, MACs, key exchanges or host key algorithms. One exposure
was found: the firewall rule applied to the machine's Public Wi-Fi network while password logins
were allowed. The new firewall default above closes it for Windows 10 and 11. The review also
found the property-injection path above. OpenSSH Server Manager 1.2.0 now repeats these checks
on demand.

**Verification** on Windows 11 Pro 26200, one scenario after the other on the same machine, with
an SSH session open where the table says so. The test harness checked services, files,
processes, pending file renames, the firewall rule and the startup task after every step.

With the release packages above:

| Scenario | Result |
|---|---|
| Upgrade over the previous 10.5.1.0 build (same version, new product code), session open | Exit 0. The session's processes were ended and no file rename was left for a restart. Product name, publisher and banner show *OpenSSH Server PN*, and the firewall rule was set to Domain and Private. Key login, `Restart-Service` and a forced kill of `sshd.exe` all passed |
| Four crafted property values (`FIREWALL_PROFILES` with an apostrophe or `public`, `KEEP_INBOX_OPENSSH=2`, an `INSTALLFOLDER` with an apostrophe) | Each stopped by its launch condition with its message, exit 1603. No action ran and nothing changed |
| Fresh install with `FIREWALL_PROFILES=all`, then with `FIREWALL_PROFILES=private` | Rule set to all networks, then to Private |
| `msiexec /fa` repair with and without `FIREWALL_PROFILES` | The rule is not recreated in a repair and keeps its profiles |
| x86 package over x64, then x64 over x86 | Both exit 0; services moved to `Program Files (x86)` and back. The x86 package set the rule from 32-bit PowerShell |
| Uninstall with a session open, then install | Exit 0 both. The session ended, the startup task was removed on uninstall, and nothing was left for a restart. The full check passed after the install |

With earlier builds of this release that had the same pre-install logic but not yet the identity
and firewall changes:

| Scenario | Result |
|---|---|
| Older package (10.5.0.9 test build) | Exit 1603 with the downgrade message, nothing changed. With `ALLOWDOWNGRADE=1` exit 0; then the newer package again, exit 0 |
| Older x86 package over the newer x64 install | Exit 1603, nothing changed |
| Install started inside an SSH session (`ssh localhost msiexec ...`) | Exit 0; the two processes of that session were kept and the session stayed up |
| `ADDLOCAL=Client` with a session open | Cleanup skipped, session kept |
| `REMOVE=Client` with a session open, then `ADDLOCAL=Client` | Server untouched and session kept; client files removed and restored |
| `ssh-agent` pointed at the in-box 9.5 binary, then `msiexec /fa` | OpenSSH Server Manager reported it; the repair restored the registration |
| In-box *OpenSSH Server* capability installed | Exit 0. DISM removed the capability, finishing at the next restart, and `sshd` ran from `Program Files` |
| In-box capability already pending removal | Exit 0, removal skipped, mitigation checked and startup task registered |
| Startup task and helper functions, tested in isolation as SYSTEM | 17 checks passed: the value is written only when missing, a custom value is kept, and the task deletes itself |
| Silent install from a non-elevated prompt | Error 1730 and rollback, installed package untouched. This is standard Windows Installer behaviour and is documented |

Limits of this verification:
- **In-box removal.** Removing an *installed* in-box capability ran with an earlier revision of
  the script, which made the same DISM call without the state query before it. Windows allows
  the capability back only after the restart that completes the first removal, so the final
  script could not repeat it.
- **Startup task.** Its boot trigger needs a restart to fire; the task body was run on demand
  instead.
- **Windows Server.** The all-networks firewall default was not tried on a Windows Server install.
  The rule is set by the same code path that the `FIREWALL_PROFILES=all` test exercised.
- **ARM64.** Static checks only.

## OpenSSH Server Manager 1.2.0 (2026-09-25)

A key-pair generator, a security audit, and the result of a review of every function (24
defects fixed). The tests grew from 17 to 28, and a new end-to-end key test was added.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerManager.exe` | 168,448 bytes | `2DEBE76313F2CB76CD9EEE4EDEB1FB7238B49B77A4FDAD4428A219F0467EF257` |

New:

- **Key generator tab.** Creates Ed25519 (recommended), ECDSA P-256/384/521, RSA 3072/4096 and
  experimental ML-DSA-44+Ed25519 key pairs with `ssh-keygen`. Every key is verified before it is
  shown:
  - the private key must reproduce the saved public key;
  - an encrypted key must not open without its passphrase;
  - only the user, SYSTEM and Administrators may read the private key, which is the rule the ssh
    client enforces.

  A key that fails a check is deleted, and an existing key is never overwritten but kept under a
  dated name. The passphrase goes to `ssh-keygen` through `SSH_ASKPASS`, with the console itself
  as the helper and the secret in its environment. It never appears on a command line, which
  process-creation auditing and Sysmon record. *Allow this key to log in* adds the public key to
  the file `sshd` reads for the account, as reported by `sshd -T -C`. *Test login with this key*
  logs in to this server with that key only, with the host key pinned to the server's own keys.
- **ML-DSA.** OpenSSH 10.5 compiles the algorithm in but leaves it out of the default accepted
  algorithms on both server and client. The generator labels it experimental and offers to add
  it to `PubkeyAcceptedAlgorithms`, with a validated save and a restart that rolls back on
  failure.
- **`--keytest`** runs the whole flow unattended against the local server and restores
  `authorized_keys` byte for byte afterwards.
- **Security checks** on the Hardening tab and in `--check`:
  - who can change the program folder and its programs, `sshd_config`, the logs, the
    `DefaultShell` registry key and the two services;
  - who can read the private host keys;
  - whether SSH is reachable on a network that is currently Public;
  - login grace time and minimum RSA key size.
- **Service binary check.** Warns when Windows servicing has pointed `sshd` or `ssh-agent` at the
  in-box binary, and `--check` counts that as a problem.
- **Apply recommended settings** now also sets `LoginGraceTime 60` and `RequiredRSASize 2048`.
- **File properties.** Version information in the file properties.

Fixed:

- **Keys.** Adding or removing a key rewrote `authorized_keys` from its parsed key lines, which
  deleted every comment. The whole file is now kept. *Add my public key* and *Add* compared the
  wrong field for duplicates and could skip a new key; they compare the key material now.
  *Add my public key* also asks `sshd` which file applies instead of assuming the administrators
  file. The owner of a user's `authorized_keys` is resolved from the profile list; a renamed
  account previously got a file it could not read.
- **Key types.** ML-DSA (`ssh-mldsa44-ed25519@openssh.com`), `webauthn-` and certificate key
  lines were rejected. Host key types with a hyphen (`MLDSA44-ED25519`, `ED25519-SK`) showed as
  "?", which also made the host key check warn on every 10.5 install. The key type columns were
  too narrow for these names.
- **Configuration input.** A value with a line break could add a second directive to
  `sshd_config`; values and subsystem commands must now be single lines. Saving settings wrote
  every field, normalising lines and commenting out repeated directives such as several
  `ListenAddress` lines; it writes only changed fields now.
- **Saving.** Saving no longer re-adds a deliberately removed `Subsystem sftp`, and it validates
  a default shell only when you change it. The text editor adopted a configuration that
  `sshd -t` had rejected, and a 32,767-character limit blocked typing.
- **Firewall.** A rule with several ports was collapsed to one port on *Apply* and after a port
  change. The list is now kept, and you are asked before it changes.
- **Sessions.** IPv6 peers, including `ssh localhost` over `::1`, are shown. Durations over 24
  hours no longer wrap.
- **.NET Framework 4.5 and 4.5.1** (Windows 8.1, Server 2012 R2) failed on the dashboard. The
  start mode is now read from the registry, and the service PID comes from the service control
  API instead of localized `sc` output.
- **Stability.** The refresh timer no longer re-enters while a dialog is open. Unattended modes
  never show a dialog. `sshd.log` is read from the end only. The Logs tab splitter is sized after
  layout.
- **Hardening.** *Agent forwarding* was always OK and is now informational. A failed `sshd -T`
  is reported instead of judging empty values. ACLs that cannot be read without elevation are
  reported as such, not as "too open".

Verification against the installed 10.5.1.0 x64 package:

- **`--selftest`:** all 28 tests passed. They include generating every key type with a
  passphrase through `SSH_ASKPASS`, and detecting a folder that grants Everyone write access.
- **`--keytest` with the default server configuration:** all passed. That covers six key types,
  each with and without a passphrase: generated, verified, authorized, logged in and removed. A
  wrong passphrase and an unauthorized key were refused. ML-DSA was reported as not enabled.
- **`--keytest` with ML-DSA temporarily enabled:** the two ML-DSA variants passed as well.
  `sshd_config` was then restored and matched its original hash.
- **`--check`:** no warnings after the hardening in INSTALL.md section 5. Before it, the check
  had flagged the public-network exposure and the grace-time, RSA-size and login-restriction
  settings.
- **`--screenshot`:** all ten tabs rendered without an error.

## 10.5.0.0 (2026-09-25)

**Source.** `openssh-portable/` (`src/` since 10.5.1.0), branch `merge-v10.5P1-20260925` of the
repository history before 26 September 2026, now kept in the history bundle
([BUILDING.md](BUILDING.md#2-layout)): the
maintainers' V_10_3_P1 merge ([PowerShell/openssh-portable PR #877](https://github.com/PowerShell/openssh-portable/pull/877),
head `a3d1079`, CI green) followed by our merges of upstream OpenSSH `V_10_4_P1` (2026-07-06)
and `V_10_5_P1` (2026-08-11), done tag by tag with the maintainers' merge rules
(`.github/instructions/merge/`). Reported version: `OpenSSH_for_Windows_10.5p1`, file version
`10.5.0.0`. This is three upstream releases ahead of the Windows port's `latestw_all` (10.2p1).

**Packages.**

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSH-Win64-v10.5.0.0.msi` | 6,873,088 bytes | `094F147982FE5E3B39047B7BBEF93F272F6034EEEEC03EAD6BC5B322F042D85B` |
| `OpenSSH-Win32-v10.5.0.0.msi` | 6,094,848 bytes | `CD713C5D9CEE9A481CF4AB110D7D450F0B2E5DFFA457FD80891E80ECEDAA4EF8` |
| `OpenSSH-ARM64-v10.5.0.0.msi` | 6,606,848 bytes | `EFCC59433334773F14F0BD1E6285B5AC383A4A8E4B300975CCD9E5BCA099AE48` |

**What the upstream merges bring** (server side, from the OpenSSH release notes): GSSAPI
pre-authentication denial-of-service fix, complete `PubkeyAcceptedAlgorithms` enforcement for
ECDSA keys, `internal-sftp` argument truncation fix, `principals=""` matching fix, `restrict`
now also blocks tunnel forwarding, `ChannelTimeout` and `RekeyLimit` honoured inside `Match`,
multiple `RevokedKeys` files, the `invaliduser` class in `PerSourcePenalties`,
`GSSAPIDelegateCredentials`, stricter transport checks during rekeying, the hybrid
`mlkem768nistp256-sha256` key exchange, and the experimental `ssh-mldsa44-ed25519@openssh.com`
composite post-quantum signature key type (enabled in this build). Client side: `ssh -O channels`
multiplexing command, `ssh-keygen` FIDO flag editing, and many fixes.

**Conflict resolutions and Windows follow-ups** (all in `openssh-portable/`, commits after
`a3d1079`, in the history bundle):

| Change | Reason |
|---|---|
| Generated files (`*.0` man pages, `ChangeLog`, `configure`, `config.h.in`, `moduli.0`) taken from upstream; `.gitignore` kept the Windows block; workflow files taken from upstream then normalised to `workflow_dispatch` only | Maintainers' conventions |
| `version.h`: Windows fields kept, bumped to `OpenSSH_for_Windows_10.4` then `10.5`; `version.rc` synced with `Sync-VersionResource.ps1` | Pattern 7 |
| `servconf.h`: upstream's 10.4 table-driven `ServerOptions` layout taken; `servconf.c`: dropped the removed `RefuseConnection` default, kept the `#ifdef WINDOWS` path handling; `readconf.c`: upstream's `ret = -1` error semantics with the fork's null initialisers | Prefer upstream |
| `regress/addrmatch.sh`, `cfgmatch.sh`, `knownhosts-command.sh`, `sshsig.sh`, `cfgparse.sh`: upstream's case-insensitive matching (mixed-case `sshd -G` output since 10.4) with the fork's CRLF handling re-applied | Pattern 5 |
| `libssh.vcxproj`: added `libcrux-mlkem-mldsa.c`, `ssh-mldsa-eddsa.c` (10.4) and `kexmlkem768ecdh.c` (10.5) | New upstream sources |
| `kexmlkem768ecdh.c`: `<endian.h>` guarded with `HAVE_ENDIAN_H` | Same guard the fork applies in `kexmlkem768x25519.c` |
| `config.h.vs`: `USE_MLDSA` defined | `defines.h` only enables it after a configure check for variable-length arrays; without it the ML-DSA key type was compiled out and `unittest-sshkey` failed |
| `win32compat/ssh-agent/connection.c`, `keyagent-request.c`: `config.h` included after the Windows headers and before `agent-request.h` | 10.5's `sshkey.h` defines `EVP_PKEY`/`EC_KEY` as `void` when `WITH_OPENSSL` is not yet defined, which collided with LibreSSL 4.3.2's typedefs (`C2628`) |
| Libraries: LibreSSL 4.3.2, libfido2 1.17.0, libcbor 0.14.0, zlib 1.3.2, vcpkg baseline `10541e31`; installer `client.wxs` ICE18 fix and `server.wxs` firewall rule for all profiles | Carried over from the 10.2.0.0 build |

New compiler warnings: 20 x `C4715` (not all control paths return a value) in the generated
`libcrux-mlkem-mldsa.c`, because `KRML_HOST_EXIT` maps to `fatal_f()` which MSVC does not know
to be non-returning. Left unchanged (upstream-generated code); harmless at run time.

**Verification (x64, Windows 11 Pro 26200).**

| Step | Result |
|---|---|
| Unit tests (`unittest-bitmap`, `hostkeys`, `kex`, `match`, `misc`, `sshbuf`, `sshkey`, `win32compat`) | 8 binaries, 767 tests, all passed |
| Install over the 10.2.0.0 MSI (`msiexec /qn`) | exit 0, `sshd.exe` 10.5.0.0, `libcrypto.dll` 4.3.2.0, `%ProgramData%\ssh` preserved (a fourth host key, `ssh_host_mldsa44_ed25519_key`, was generated on first start) |
| Banner and key login | `SSH-2.0-OpenSSH_for_Windows_10.5`; `whoami` over SSH returned the user |
| `Restart-Service sshd`, forced kill of `sshd.exe` | service back within seconds, login succeeds both times |
| Services and firewall | `sshd` and `ssh-agent` Running / Automatic, recovery RESTART x3, firewall rule enabled for all profiles |
| `ssh -Q key` | includes `ssh-mldsa44-ed25519@openssh.com` |
| x86 and ARM64 | built and packaged from the same tree with the same vcpkg triplets; x86 `ssh.exe -V` under WOW64 reports `OpenSSH_for_Windows_10.5p1, LibreSSL 4.3.2`; ARM64 static checks only |

The maintainers' bash regression suite and their `Test-OpenSSHFunctionality.ps1` were not run
here: the latter uninstalls the production `sshd` service on the build machine. The
maintainers' CI covers those when the merges land upstream.

## OpenSSH Server Manager 1.1.0 (2026-09-25)

First release of the management GUI in `tools/OpenSSH-Server-PN-Manager` (see its README for the
function list and safety design). 1.1.0 adds the Sessions tab (live `sshd-session.exe`
processes with owning user, start time and duration, established connections with peer address,
disconnect one or all) on top of the 1.0.0 feature set.

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSHServerManager.exe` | 114,688 bytes | `ED08EC4E56DEA82902B44F592C723F887AD511837EC1D329289506175E41E6BD` |

Built with the Roslyn C# compiler from Visual Studio 2022 Build Tools 17.14 against the .NET
Framework 4.8 runtime assemblies (`build.ps1`); runs on any .NET Framework 4.x, AnyCPU.

Verification on Windows 11 Pro 26200 against the installed 10.2.0.0 server:

| Step | Result |
|---|---|
| `--selftest` (17 tests: config parser round-trip, Set/Get/comment-out semantics, `sshd -t` accepts valid and rejects invalid candidates, authorized_keys write with SYSTEM/Administrators-only ACL, key parser, host keys, service, listeners, banner, firewall API, event log API, default shell registry, `sshd -T`, hardening checks) | all passed |
| `--check` | RESULT: OK (sshd Running/Automatic, listening on 0.0.0.0:22 and [::]:22, `sshd -t` OK, firewall rule enabled for all profiles, 3 host keys) |
| `--screenshot` (all 9 tabs rendered off-screen) | no exceptions; screenshots in `docs/images` |
| Sessions tab with a live key-authenticated session open | shows the SYSTEM monitor process and the user session with start time, plus the established connection with its peer address; the temporary test key was removed afterwards |
| Interactive start | window opens, dashboard refreshes every 5 s, closes cleanly |

Also added: `docs/COMPARISON-BITVISE.md`, a feature audit of this server against Bitvise SSH
Server and other leading SSH servers with ranked improvement candidates.

## 10.2.0.0 (2026-09-25)

**Source.** `PowerShell/openssh-portable`, branch `latestw_all`, commit
[9a43b12c3d1dcb9b742d6b65e5f23d8022017a62](https://github.com/PowerShell/openssh-portable/commit/9a43b12c3d1dcb9b742d6b65e5f23d8022017a62)
("Merge pull request #876 from tgauth/merge-v10.2P1", 2026-09-15). Reported version:
`OpenSSH_for_Windows_10.2p1`, file version `10.2.0.0`.

**Packages.**

| File | Size | SHA-256 |
|---|---|---|
| `OpenSSH-Win64-v10.2.0.0.msi` | 6,561,792 bytes | `BCCF245A9D193C175B08D84C9CAE15C999377C453F716CF90E508FB2B8A8C85B` |
| `OpenSSH-Win32-v10.2.0.0.msi` | 5,820,416 bytes | `A6DD584ABEE34051E39E1A9B88FB3E305CD32A6E0759944866C780EE83F074A8` |
| `OpenSSH-ARM64-v10.2.0.0.msi` | 6,291,456 bytes | `9B6D9D2A5BA412C63C335301CD4A68AFACA9292E7A2FDD66DDB265204EF62CBB` |

**Library changes** (in `contrib/win32/openssh/vcpkg.json` and `vcpkg_overlay_ports`), compared
with the official 10.0.0.0 release:

| Library | Official 10.0.0.0 | This build | Why |
|---|---|---|---|
| LibreSSL | 4.2.0 | 4.3.2 (2026-05-26) | Current stable; includes 4.2.1 TLS 1.3 HelloRetryRequest fix and Windows portability fixes |
| libfido2 | 1.16.0 | 1.17.0 (2026-04-15) | Security advisory YSA-2026-01: restricted `webauthn.dll` search paths; CTAP 2.3 |
| libcbor | 0.14.0 | 0.14.0 | unchanged |
| zlib | 1.3.2 | 1.3.2 | unchanged |
| vcpkg baseline | `a345bbdc` (2024-12-04) | `10541e31` (2026-09-25) | Current helper ports |

Overlay-port maintenance: `vcpkg_overlay_ports/libressl/aarch64-windows.diff` was removed because
LibreSSL 4.3.2 ships the identical `crypto/arch/aarch64/crypto_cpu_caps_windows.c` and selects it
for Windows in its own CMake files. All other LibreSSL and libfido2 patches applied unchanged.
`add-version-file.patch` now stamps `libcrypto.dll` as 4.3.2.0.

**Packaging changes** (in `contrib/win32/install`):

- `server.wxs`: firewall exception `Profile="private"` changed to `Profile="all"`, so
  domain-joined Windows Servers accept connections without a manual rule. This matches the inbox
  Windows OpenSSH feature. Restrict with
  `Set-NetFirewallRule -DisplayName 'OpenSSH SSH Server Preview (sshd)' -Profile Private` if needed.
- `client.wxs`: `<CreateFolder />` added to the `ClientPATH` component to satisfy WiX 3.14
  validation (ICE18). No behavioural change.
- ARM64 MSI: WiX raises `InstallerVersion` from 200 to 500 automatically (required for ARM
  packages).

**Toolchain.** Visual Studio 2022 Build Tools 17.14 (MSVC 14.44.35207, Windows SDK 10.0.26100),
Spectre-mitigated libraries, vcpkg 2026-07-27, WiX 3.14.1.8722. Release builds, `/Qspectre`,
`/guard:cf`, `/CETCOMPAT` (x86 and x64), static C runtime, 0 compiler errors, 7 warnings per
architecture (`C4047` in `ssh`/`sshd-session`/`sshd-auth`, `CS1668` from the config project).

**Verification.**

| Step | Result |
|---|---|
| Install x64 MSI over the official 10.0.0.0 MSI (Windows 11 Pro 26200), `msiexec /qn` | exit 0, `sshd.exe` 10.2.0.0, `%ProgramData%\ssh` preserved |
| Services after install | `sshd` and `ssh-agent` Running, start type Automatic, failure actions RESTART x3 (reset 86400 s) |
| Listener and banner | `0.0.0.0:22`, `[::]:22`; `SSH-2.0-OpenSSH_for_Windows_10.2 Win32-OpenSSH-GitHub` |
| Public-key login as an administrator (`administrators_authorized_keys`) | `whoami` returned the user; temporary key removed afterwards |
| `Restart-Service sshd` | service Running, login succeeds |
| Forced kill of `sshd.exe` (process terminated) | Service Control Manager restarted it within 6 s (new PID), login succeeds |
| Firewall | rule enabled, profile Any (this repository) |
| Uninstall / reinstall cycle | exit 0 both ways, configuration preserved |
| x86 binaries under WOW64 | `ssh.exe -V` reports `OpenSSH_for_Windows_10.2p1 ..., LibreSSL 4.3.2` |
| ARM64 binaries | built and packaged; static checks only (no ARM64 hardware) |
| Machine reboot | not performed in this cycle; services are Automatic with recovery, which is the mechanism that survives a reboot |

**Known issues.** None found. The packages are unsigned; SmartScreen may warn on first launch of
the MSI.
