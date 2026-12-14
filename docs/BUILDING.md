# Building OpenSSH Server PN from source

This guide describes the procedure that was used to build and package version 10.5.1.0 on
2026-09-25, for x64, x86 and ARM64, from the `src/` folder of this repository. Versions 10.2.0.0
to 10.5.0.0 were built with the same steps from the earlier `openssh-portable/` folder. The
source follows the layout of the Windows port of OpenSSH, which manages its crypto and
compression libraries through a [vcpkg](https://github.com/microsoft/vcpkg) manifest.
The older wiki pages that download prebuilt LibreSSL and zlib archives describe a previous layout
and no longer apply.

Everything below was run on Windows 11 Pro (build 26200), x64, with PowerShell 7. Commands that
must run elevated are marked **(admin)**.

## 1. Prerequisites

| Component | Version used | Notes |
|---|---|---|
| Visual Studio 2022 Build Tools | 17.14 (MSVC 14.44, Windows SDK 10.0.26100) | Workload *Desktop development with C++*, plus the **Spectre-mitigated** runtime libraries. The vcpkg triplets compile every dependency with `/Qspectre`, which needs them. |
| ARM64 components (optional) | same | `VC.Tools.ARM64` and `VC.Runtimes.ARM64.Spectre`, only for ARM64 packages. |
| Git for Windows | 2.5x | Must be on `PATH`. |
| vcpkg | master (baseline pinned in `vcpkg.json`) | Cloned and bootstrapped once; `vcpkg integrate install` is required because the `.vcxproj` files use vcpkg's MSBuild integration. |
| WiX Toolset | 3.14.1 | The `wix314-binaries.zip` archive is enough; no installer required. WiX 4/5 is not compatible with `openssh.wixproj`. |
| PowerShell 7 (`pwsh`) | 7.x | The helper scripts in `.github/tools` target PowerShell 7. |

Install the compiler with winget (one command, unattended):

```powershell
winget install --id Microsoft.VisualStudio.2022.BuildTools --exact --accept-package-agreements --accept-source-agreements `
  --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended --add Microsoft.VisualStudio.Component.VC.Runtimes.x86.x64.Spectre"
```

Add the ARM64 pieces later if you need them **(admin)**. Close every `MSBuild.exe` first, or the
installer exits with code 8006 (process blocking):

```powershell
& "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\setup.exe" modify `
  --installPath "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools" `
  --add Microsoft.VisualStudio.Component.VC.Tools.ARM64 --add Microsoft.VisualStudio.Component.VC.Runtimes.ARM64.Spectre --quiet --norestart
```

## 2. Layout

The source lives in `src/`, with the build helper scripts in `src/.github/tools`. The repository
history starts on 26 September 2026. The earlier history, including upstream OpenSSH's, is not in
the repository; the maintainer keeps it in the git bundle
`openssh_server_pn-history-2026-09-26.bundle`, because merging a new OpenSSH release needs it (see
below). The helper scripts look for
vcpkg in `$env:VCPKG_ROOT` or in a `vcpkg` folder next to `src`, so use this layout:

```
C:\src\openssh_server_pn\
  src\                  # server and client source, installer (src\contrib\win32\install)
  vcpkg\                # vcpkg clone (git-ignored)
  tools\wix314\         # unpacked WiX 3.14 binaries (git-ignored)
  tools\OpenSSH-Server-PN-Manager\
  docs\
```

```powershell
cd C:\src
git clone https://github.com/patnawa/openssh_server_pn.git
cd openssh_server_pn
git clone https://github.com/microsoft/vcpkg.git
cd vcpkg; .\bootstrap-vcpkg.bat -disableMetrics; .\vcpkg.exe integrate install; cd ..
Invoke-WebRequest https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip -OutFile wix314-binaries.zip
(Get-FileHash wix314-binaries.zip -Algorithm SHA256).Hash -eq '6AC824E1642D6F7277D0ED7EA09411A508F6116BA6FAE0AA5F2C7DAA2FF43D31'   # must print True (the pin of the CI workflow)
Expand-Archive wix314-binaries.zip -DestinationPath tools\wix314
```

The CI workflow `.github/workflows/openssh.yml` does the same on GitHub's runners, with vcpkg
checked out at the manifest's `builtin-baseline` commit (`git -C vcpkg checkout <baseline>`), so
the vcpkg tool and registry are those the manifest was written for.

All commands below that say `cd C:\src\openssh_server_pn\src` mean the `src` folder of this
repository.

A new OpenSSH release is merged in a clone of the history bundle, where `git subtree` finds the
earlier merges; the merged `src` then comes back into this repository as one commit:

```powershell
cd C:\src
git clone openssh_server_pn-history-2026-09-26.bundle openssh-history   # once; keep it for the next release
cd openssh-history
# 1. Give the clone this repository's current src.
robocopy C:\src\openssh_server_pn\src src /MIR
git add -A src; git commit -m "src as in openssh_server_pn"
# 2. Merge the release.
git subtree pull --prefix=src https://github.com/openssh/openssh-portable.git V_<version>
# 3. Resolve the conflicts and commit, then copy src back and commit it in this repository.
robocopy src C:\src\openssh_server_pn\src /MIR
```

Tested on 26 September 2026 with upstream `master`: the merge found its base, merged 115 files
and stopped on 5 conflicts, all in files the Windows port changes (`servconf.c`, `ssh-add.c`,
`ssh-ed25519-sk.c`, `sshconnect2.c`, `sshd-session.c`). A single-commit repository cannot do this:
without the earlier merges, `git subtree pull` has no common base.

Without the bundle, the same three-way merge works from the upstream tag the source is based on
(`tools\release\upstream-patches.json`, `upstream.opensshPortable.tag`), because that tag is the
common base. OpenSSH 10.6p2 was merged this way on 14 December 2026 (base `V_10_5_P1`): 136 files
changed, the five conflicts above and `version.h`.

```powershell
git init --bare upstream; cd upstream
git fetch --no-tags --depth 1 https://github.com/openssh/openssh-portable.git "refs/tags/V_<base>:refs/tags/V_<base>" "refs/tags/V_<new>:refs/tags/V_<new>"
git fetch --no-tags C:\src\openssh_server_pn "refs/heads/<branch>:refs/heads/pn"
$base   = git rev-parse "V_<base>^{commit}"
$ours   = git commit-tree "pn:src" -p $base -m "src as in openssh_server_pn"
$theirs = git commit-tree "V_<new>^{tree}" -p $base -m "OpenSSH <new>"
git update-ref refs/heads/ours $ours; git update-ref refs/heads/theirs $theirs
cd ..; git clone --branch ours upstream merge; cd merge
git config core.autocrlf false; git reset --hard        # the tree as stored, whatever the machine's setting
git merge --no-commit origin/theirs                      # resolve the conflicts, then commit
# Bring the merged tree back as the new src (a commit without parents, since the clone is shallow):
$flat = git commit-tree "HEAD^{tree}" -m "merged src"; git update-ref refs/heads/flat $flat
cd C:\src\openssh_server_pn
git fetch --no-tags ..\merge "+refs/heads/flat:refs/scratch/merge"
git rm -r -q --cached src; git read-tree --prefix=src/ "refs/scratch/merge^{tree}"; git checkout-index -a -f
```

`git diff --cached --stat` must then list exactly the files upstream changed between the two tags.

Follow the merge rules in `src/.github/instructions/merge/`: generated files are taken from
upstream, the Windows fields of `version.h` are kept, and the regress scripts keep their CRLF
handling. After a merge, `src\.github\tools\Sync-VersionResource.ps1` resets the file version to
`<major>.<minor>.0.0`; set the third field to the build number you release.

Do not use a shallow clone for vcpkg: the manifest pins a `builtin-baseline` commit and version
overrides, and vcpkg resolves those from the repository history.

## 3. Build the dependencies

```powershell
cd C:\src\openssh_server_pn\src
.\.github\tools\Install-VcpkgDependencies.ps1 -Architecture x64        # x86, ARM64 likewise; several at once: -Architecture x64,x86,ARM64
```

This runs `vcpkg install` against `contrib/win32/openssh/vcpkg.json` with the custom triplets in
`vcpkg_triplets` and the overlay ports in `vcpkg_overlay_ports`. LibreSSL builds as a DLL
(`libcrypto.dll`), the others as static libraries. Expect about two minutes per architecture.

The script installs into `vcpkg_installed\<triplet>\<triplet>\`, the layout that MSBuild's vcpkg
integration and the projects use, and checks that `libcrypto.dll` is there. (The upstream script
let vcpkg use its flat default and then checked the nested path, so it failed on every fresh
tree; this project passes `--x-install-root`.) Do not pass `-Clean` when adding a second
architecture; it deletes the whole `vcpkg_installed` folder.

## 4. Build OpenSSH **(admin)**

```powershell
cd C:\src\openssh_server_pn\src
.\.github\tools\Start-OpenSSHBuild.ps1 -Configuration Release -Architecture x64
.\.github\tools\Start-OpenSSHBuild.ps1 -Configuration Release -Architecture x86   -AllowArchMismatch
.\.github\tools\Start-OpenSSHBuild.ps1 -Configuration Release -Architecture ARM64 -AllowArchMismatch
```

Output lands in `bin\x64\Release`, `bin\Win32\Release` and `bin\ARM64\Release`, together with
`sshd_config_default`, `moduli`, `LICENSE.txt`, `NOTICE.txt`, the PowerShell helper scripts and
`openssh-events.man`. The build log is `contrib\win32\openssh\OpenSSH<Configuration><Arch>.log`;
a clean build ends with `0 Error(s)` and a handful of `C4047` and `CS1668` warnings.

Why elevation is required: the helper module adds `%ProgramFiles%\Git\cmd` to the **machine**
`PATH` and fails with `Requested registry access is not allowed` otherwise. It also rewrites
`WindowsSDKVersion` in `contrib\win32\openssh\paths.targets` to the newest installed SDK; revert
that file before committing.

The build helpers find the source root as the folder that holds `version.h` and
`contrib\win32\openssh`. Upstream they looked for the nearest `.git` folder, which is the
repository root here, not `src`.

Do not use `Start-OpenSSHPackage` (or `AzDOBuildTools\Copy-BuildResults`) on a machine that runs
OpenSSH: it stops the `ssh-agent` service and, without elevation, loops forever trying.

Unit tests **(admin)**: `.github\scripts\Invoke-UnitTests.ps1 -BinPath src\bin\x64\Release` runs
every `unittest-*.exe` with a private, empty ProgramData folder (the test helper copies `moduli`
there and fails without it); 767 tests in all. `unittest-win32compat` needs administrator rights
(or Developer Mode) for its symbolic-link test; the other seven binaries pass without them. The
CI workflow runs them for x64, x86 and ARM64.

Reproducible binaries: `contrib\win32\openssh\Directory.Build.targets` (MSBuild imports it after
every project in that folder) adds `/Brepro` to the compiler and the linker and
`/PDBALTPATH:%_PDB%` to the linker, so the objects, the executables and the PDBs carry no time
stamps and no build-folder path, and the same source, compiler and build folder give the same
bytes. Checked on 2026-09-26: two clean builds of `ssh-keygen.exe` (x64, MSVC 14.44, SDK
10.0.26100) minutes apart were byte-identical. The vcpkg libraries (`libcrypto.dll` among them)
are built by vcpkg with their own flags and are not covered; a release therefore reproduces
executable by executable, not yet as a whole package.

## Build the manager with pinned inputs

From the repository root:

```powershell
& ./tools/OpenSSH-Server-PN-Manager/build.ps1 -OutDir "$env:TEMP/manager-build"
& ./.github/scripts/Test-ManagerBuild.ps1 -OutDir "$env:TEMP/manager-tested"
```

The default restores `Microsoft.Net.Compilers.Toolset` **4.14.0** and
`Microsoft.NETFramework.ReferenceAssemblies.net45` **1.0.3** using SHA-256 hashes in
`build-toolchain.json`. Archives are cached in `%LOCALAPPDATA%\OpenSSHServerPNBuild`, reverified
on each use and extracted afresh. First use needs NuGet network access. Build-time Roslyn requires
.NET Framework 4.7.2 or newer; the executable targets the pinned **4.5 API surface** and runtime.
The pinned compiler reports `4.14.0-3.25262.10 (8edf7bcd)`; this differs from the workstation's
previous Visual Studio servicing compiler `4.14.0-3.26424.7`.
The installed Visual Studio compiler and this machine's runtime assemblies do not determine output.

Compilation uses temporary UTF-8/no-BOM copies of C# and manifest inputs with LF physical newlines;
explicit `\r` and `\n` escape sequences and the binary icon are unchanged. The checkout is not rewritten.
`build-info.json` records toolchain identities, normalized input hashes and unsigned output hashes.
The build regressions compare LF/no-BOM and CRLF/BOM checkouts at different paths, including spaces.
`Test-ManagerBuild.ps1` also builds in two clean output folders, requires equal EXE/config/metadata hashes, and runs the resulting unit and
off-screen UI tests. UI reports and PNG evidence are written to the output's `ui/` folder.
`-Csc` and `-ReferenceDir` are local overrides and set `pinnedToolchain=false`; release CI uses neither.
Pass the tested output to WiX with `/p:ManagerBinDir=<absolute folder>`. The `bin/` default is a local
convenience; CI explicitly supplies the downloaded `manager-tested` artifact and verifies the CAB.

## 5. Package the MSI

`contrib\win32\install\openssh.wixproj` binds its payload from `bin\<Platform>\Release`. Copy
`libcrypto.dll` (and its `.pdb`) from the vcpkg output first; for x86, mirror `bin\Win32\Release`
to `bin\x86\Release` because MSBuild and WiX disagree on the folder name.

```powershell
$repo = 'C:\src\openssh_server_pn\src'; $wix = 'C:\src\openssh_server_pn\tools\wix314\'; $ver = '10.5.9.0'
$msbuild = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe"
$manager = Join-Path $env:TEMP 'manager-tested'
& "$repo/../.github/scripts/Test-ManagerBuild.ps1" -OutDir $manager

Copy-Item "$repo\contrib\win32\openssh\vcpkg_installed\x64-custom\x64-custom\bin\libcrypto.*" "$repo\bin\x64\Release"
& $msbuild "$repo\contrib\win32\install\openssh.wixproj" /t:Rebuild /p:Configuration=Release /p:Platform=x64 /p:ProductVersion=$ver /p:WixToolPath=$wix "/p:ManagerBinDir=$manager"

Copy-Item "$repo\contrib\win32\openssh\vcpkg_installed\x86-custom\x86-custom\bin\libcrypto.*" "$repo\bin\Win32\Release"
robocopy "$repo\bin\Win32\Release" "$repo\bin\x86\Release" /MIR
& $msbuild "$repo\contrib\win32\install\openssh.wixproj" /t:Rebuild /p:Configuration=Release /p:Platform=x86 /p:ProductVersion=$ver /p:WixToolPath=$wix "/p:ManagerBinDir=$manager"

Copy-Item "$repo\contrib\win32\openssh\vcpkg_installed\arm64-custom\arm64-custom\bin\libcrypto.*" "$repo\bin\ARM64\Release"
& $msbuild "$repo\contrib\win32\install\openssh.wixproj" /t:Rebuild /p:Configuration=Release /p:Platform=ARM64 /p:ProductVersion=$ver /p:WixToolPath=$wix "/p:ManagerBinDir=$manager"
```

The MSI is written to `contrib\win32\install\bin\<Platform>\Release\openssh.msi`; rename it to
`OpenSSH-Win64-v<ver>.msi`, `OpenSSH-Win32-v<ver>.msi` or `OpenSSH-ARM64-v<ver>.msi`.
`ProductVersion` must match `FILEVERSION` in `contrib\win32\openssh\version.rc`.

Always pass `/t:Rebuild` (as above) when you build again with a different `ProductVersion` and
no source file changed: WiX's MSBuild targets track only file inputs, so an incremental build
keeps the old `.wixobj` and produces a package with the previous version and product code.

`openssh.wixproj` embeds `contrib\win32\install\preinstall.ps1` into the package: a target
before `Compile` writes `obj\<Platform>\Release\preinstall.wxi` with the script as base64, and
`product.wxs` includes it. Since the builds after 10.5.1.0 the task `EmbedInstallerScript` (an
inline MSBuild task, MSBuild 16 or later) makes two scripts from the file: `PreInstallScript`
without `#region firewall` and `FirewallScript` without `#region pre`. Comment lines, blank lines
and indentation are removed and lines end with LF, so the package bytes do not depend on the
line endings of the checkout. The build fails if either script's base64 exceeds 31,000
characters, because `powershell.exe` gets it on a command line limited to 32,767. The sequence
is InstallInitialize, OpenSSHFirewallSaveRollback, OpenSSHFirewallSave, **InstallExecute,
RemoveExistingProducts** (a deferred action directly before RemoveExistingProducts is refused
with error 2613, ICE63), OpenSSHPreInstall; OpenSSHFirewallProfiles and OpenSSHFirewallCommit
follow the WiX firewall action (`WixSchedFirewallExceptionsInstall_A64` in the ARM64 package);
OpenSSHSshdPort runs after StartServices; OpenSSHCheckSessions (immediate) runs before
InstallValidate. After a build, run `contrib\win32\install\tests\preinstall.Tests.ps1` and
`contrib\win32\install\tests\package.Tests.ps1 -Msi <msi>`; neither needs elevation. That script is the pre-install step described in
[INSTALL.md](INSTALL.md) section 3: it resolves actual feature/component actions after CostFinalize, stops only affected services/processes, and removes the in-box server only for an actual Server installation. A client-only install, repair or uninstall cannot infer server permission from an empty REMOVE property. It runs through `powershell.exe` and is written for Windows PowerShell
2.0; test any change on the oldest Windows you support. Every `powershell.exe` command line needs
`-InputFormat None`: `WixQuietExec` gives the process a standard input that stays open, and
PowerShell 2.0 (Windows 7, Windows Server 2008 R2) waits for its end, so without the switch the
installation hangs there (the packages up to 10.5.1.0 did). The command lines are
`CustomAction.Target` values of at most 255 characters; `package.Tests.ps1` checks both, and the
CI runs the install scenarios once more with the steps on the PowerShell 2.0 engine
(`Set-MsiPowerShellArguments -Insert '-Version 2'` in `.github/scripts/OpenSSHCI.psm1`). One ICE
check is suppressed on purpose:
ICE61, because the upgrade table covers the package's own version so that a rebuilt package
replaces the installed one. The `CNDL1077` compiler warning is suppressed too: the script
property holds PowerShell type names in square brackets, which are literal text.

Source changes to the upstream packaging, for WiX 3.14 and for server deployments:

- `client.wxs`: the `ClientPATH` component (system `PATH` entry) needs a `<CreateFolder />`
  element, or `light.exe` fails validation with `ICE18: KeyPath for Component 'ClientPATH' is
  Directory 'INSTALLFOLDER'`.
- `server.wxs`: the firewall exception was changed from `Profile="private"` to `Profile="all"`.
  Domain-joined Windows Servers run on the Domain profile, where a Private-only rule never
  applies. This matches the inbox Windows OpenSSH feature. Keep `private` if you build for
  client machines only.
- `product.wxs` (10.5.1.0): the `MajorUpgrade` element was replaced by explicit `Upgrade`
  rows for all three upgrade codes. Older and same versions are removed; a newer version of
  any architecture stops the install unless `ALLOWDOWNGRADE=1`. Each row has its own action
  property. `RemoveExistingProducts` stays right after `InstallInitialize`, as Windows Installer
  requires. The `OpenSSHPreInstall` custom action runs the embedded script directly after it:
  `WixQuietExec`, deferred, no impersonation, `Return="ignore"`, condition
  `NOT Installed OR REMOVE OR REINSTALL`. It names 64-bit PowerShell (`System64Folder`) in the
  x64 and ARM64 packages and 32-bit PowerShell (`SystemFolder`) in the x86 package. `WixCA` is
  an x86 binary in every package; with the `WixQuietExec` entry point the path was redirected to
  `SysWOW64` and the script ran in 32-bit PowerShell (on Windows on ARM an emulated one, about
  75 seconds per start on GitHub's ARM64 runner), so after 10.5.1.0 the x64 and ARM64 packages
  use `WixQuietExec64`, which lifts the redirection and starts the native PowerShell. The script
  reaches native tools through `Sysnative` only when it runs in a 32-bit process (the x86
  package). Public properties `ALLOWDOWNGRADE`, `KEEP_INBOX_OPENSSH` and
  `FIREWALL_PROFILES` (and, after 10.5.1.0, `SSHD_PORT` and `ACTIVE_SESSIONS`) are secure custom
  properties. After 10.5.1.0, `RemoveExistingProducts` follows `InstallExecute` (see above).
- `product.wxs` (10.5.1.0): a second deferred action, `OpenSSHFirewallProfiles`, runs the same
  script right after the WiX firewall action (`After="WixSchedFirewallExceptionsInstall"`, condition
  `&Server = 3`) and sets the rule's network profiles. By default that is all profiles on Windows
  Server and Domain plus Private on client editions (`MsiNTProductType`). `FIREWALL_PROFILES`
  overrides it. Launch conditions accept only known values for `FIREWALL_PROFILES` and
  `KEEP_INBOX_OPENSSH` and refuse an apostrophe in `INSTALLFOLDER`. Those values reach a
  single-quoted PowerShell command that runs as LocalSystem, so no command-line value can change
  that command.
- Identity (10.5.1.0): product name and manufacturer *OpenSSH Server PN*, `ARPURLINFOABOUT` and
  `ARPHELPLINK` pointing at this repository, `CompanyName`, `ProductName` and `LegalCopyright` in
  `contrib\win32\openssh\version.rc`, and the banner comment `OpenSSH-Server-PN` in `version.h`.
  The upgrade codes are unchanged, so earlier builds and the official packages are still
  recognised and replaced.

Local packages from these commands are unsigned. Stable release tags require the signing configuration
and complete payload checks described in [RELEASING.md](RELEASING.md). No signing identity is
available for this work yet; local build success is not signed-release verification.

## 6. Refreshing the vendored libraries

`tools\release\Get-UpstreamVersions.ps1` compares the versions here with the newest releases of
OpenSSH, LibreSSL, libfido2, libcbor and zlib; the workflow `upstream-watch.yml` runs it every
week and opens an issue when something is newer.

The versions live in `contrib\win32\openssh\vcpkg.json` (`overrides[]` and `builtin-baseline`)
and, for LibreSSL and libfido2, in the overlay ports under `vcpkg_overlay_ports`. The repository
ships a tool that performs the mechanical edits (manifest, overlay manifest, tarball SHA-512, and
the LibreSSL resource-version patch):

```powershell
.\.github\tools\Update-VcpkgPort.ps1 -Port libressl -Version 4.4.1 -Baseline <vcpkg commit> -DryRun
.\.github\tools\Update-VcpkgPort.ps1 -Port libressl -Version 4.4.1 -Baseline <vcpkg commit>
.\.github\tools\Update-VcpkgPort.ps1 -Port libfido2 -Version 1.17.0
.\.github\tools\Install-VcpkgDependencies.ps1 -Architecture x64,x86,ARM64
```

The LibreSSL overlay port no longer carries `msvc-arm64-bn-ct-ne-zero.patch` (removed with
LibreSSL 4.3.5): LibreSSL 4.3.3 and later ship the same workaround of pull/1355 for the Visual Studio
2022 ARM64 optimizer bug that broke every EC, RSA and DH operation of the ARM64 build
([libressl/portable#1403](https://github.com/libressl/portable/issues/1403)). Upstream disables it only
when a configure-time `try_run` of the miscompiled pattern passes on the build machine; a cross-compiled
ARM64 build cannot run that check and keeps the workaround. The ARM64 crypto probes of the CI confirm it.
The overlay port carries `msvc-x64-cpu-caps.patch`, without which an MSVC build of LibreSSL 4.x never
detects the CPU features: the CPU detection of `crypto/arch/amd64/crypto_cpu_caps.c` is GCC inline
assembly, compiled out for MSVC, and its initializer is a GCC constructor that MSVC never runs. The
patch adds the MSVC intrinsics `__cpuidex` and `_xgetbv` and runs the initializer from the C
runtime's `.CRT$XCU` table, so the x64 build uses the AES-NI and PCLMULQDQ assembly it contains:
AES-GCM runs about 23 times as fast (`openssl speed`), SFTP with AES about 3.5 times. Check it after
a LibreSSL update with the regression tests and `openssl speed -evp aes-128-gcm` of a build with
`-DLIBRESSL_TESTS=ON -DLIBRESSL_APPS=ON`, and drop it when LibreSSL portable detects the features
under MSVC itself.
Patch hunks that vcpkg rejects must be regenerated by hand; vcpkg applies them with
`git apply --ignore-whitespace`, so test with the same flags. Drop a patch when upstream now
carries the change. Versions used for the 10.6.0.0 build (checked against upstream 2026-12-14):

| Library | Previous | Current | Upstream release | Note |
|---|---|---|---|---|
| LibreSSL | 4.4.1 | 4.4.1 | 2026-11-11 | unchanged (latest stable). Taken in 10.5.11.0: new stable series, patch release 1 (TLS 1.2 renegotiation out-of-bounds read, more than 32 signature algorithms); the Windows compatibility fixes of 4.4.0. `libcrypto` exports and ABI version (57:2:0) are those of 4.3.5. `modify-cmakelists.patch` rebased with identical changes; the other five patches apply unchanged. |
| libfido2 | 1.17.0 | 1.17.0 | 2026-04-15 | unchanged (latest); includes YSA-2026-01 (restricted `webauthn.dll` search path). |
| libcbor | 0.14.1 | 0.14.1 | 2026-11-14 | unchanged. 0.15.0 and 0.15.1 (2026-12) not taken: 0.15 gives empty arrays, maps and strings no storage (NULL handles, `cbor_new_definite_array(0)` returns NULL), which libfido2 1.17.0 treats as errors (`cbor.c` map/array iteration and array append, `largeblob.c` empty array), so `sk-` keys would fail. libfido2 `main` fixed this in November 2026 ("cbor: accept empty containers and strings without storage"); take 0.15.x with the libfido2 release that contains it. 0.15.1's advisory GHSA-395p-m7q2-jqh7 (`cbor_array_replace` with the replaced item as new value) is not reachable: OpenSSH does not call libcbor, and libfido2's only call (`largeblob.c`) passes a new item. Checked 2026-12-14: libfido2 1.17.0 is still its latest release. |
| zlib | 1.4 | 1.4 | 2026-11-05 | unchanged (latest). |
| vcpkg baseline | `2f8bf7a5` (2026-11-24) | `2f8bf7a5` (2026-11-24) | | unchanged: LibreSSL comes from the overlay port. |

The checked-in [upstream-patches.json](../tools/release/upstream-patches.json) records upstream refs,
source archive hashes, nine applied overlay patches, rationale and removal conditions. Run
`./tools/release/Test-UpstreamInventory.ps1` after any dependency or patch change; it is a CI gate.
The inventory identifies the external history bundle still needed to verify full Windows-port
ancestry. It does not claim that the squashed checkout contains that missing history.

## 7. Verify an installed server

Run from an elevated PowerShell after installing the MSI. The sequence below is what the
2026-09-25 x64 package passed on Windows 11.

```powershell
# 1. Versions and services
ssh -V                                     # OpenSSH_for_Windows_10.6p2 OpenSSH-Server-PN, LibreSSL 4.4.1
Get-Service sshd, ssh-agent                # Running / Automatic
sc.exe qfailure sshd                       # RESTART x3, reset period 86400

# 2. Listener, banner and firewall
Get-NetTCPConnection -LocalPort 22 -State Listen
$c = New-Object Net.Sockets.TcpClient('127.0.0.1', 22); $b = New-Object byte[] 128
$n = $c.GetStream().Read($b, 0, 128); [Text.Encoding]::ASCII.GetString($b, 0, $n); $c.Close()   # SSH-2.0-OpenSSH_for_Windows_10.6 OpenSSH-Server-PN
Get-NetFirewallRule -DisplayName 'OpenSSH SSH Server Preview (sshd)' | Select-Object Enabled, Profile

# 3. Key login as an administrator (temporary key, removed afterwards)
ssh-keygen -q -t ed25519 -N '' -f $env:TEMP\verify-key
Set-Content "$env:ProgramData\ssh\administrators_authorized_keys" (Get-Content "$env:TEMP\verify-key.pub")
icacls "$env:ProgramData\ssh\administrators_authorized_keys" /inheritance:r /grant "Administrators:F" /grant "SYSTEM:F"
ssh -i $env:TEMP\verify-key -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no "$env:USERNAME@127.0.0.1" whoami

# 4. Service restart and crash recovery
Restart-Service sshd; Get-Service sshd
Stop-Process -Id (Get-CimInstance Win32_Service -Filter "Name='sshd'").ProcessId -Force; Start-Sleep 5; Get-Service sshd   # restarted by the SCM

# 5. Clean up the temporary key
Remove-Item "$env:ProgramData\ssh\administrators_authorized_keys", "$env:TEMP\verify-key", "$env:TEMP\verify-key.pub"
```

A machine reboot is the final check for "survives restart": after rebooting, `Get-Service sshd`
must report `Running` and step 2 must succeed without any manual action.

## 8. Portability checks

To confirm that a build keeps its downlevel compatibility (Windows 7 SP1 / Server 2008 R2 and
later), inspect the binaries with `dumpbin` from the Build Tools:

```powershell
$dumpbin = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe"
& $dumpbin /headers bin\x64\Release\sshd.exe | Select-String 'subsystem version|operating system version'   # 6.00
& $dumpbin /dependents bin\x64\Release\sshd.exe                                                           # system DLLs only, no vcruntime/ucrt
& $dumpbin /imports bin\x64\Release\sshd.exe | Select-String 'CreatePseudoConsole'                        # no static import; resolved at run time
```

`contrib\win32\openssh\targetos.manifest` declares Vista through Windows 10/11 as supported
operating systems and marks the binaries long-path aware. The MSI itself refuses to install on
anything older than Windows 7 (`VersionNT >= 601`).

## 9. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `Visual Studio with required components not found` or `vswhere not found` | Build Tools missing or without the C++ workload. Re-run the winget command in section 1. |
| `Requested registry access is not allowed` | The build helper needs an elevated shell (section 4). |
| `LNK1104 ... Spectre` or missing `spectre` libraries | Install the Spectre-mitigated runtime component for the target architecture. |
| `vcpkg install ... libcrypto.dll not found` | Layout false negative, see section 3. |
| `error LGHT0103: The system cannot find the file 'sshd_config_default'` (x86) | WiX binds from `bin\x86\Release`; mirror `bin\Win32\Release` there (section 5). |
| `error LGHT0204: ICE18 ... ClientPATH` | Add `<CreateFolder />` to the `ClientPATH` component (section 5). |
| VS installer exits with 8006 | Idle `MSBuild.exe` node-reuse processes are blocking it; stop them and retry. |
| `msiexec` returns 1638 | Packages before 10.5.1.0 only: the same version is already installed. Uninstall it first (`msiexec /x {ProductCode}`). Since 10.5.1.0 a package replaces the same version (INSTALL.md, section 3). |
