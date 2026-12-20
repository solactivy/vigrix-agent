# Vigrix agent

The Vigrix agent for **Linux, Windows and macOS** servers and workstations: a single static binary (Go)
that runs read-only security checks every 15 minutes and reports them to Vigrix. Failed checks
become findings there, with fix steps.

- **Outbound HTTPS only**, to the Vigrix address it was installed with (and, for automatic updates
  when they are on, to this repository's GitHub releases). It opens no port and takes no commands.
- **Read-only.** On Linux it reads files and runs a few read-only tools (`sshd -T`,
  `nft list ruleset`, `apt-get -s`). On Windows each check is one short PowerShell script made of
  read-only cmdlets and registry reads (`internal/checks/windows*.go`). On macOS it runs macOS's
  own tools in their read-only forms (`fdesetup status`, `csrutil status`, `socketfilterfw
  --getglobalstate`, `log show`) and reads settings files (`internal/checks/macos*.go`). It never
  changes the machine — unless this device's own administrator allows fixes (below).
- **No file contents leave the device**, only check results, the list of listening ports,
  installed program names and versions, disk, memory and uptime figures, the running Docker
  containers (name, image, ports, Compose project, and whether they hold power over the host — never
  their files, environment or logs), and the events below (who signed in or tried to, from
  which address; who joined or left an admin group; what the antivirus found, with the file's path).
  Never a password, never a log file.
- **Dependencies:** the Linux and macOS binaries are Go's standard library only. The Windows binary adds
  `golang.org/x/sys` (from the Go team) to run as a Windows service, to tell whether it runs elevated,
  and to lock its own folder with an ACL.

## What it checks

### Linux

| Check | Fails when | Notes |
|---|---|---|
| `fw` Firewall on | no active ufw / firewalld and the input policy accepts | A cloud firewall isn't visible from inside; the external scan covers that |
| `edr` Malware protection | — | None running: **warning** on servers, **failure** on workstations. ClamAV with signatures over 3 days old is a warning |
| `upd` Security updates | the package manager has security updates waiting | apt is simulated (`-s`), dnf reads its cache (`-C`); the agent never refreshes or installs. Package lists over 14 days old, or a pending reboot, are warnings |
| `os` OS still supported | the vendor's security support has ended | Built-in calendar (Ubuntu incl. Ubuntu Pro, Debian incl. LTS, RHEL and rebuilds, CentOS). Under 90 days left is a warning |
| `ssh` Keys only, no root login | password login (or keyboard-interactive with PAM) is on, or `PermitRootLogin yes` | `sshd -T`, else the config files the way sshd reads them |
| `ports` Only expected ports | a database, cache, admin or remote-desktop port listens beyond loopback | Other public ports that are new are a warning for 24 h, then they count as expected |
| `admins` Few administrators | a second account with user id 0 | More than 4 sudo/wheel/admin members is a warning |
| `disk` Disk encryption | the root file system isn't on dm-crypt (LUKS), on a workstation | Warning on servers |
| `diskspace` Free disk space | a local file system has under 5 % **and** under 20 GB free, nothing at all, or under 5 % of its inodes | Under 10 % and under 50 GB is a warning. Every disk file system once (ext4, xfs, btrfs, ZFS pools …), from `/proc/1/mountinfo` and `statfs`; not tmpfs, snaps, containers' layers, network shares or the EFI partition. Works in the container too |
| `boot` Secure Boot | off, on a workstation | Doesn't apply without UEFI |
| `docker` Container privileges | a running container is `--privileged`, has the Docker socket mounted, or uses the host network | From 0.5.0. Reads Docker's API socket with GET only — never the `docker` CLI, never a change. Skipped without Docker, and in the agent's own container |

### Windows (10, 11, Server 2016 and newer)

| Check | Fails when | Notes |
|---|---|---|
| `fw` Firewall on | Windows Firewall is off, or lets everything in by default, for a network profile (Domain, Private, Public) | The profiles as applied, Group Policy included. A third-party firewall registered as on (Security Center) passes |
| `edr` Malware protection | neither Defender's real-time protection nor another product is on, or Defender's signatures are over 14 days old | Over 3 days is a warning. Other products: Security Center on workstations, known EDR services (CrowdStrike, SentinelOne, Sophos, ESET …) everywhere |
| `upd` Security updates | Windows Update knows of security updates not installed | Read from Windows Update's own last search, offline: the agent never starts a search or a download. A pending restart, or no search for 14 days, is a warning |
| `os` OS still supported | Microsoft's security support for this version and edition has ended | Calendar by build and edition (Home/Pro, Enterprise/Education, LTSC, Server), from Microsoft's lifecycle pages. Extended Security Updates licences count, by year |
| `rdp` Remote Desktop not exposed | Remote Desktop is on and the firewall lets any address reach it (or doesn't filter it), or it doesn't require Network Level Authentication | On but limited to chosen addresses passes; on but not listening passes |
| `smb1` SMBv1 off | the file server accepts SMBv1, or the SMBv1 client driver is installed | |
| `ssh` Keys only | Windows' OpenSSH server allows password login | Skipped without an SSH server |
| `ports` Only expected ports | as on Linux | Windows' own ports (RPC 135, NetBIOS, SMB 445, RDP 3389 → `rdp`) and RPC's dynamic ports are left out |
| `admins` Few administrators | Everyone, Users, Authenticated Users or Domain Users is in Administrators | More than 4 members is a warning. Skipped on domain controllers |
| `disk` Disk encryption | the system drive isn't protected by BitLocker, on a workstation | Warning on servers; unencrypted fixed data drives are a warning. Skipped where BitLocker doesn't exist (Home without Device Encryption) |
| `diskspace` Free disk space | a local fixed drive has under 5 % **and** under 20 GB free | As on Linux; fixed drives only (`Win32_LogicalDisk`, DriveType 3) |
| `boot` Secure Boot | off, on a workstation | As on Linux |
| `lock` Screen lock | — | Workstations: a lock policy, or every signed-in user's password-protected screen saver, within 10 minutes. Not found is a **warning**, because Windows may still lock on sleep, which the agent can't see |

### macOS (15 and newer, the versions Apple patches; Apple Silicon and Intel)

| Check | Fails when | Notes |
|---|---|---|
| `fw` Firewall on | macOS's firewall is off | It decides per program, not per port. Stealth mode and "block all" are named. Off with Little Snitch or LuLu running is a **warning** (their rules can't be read) |
| `edr` Malware protection | — | A company EDR running passes (CrowdStrike, SentinelOne, Defender, Sophos, ESET, Jamf Protect, Malwarebytes, Bitdefender …). Otherwise XProtect, built into every Mac, passes while its definitions are under 30 days old |
| `upd` Security updates | a macOS update has been offered for 14 days and is not installed | Read from macOS's own record of its daily check (`/Library/Preferences/com.apple.SoftwareUpdate.plist`): the agent never runs `softwareupdate`, which would contact Apple. "Since when" is macOS's own first-offer date. The next macOS (an upgrade) doesn't count. No check for 14 days, or automatic checks or security responses off, is a warning |
| `os` OS still supported | Apple no longer patches this macOS | Apple patches the current macOS and the two before it and publishes no dates; the calendar (`checks/macos_support.go`) is ours, from endoflife.date |
| `ssh` Keys only | Remote Login is on and allows passwords | Off passes. On: the Linux check (`sshd -T`) |
| `ports` Only expected ports | as on Linux | macOS's own listeners (AirPlay, Continuity, Bonjour, launchd's sharing sockets) are not "new"; 5900 → `screenshare` |
| `admins` Few administrators | another account has user id 0 | Members of `admin` from Directory Services (`dscl`), root not counted. Over 4 is a warning |
| `disk` Disk encryption | FileVault off, on a workstation | On a server a **warning** (an encrypted Mac waits for a sign-in after a restart) |
| `diskspace` Free disk space | the startup disk has under 5 % **and** under 20 GB free | The whole APFS container (`statfs` on `/System/Volumes/Data`); external disks are left out. macOS's "purgeable" space isn't counted, so Finder may show a little more |
| `sip` System Integrity Protection | it is off | `csrutil status`; partly off (custom configuration) is a warning |
| `gatekeeper` Gatekeeper | it is off | `spctl --status` |
| `screenshare` Screen Sharing not exposed | Screen Sharing or Remote Management is on, on a server | On a workstation a **warning** |

`sip`, `gatekeeper` and `screenshare` are not in the backend's catalogue yet: the agent sends their
title and group, and they show on the device without opening findings. Secure Boot (`bputil` asks
for a password) and the screen lock (a per-user setting) are not checked on a Mac. No check needs
Full Disk Access, and none reads a user's home folder.

A check that can't tell (tool missing, not root, inside the container) reports **skipped** and
says why. It never guesses. Titles, severities and fix advice live in the backend
(`src/services/agentChecks.ts`); the ids above must exist there.

`sudo vigrix-agent check` (on a Mac `sudo /Library/Vigrix/bin/vigrix-agent check`), or
`vigrix-agent.exe check` in an administrator PowerShell, prints
exactly what would be reported and sends nothing.

## What it watches (events, every minute)

`internal/events`, sent to `POST /api/agent/v1/events`; the backend's alert rules decide what is
unusual (`src/services/agentEvents.ts`).

| Event | Linux | Windows | macOS |
|---|---|---|---|
| Failed sign-ins, summed per address | sshd in journald (`journalctl`, after its cursor); without journalctl (also in the container) `/var/log/auth.log` or `/var/log/secure`, followed from where it stopped | Security log, event 4625 with a remote address (logon type 3 network / 10 Remote Desktop) | sshd and Screen Sharing (`screensharingd`) in the unified log (`log show --info`, from where it stopped; after a long sleep at most the last day) |
| Successful remote sign-ins | sshd "Accepted …" | Security log, event 4624, logon type 10 (Remote Desktop) | sshd "Accepted …", Screen Sharing "SUCCEEDED" |
| Admin group changes | members of `sudo`, `wheel`, `admin`, and accounts with user id 0, compared with the last look | members of Administrators (by SID), compared with the last look | members of `admin` and accounts with user id 0 (`dscl`), compared with the last look |
| Malware found (`malware`) | ClamAV: `FOUND` lines of clamd and clamonacc, in `/var/log/clamav/` (or `/var/log/clamd.scan`) and journald; a following "moved to" or "Removed." says what happened. Only where ClamAV is installed | Microsoft Defender's Operational log: 1116 found, 1117 acted (quarantined, removed, blocked …), 1118/1119 could not act — one event per detection, read in the same PowerShell run | **Not reported.** XProtect keeps its findings where only Full Disk Access reaches, which the agent never asks for; the `edr` check still shows whether XProtect is current |

The first look only learns where the logs end and who the admins are: no history is sent.
Unsent events wait in the state file (at most 500) until Vigrix answers. Other antivirus and EDR
products (CrowdStrike, SentinelOne …) report to their own consoles; the agent only sees that they run.

## System

With every check report the agent also sends what Vigrix shows on the device's **System** tab, as
it is (the `diskspace` check judges the disks): every disk it checks with its size, used and free
space; memory (total, available, swap or page files); and when the device last started. From
`/proc/meminfo` and `/proc/stat` on Linux, `sysctl` and `vm_stat` on a Mac, and the same
PowerShell run as the disks on Windows (`Win32_OperatingSystem`, `Win32_PageFileUsage`).

## Fixes (off unless allowed on the device)

From agent 0.5.0, the agent can apply a fix a person approved in Vigrix (Fix approvals). All of
these must hold:

- **On the device:** its administrator ran `sudo vigrix-agent fixes on` (or installed with
  `--fixes`). Vigrix can never turn this on. `sudo vigrix-agent fixes off` stops it within a minute;
  `--only fw-on,ssh-keys-only` allows only some; `vigrix-agent fixes status` shows it.
- **In Vigrix:** active response is on for the device (Pro plan and up), and a person approved
  that one fix.
- **The fix is one of the agent's own.** Vigrix sends a fix action ID, never a command; an ID this
  build doesn't know does nothing. Each action runs once per approval, one at a time.

Every action first checks that the change is safe on this machine and refuses otherwise (nothing
changed). It saves what it will touch in its state file before it changes anything, runs its check
afterwards, and undoes the change if the check fails, if Vigrix can't be reached within 2 minutes
afterwards (a change that cut the device off takes itself back), or if the agent stopped halfway.
Only `internal/fixes` can change the machine; a test fails if any other package could.

| Action | Fixes check | What it does | Refuses when | Undo |
|---|---|---|---|---|
| `ssh-keys-only` (Linux) | `ssh` | writes `/etc/ssh/sshd_config.d/00-vigrix.conf` (`PasswordAuthentication no`, `KbdInteractiveAuthentication no`, `PermitRootLogin prohibit-password`), `sshd -t`, `systemctl reload ssh` (or `sshd`) | sshd_config doesn't include `sshd_config.d` first; neither root nor anyone in sudo, wheel or admin has a non-empty `authorized_keys`; the config is broken already; no systemd; a `00-vigrix.conf` not written by Vigrix | removes the file, reloads SSH |
| `fw-on` (Linux) | `fw` | `ufw allow` for every port the device serves publicly now and SSH's ports, `ufw default deny incoming` if the default isn't deny, `ufw --force enable` | ufw missing or already on; firewalld running; nftables already drops incoming; over 100 ports | `ufw --force disable`, deletes the rules it added, restores `/etc/default/ufw` |
| `upd-security` (Linux) | `upd` | Debian, Ubuntu: `apt-get update -q`, `unattended-upgrade`. Red Hat family: `dnf -y upgrade --security`. Never restarts the device | unattended-upgrades not installed (the agent installs no other software); unknown system; under 1 GB free | **none** — shown as "Can't be undone" before approval |

The list is mirrored in the backend (`FIX_ACTIONS`, `src/services/fixActions.ts`), whose steps are
what a person approves: change both together.

**The sandbox.** The systemd unit runs the agent read-only (`ProtectSystem=strict`: it may write
`/etc/vigrix` and `/var/lib/vigrix` only), which fixes can't work in. `fixes on` writes the drop-in
`/etc/systemd/system/vigrix-agent.service.d/50-fixes.conf` that lifts the sandbox and restarts the
agent; `fixes off` removes it. The unit's `apply-update` (outside the sandbox, at every start)
keeps the drop-in in step with the config, so an agent that had fixes on before 0.6.0 gets it too.
While `/etc` is still read-only the agent tells Vigrix fixes are off, so none is offered.

## Vigrix Access (Linux servers, off unless allowed on the server)

From agent 0.6.0, people can reach this server through a WireGuard tunnel, via the Vigrix relay
— no open port, and it works behind NAT. Plan: vigrix-backend `docs/access-plan.md`. Both must hold:

- **On the server:** its administrator ran `sudo vigrix-agent access on [--ports 22,443]` (or
  installed with `--access [--access-ports …]`). The ports (default 22) are chosen here only —
  Vigrix can't widen them. `access off` takes the tunnel down at once; `access status` shows the
  ports, the server's key, its tunnel address and every device Vigrix asked to let in, by name.
- **In Vigrix:** a workspace admin gave the person access to this server (Pro plan and up).

The key pair is made here (X25519, `crypto/ecdh`; `/var/lib/vigrix/access.key`, 0600) and only the
public key goes to Vigrix. A person's key is made in their browser; Vigrix holds public keys only,
and the relay none at all — it can't read what it forwards.

The heartbeat answers the tunnel: the server's address, and each device's public key, address and
relay endpoint — every value checked (`access.Check`: addresses only in `100.80.0.0/12`, keys 32
bytes, endpoints `host:port`). No answer, or `access off`: the tunnel goes. `internal/access` sets
it up with the kernel's WireGuard and `ip`, `wg` (wireguard-tools), `nft` — the firewall FIRST,
then the interface `vigrix0`, its peers (`wg syncconf`, so connected people stay connected), its
address and one /32 route per peer. Nothing is made persistent; after a reboot the first heartbeat
sets it up again, and a removed interface or table is put back within a minute.

The table `inet vigrix_access`: on `vigrix0`, a new connection may reach only the server's own
tunnel address, on the chosen TCP ports (and ping); nothing is forwarded to or from the tunnel, and
the server can't open connections to people's devices. Another firewall on the host may still drop
the tunnel's traffic: `access status` names ufw or firewalld and the one rule to add. Each
device's last handshake goes to Vigrix, which shows "connected" events.

**The relay** (`cmd/vigrix-relay`, `internal/relay`, image `ghcr.io/solactivy/vigrix-relay`,
`Dockerfile.relay`) is Vigrix-owned: it polls the backend's `GET /api/relay/v1/routes` (public keys
and port pairs) and pairs each route's two UDP ports. It learns where a side is only from a
handshake whose mac1 is right for the other side's key (BLAKE2s, `internal/relay/blake2s.go`) and
forwards only from the address it learned. Env: `VIGRIX_SERVER`, `RELAY_SECRET` (the backend's
`ACCESS_RELAY_SECRET`), `RELAY_PORTS` (the backend's `ACCESS_RELAY_PORTS`), `RELAY_BIND`,
`RELAY_EVERY`. Run it with host networking.

## Automatic updates

Off unless someone turns them on for the device in Vigrix (Agents → Updates, per device or for
all). Then, when Vigrix's current release (`AGENT_LATEST_VERSION`) is newer, the heartbeat answers
with **only that version number** — and the agent (`internal/update`):

1. downloads `release-manifest.txt` and its `.sig` from **this repository's** GitHub release
   (`https://github.com/solactivy/vigrix-agent/releases/download/vX.Y.Z/`; redirects only to
   GitHub's download hosts), and checks the Ed25519 signature against the release key built into
   the agent (`internal/update/keys.go`). The manifest names the version and every binary's
   SHA-256: another version, or a version not newer than the running one, is refused
2. downloads its binary and checks its SHA-256 against the signed manifest
3. puts it in place and exits with 75, so its service manager starts the new one:
   - **macOS**: renamed over `/Library/Vigrix/bin/vigrix-agent`; launchd restarts a failed exit
   - **Windows**: the running `.exe` moves aside (`.old`, removed at the next start), the new one
     takes its place; the service's recovery (`sc failure`, restart after 60 s) starts it
   - **Linux**: systemd lets the running agent write only to `/var/lib/vigrix`, so it *stages* the
     release in `/var/lib/vigrix/update`. Before the next start the unit's
     `ExecStartPre=-+/usr/local/bin/vigrix-agent apply-update` (outside the sandbox) has the
     **installed** binary check the staged release again — its own key, its own version — and put
     it in place. A refused update never keeps the agent from starting

A failed try is reported to Vigrix (shown on the device) and tried again after 6 hours. So neither
a compromised Vigrix server nor a compromised GitHub account without the signing key can make an
agent run anything but a genuine, newer release.

Can't update itself, and says so: an agent installed before 0.3.0 (its unit has no
`apply-update`: run the install command once more), the Docker image (pull the new image and
recreate the container), or an agent started by hand.


## Install

Copy the command from Vigrix (**Agents → Add a device**).

**Linux:**

```sh
curl -fsSL https://vigrix.kern.awagenta.ai/agent/install.sh | sudo sh -s -- --token vgen_…
```

`install.sh` then:
1. downloads the binary for this CPU (amd64 / arm64) from this repo's GitHub Release
2. checks its SHA-256 against the sum **written into the script** at release
3. installs `/usr/local/bin/vigrix-agent` and enrolls the machine (the token goes through the
   environment, not the command line)
4. starts the hardened systemd unit `vigrix-agent` (`packaging/vigrix-agent.service`)

Files:
- `/etc/vigrix/agent.json` (0600): server, device id, device secret
- `/var/lib/vigrix/state.json`: when each public port was first seen

Uninstall: `curl -fsSL …/agent/install.sh | sudo sh -s -- --uninstall`. This tells Vigrix, which
stops accepting the device's key, and removes everything. The device stays in Vigrix as history.

**Windows** (PowerShell as administrator):

```powershell
irm https://vigrix.kern.awagenta.ai/agent/install.ps1 | iex; Install-Vigrix -Token vgen_…
```

`install.ps1` (`packaging/install.ps1.in`) works the same way. It downloads the binary for this
CPU, checks the SHA-256 written into it, installs `C:\Program Files\Vigrix\vigrix-agent.exe`,
enrolls the machine, and registers and starts the service `vigrix-agent` (as SYSTEM, automatic
start, restarted after a crash).

Files, in `C:\ProgramData\Vigrix`, which only SYSTEM and Administrators can open (owner
Administrators, nothing inherited; the agent sets this itself too):
- `agent.json`: server, device id, device secret
- `state.json`: when each public port was first seen
- `agent.log` (and `agent.log.1`): the service's log, at most 2 × 5 MB

Uninstall: `irm …/agent/install.ps1 | iex; Uninstall-Vigrix`.

**macOS** (Terminal, as an administrator):

```sh
curl -fsSL https://vigrix.kern.awagenta.ai/agent/install.sh | sudo sh -s -- --token vgen_…
```

The same `install.sh`. On a Mac it downloads the macOS binary (Apple Silicon or Intel; a Rosetta
shell still gets the native one), checks its SHA-256, installs `/Library/Vigrix/bin/vigrix-agent`
(root-owned all the way down, never `/usr/local`, which Homebrew makes user-writable), enrolls the
Mac (a workstation unless `--kind server`), and loads the launchd daemon `vigrix-agent`
(`packaging/vigrix-agent.plist`: root, started at boot, restarted only after a failure). macOS
may show "Background Items Added": that is the agent. The curl download needs no Apple Developer
signature (Apple Silicon only needs the ad-hoc one Go's linker adds); an installer package for an
MDM would.

Files:
- `/etc/vigrix/agent.json` (0600): server, device id, device secret
- `/Library/Application Support/Vigrix/state.json`: ports first seen, pending updates first seen,
  where the unified log was read up to
- `/Library/Logs/Vigrix/agent.log` (and `.1`): the agent's log, at most 2 × 5 MB; `crash.log` only
  if it crashes

Status: `sudo launchctl print system/vigrix-agent`. Uninstall: `curl -fsSL …/agent/install.sh |
sudo sh -s -- --uninstall`.

**Docker hosts:** see the comment at the top of the `Dockerfile`. The container reads the host at
`/host` (read-only) and keeps its secret in a volume. Inside the container, the firewall and update
checks are skipped for now. It doesn't update itself: pull the new image and recreate the container
(the volume keeps the device's key).

Exit code 3 means Vigrix no longer knows this device (removed there). systemd then stops
restarting it; the Windows service stops with service-specific error 3 and isn't restarted
either. On a Mac the service exits 0 instead, the one way launchd leaves it stopped. Reinstalling
enrolls it again.

## Develop

```sh
make test                       # gofmt, vet (Linux, Windows, macOS), tests: every check runs on any OS
make dist VERSION=0.1.0         # dist/: six binaries, SHA256SUMS, install.sh, install.ps1
go test -tags e2e ./internal/agent/ -run E2E -v    # against a running backend, see e2e_test.go
```

Every file and command goes through `internal/host` (`Real`, or `Fake` in tests). Commands are
looked up only in system directories (on Windows: System32 and its PowerShell, OpenSSH and wbem
folders; on a Mac only the sealed system volume's `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin` and
`/usr/libexec`, never `/usr/local`), with a fixed environment (`TZ=UTC`) and a timeout.

On Windows, `host.PowerShell` runs a script in Windows PowerShell 5.1:
- The script is sent as `-EncodedCommand`, so no quoting rule changes it.
- It runs inside a frame that turns errors into `{"__error": …}`.
- It prints one line of ASCII-only JSON. `host.List` reads 5.1's odd lists: a single item, `null`,
  or `{"value": […]}`.

Tests set a script's answer with `Fake.PS(script, json)`. CI's Windows job parses every script
with `powershell.exe`, runs `check` on a real Windows Server, and starts and stops the agent as a
service.

On a Mac, settings are property lists: `internal/plist` reads XML ones itself and has `plutil
-convert xml1 -o -` print binary ones. CI's macOS jobs (Apple Silicon and Intel) run `check` on a
real Mac, make a refused SSH sign-in and find it in the unified log, run the agent as a launchd
daemon, and uninstall with `install.sh`.

The protocol is `internal/protocol`. It mirrors the backend's `src/types/agent.ts`; change both
together, and only in ways an older agent still understands.

## Releasing

1. Push a tag `vX.Y.Z`. The *Release* workflow:
   - tests and builds (Linux, Windows and macOS, amd64 and arm64)
   - writes the sums into `install.sh` (Linux and macOS) and `install.ps1`
   - signs `release-manifest.txt` (version + SHA256SUMS) with the repository secret
     `AGENT_SIGNING_KEY` (`cmd/sign-release`; no secret, no release). The key's offline backup
     stays with the maintainers; a new key goes into `internal/update/keys.go` one release
     *before* it signs anything
   - publishes the GitHub Release with build provenance (`gh attestation verify <file> -R solactivy/vigrix-agent`)
   - pushes `ghcr.io/solactivy/vigrix-agent:X.Y.Z`
2. **Serve that release's `install.sh` and `install.ps1`** from the web app as
   `public/agent/install.sh` and `public/agent/install.ps1` (repo solactivy/vigrix), and deploy
   the frontend.
3. Backend: set `AGENT_LATEST_VERSION=X.Y.Z`, so older agents show as "outdated".
4. The repository must be **public**, or the binaries mirrored next to the installers: the
   scripts download them without credentials.

The first release also needs these changes in the web app: the install commands, `agentReleased`,
and a "Remove agent" action. See vigrix-backend `docs/agent-v1-plan.md` → Release.
