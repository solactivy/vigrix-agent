# Vigrix agent

The Vigrix agent for **Linux and Windows** servers and workstations: a single static binary (Go)
that runs read-only security checks every 15 minutes and reports them to Vigrix. Failed checks
become findings there, with fix steps.

- **Outbound HTTPS only**, to the Vigrix address it was installed with. It opens no port and takes
  no commands.
- **Read-only.** On Linux it reads files and runs a few read-only tools (`sshd -T`,
  `nft list ruleset`, `apt-get -s`). On Windows each check is one short PowerShell script made of
  read-only cmdlets and registry reads (`internal/checks/windows*.go`). It never changes the
  machine.
- **No file contents leave the device**, only check results, the list of listening ports,
  installed program names and versions, and the events below (who signed in or tried to, from
  which address; who joined or left an admin group). Never a password, never a log file.
- **Dependencies:** the Linux binary is Go's standard library only. The Windows binary adds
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
| `boot` Secure Boot | off, on a workstation | Doesn't apply without UEFI |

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
| `boot` Secure Boot | off, on a workstation | As on Linux |
| `lock` Screen lock | — | Workstations: a lock policy, or every signed-in user's password-protected screen saver, within 10 minutes. Not found is a **warning**, because Windows may still lock on sleep, which the agent can't see |

A check that can't tell (tool missing, not root, inside the container) reports **skipped** and
says why. It never guesses. Titles, severities and fix advice live in the backend
(`src/services/agentChecks.ts`); the ids above must exist there.

`sudo vigrix-agent check`, or `vigrix-agent.exe check` in an administrator PowerShell, prints
exactly what would be reported and sends nothing.

## What it watches (events, every minute)

`internal/events`, sent to `POST /api/agent/v1/events`; the backend's alert rules decide what is
unusual (`src/services/agentEvents.ts`).

| Event | Linux | Windows |
|---|---|---|
| Failed sign-ins, summed per address | sshd in journald (`journalctl`, after its cursor); without journalctl (also in the container) `/var/log/auth.log` or `/var/log/secure`, followed from where it stopped | Security log, event 4625 with a remote address (logon type 3 network / 10 Remote Desktop) |
| Successful remote sign-ins | sshd "Accepted …" | Security log, event 4624, logon type 10 (Remote Desktop) |
| Admin group changes | members of `sudo`, `wheel`, `admin`, and accounts with user id 0, compared with the last look | members of Administrators (by SID), compared with the last look |

The first look only learns where the logs end and who the admins are: no history is sent.
Unsent events wait in the state file (at most 500) until Vigrix answers.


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

**Docker hosts:** see the comment at the top of the `Dockerfile`. The container reads the host at
`/host` (read-only) and keeps its secret in a volume. Inside the container, the firewall and update
checks are skipped for now.

Exit code 3 means Vigrix no longer knows this device (removed there). systemd then stops
restarting it; the Windows service stops with service-specific error 3 and isn't restarted
either. Reinstalling enrolls it again.

## Develop

```sh
make test                       # gofmt, vet (Linux and Windows), tests: every check runs on macOS too
make dist VERSION=0.1.0         # dist/: four binaries, SHA256SUMS, install.sh, install.ps1
go test -tags e2e ./internal/agent/ -run E2E -v    # against a running backend, see e2e_test.go
```

Every file and command goes through `internal/host` (`Real`, or `Fake` in tests). Commands are
looked up only in system directories (on Windows: System32 and its PowerShell, OpenSSH and wbem
folders), with a fixed environment and a timeout.

On Windows, `host.PowerShell` runs a script in Windows PowerShell 5.1:
- The script is sent as `-EncodedCommand`, so no quoting rule changes it.
- It runs inside a frame that turns errors into `{"__error": …}`.
- It prints one line of ASCII-only JSON. `host.List` reads 5.1's odd lists: a single item, `null`,
  or `{"value": […]}`.

Tests set a script's answer with `Fake.PS(script, json)`. CI's Windows job parses every script
with `powershell.exe`, runs `check` on a real Windows Server, and starts and stops the agent as a
service.

The protocol is `internal/protocol`. It mirrors the backend's `src/types/agent.ts`; change both
together, and only in ways an older agent still understands.

## Releasing

1. Push a tag `vX.Y.Z`. The *Release* workflow:
   - tests and builds (Linux and Windows, amd64 and arm64)
   - writes the sums into `install.sh` and `install.ps1`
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
