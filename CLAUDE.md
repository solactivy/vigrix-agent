# CLAUDE.md — Vigrix agent

Go. Linux, Windows and macOS. The backend is `../Vigrix-Backend` (agent API
`/api/agent/v1`), the web app `../Vigrix`. Plan: vigrix-backend
`docs/agent-v1-plan.md` (phases 2, 3, 5 and 6).

**Dependencies:** it runs as root / SYSTEM on customer machines, so every
dependency is code we ship there. The Linux and macOS builds are the standard
library only (`make dist` fails otherwise). The only exception is `golang.org/x/sys`, in
`_windows.go` files only, for the service, the elevation check and the folder ACL.

```bash
make test                     # gofmt + vet (linux, windows, darwin) + go test ./...
make dist VERSION=0.1.0       # dist/: 6 binaries, SHA256SUMS, install.sh (Linux + macOS), install.ps1
go test -tags e2e ./internal/agent/ -run E2E -v   # needs VIGRIX_E2E_SERVER + VIGRIX_E2E_TOKEN
```

- **Read-only, except approved fixes and Vigrix Access.** No check writes, deletes, installs or
  refreshes anything (apt is `-s`, dnf `-C`). No listening socket, no remote
  command: the backend may only change `protocol.Config` (intervals), offer a
  newer VERSION NUMBER when the device's automatic updates are on
  (`HeartbeatResponse.Update`), and offer an approved fix as an ID plus a fix
  ACTION ID (`HeartbeatResponse.Fixes`), and the Access tunnel's peers
  (`HeartbeatResponse.Access`). The server URL is fixed at
  enrollment (`config.CheckServer`: HTTPS only).
- **Fixes** (`internal/fixes`, `internal/agent/fix.go`; plan: vigrix-backend
  `docs/fix-pickup-plan.md`): with `internal/access`, the ONLY code that
  changes the machine, through `host.Writer` (`guard_test.go` fails if another
  package names it; cmd makes the Writers, never in the container). Applied only
  when the device's own admin allowed it (`config.Fixes`, `vigrix-agent fixes
  on|off|status`, `install.sh --fixes`; read before every heartbeat, saved
  with `config.Update` so the agent never writes back an old consent), the
  build knows the action, and the id never ran here (`State.FixesDone`).
  Actions: Precheck (refuse → `failed`, nothing changed), Apply (record in
  `Backup` and `persist` BEFORE each change), the catalogue check must pass,
  else Undo → `rolled-back`. Then a heartbeat must get through within
  `confirmWithin` (2 min) or the change is undone. `State.Fix` holds the phase
  (starting / applying / confirming / reporting): a crash halfway is undone at
  the next start, never run twice; an unsent result waits there and blocks new
  fixes. `upd-security` has no undo (`ErrNoUndo`). Linux only for now
  (`fixes.IDs`). The backend mirrors the actions in `FIX_ACTIONS`
  (`src/services/fixActions.ts`, steps shown before approval): change both
  together; tests pin the ids. Ships in agent 0.5.0.
- **Vigrix Access** (`internal/access`, `internal/agent/access.go`,
  `cmd/vigrix-agent/access.go`; plan: vigrix-backend `docs/access-plan.md`;
  agent 0.6.0, Linux): the second user of `host.Writer` (guard_test allows
  it). Only when this server's admin allowed it (`config.Access` +
  `AccessPorts`, `vigrix-agent access on --ports`, `install.sh --access`);
  the heartbeat's `access` answer (address, peers: key, /32, relay endpoint)
  passes `access.Check` before anything runs; ports come ONLY from the
  config. Firewall table `inet vigrix_access` first, then `vigrix0`
  (`wg syncconf`), address, /32 routes; no answer ⇒ down. Key pair here
  (`crypto/ecdh`), public key only to Vigrix; `uninstall` forgets it. The
  relay (`cmd/vigrix-relay`, `internal/relay`, own BLAKE2s, image
  `vigrix-relay` from release.yml) learns addresses only from mac1-checked
  handshakes. **Sandbox:** the unit's `ProtectSystem=strict` blocks fixes —
  `fixes on` writes the drop-in `50-fixes.conf` lifting it
  (`cmd/vigrix-agent/sandbox.go`; `apply-update` keeps it in step at every
  start); while `/etc` is read-only the agent reports fixes off
  (`Kit.Ready`, `Writer.CanWrite`).
- **Self-update** (`internal/update`, besides approved fixes the one thing it writes outside
  its own state): only from this repo's GitHub release, only a manifest
  signed by a key in `update/keys.go` (Ed25519; secret `AGENT_SIGNING_KEY`,
  `cmd/sign-release`), only a NEWER version, binary checked against the
  signed SHA-256. Never trust a URL, hash or command from the backend. Exit
  75 = updated (`agent.ErrUpdated`): launchd/systemd restart it; on Windows
  `os.Exit` inside the service so its recovery restarts it. Linux stages in
  `/var/lib/vigrix/update`; the unit's `ExecStartPre=-+… apply-update` has the
  installed binary check it again and install it (`VIGRIX_SELF_UPDATE=1` in
  the unit says the hook is there). `update.extraKey` is for CI's systemd
  test only; release.yml refuses binaries built with it.
- **All access through `internal/host`** — files and commands. `host.Real`
  looks commands up in system dirs only (`run_unix.go` / `run_windows.go`),
  fixed env, timeout, output capped. Tests use `host.Fake` (fixtures; command
  keys are the exact argv joined by spaces). Container mode: `Root: "/host"`,
  no commands.
- **Windows** checks are PowerShell 5.1 scripts run by `host.PowerShell`
  (encoded command, error frame, one line of ASCII JSON). In tests,
  `Fake.PS(script, json)`. Decode lists as `host.List[T]` (5.1 prints one item
  as an object and none as null). Scripts: ASCII only, read-only cmdlets and
  registry reads, `[string]`-cast enums, dates through `iso`. Machine
  differences go through `checks.Env.Family` (`linux` / `windows` / `macos`), and
  `agent.Machine.OS`. CI's windows job is the only place they really run.
- **macOS** (family `macos`, `runtime.GOOS` darwin): macOS's own tools in
  read-only forms and settings plists (`internal/plist`: XML parsed here,
  binary via `plutil -convert xml1 -o -`). Commands only from the sealed
  system volume — never `/usr/local` (Homebrew makes it user-writable); the
  binary lives in `/Library/Vigrix/bin`, root-owned. Never `softwareupdate`
  (it contacts Apple): updates come from macOS's own SoftwareUpdate plist,
  "since when" from its `FirstOfferDateDictionary`. No Full Disk Access, no
  home folders. Sign-ins: one `log show --info` per look (`State.Since` +
  `MacLog`). launchd job `vigrix-agent` (`packaging/vigrix-agent.plist`,
  restarts only on a non-zero exit, so a removed device exits 0); the agent
  writes and rotates its own log under launchd (`XPC_SERVICE_NAME`). CI's
  macos jobs are the only place it really runs. Checks the backend's
  catalogue lacks carry their own group and title (`ownChecks`).
- **Checks** (`internal/checks`): ids must exist in the backend's CATALOGUE
  (`src/services/agentChecks.ts`) — that is where title, severity and advice
  live. When a check can't tell, it reports `skipped` with the reason; never a
  guess. Details are plain sentences a non-expert understands, ≤ 500 chars.
  The `docker` check (Linux) judges the host's running containers, read once
  per report by `inventory.DockerContainers` through `host.Docker` (a GET on
  the Docker API socket — the Host has no other Docker method, so the agent
  can read Docker but never control it; never the `docker` CLI; `Fake.DockerAPI`
  in tests). It fails when a container holds host-level power (`--privileged`,
  the Docker socket mounted, or the host network → `Container.Dangerous`). In
  the container image it skips (install on the host). `ChecksRequest.Containers`
  is a POINTER: absent = could not look (Vigrix keeps what it knew), `[]` =
  Docker runs nothing (Vigrix marks them stopped). Each container carries its
  ports (published first, each once) and Compose project; the backend makes
  them container assets and raises `r-container-priv` when one starts with
  host-level power (agent 0.5.0).
- **Events** (`internal/events`, every `eventsEverySeconds`): sshd sign-ins
  (journald cursor, else the auth log by offset), the Windows Security log by
  record id (ONE PowerShell run per look, which also reads Administrators and
  Defender's Operational log 1116–1119 → `malware` events), ClamAV's logs and
  journald (`clamav.go`; not on a Mac: XProtect's findings need Full Disk Access),
  a Mac's unified log (sshd, screensharingd), admin group diffs. Where each source stopped lives in `State.Events`; the
  first look only learns. Unsent events: `State.Pending` (≤ 500, `events.Cap`).
- **Protocol** (`internal/protocol`) mirrors the backend's `src/types/agent.ts`.
  Lists are never JSON null (the backend refuses null); stay under its limits
  (200 checks, 2000 packages, 500 ports).
- **Secrets**: the device secret lives only in the 0600 config; never log it.
  The enrollment token goes in via `VIGRIX_TOKEN`, not argv.
- Exit 3 = unknown device (systemd `RestartPreventExitStatus=3`; the Windows
  service stops with service-specific error 3, which its recovery ignores;
  under launchd `run` exits 0 instead).
- Windows secret: `C:\ProgramData\Vigrix`, ACL SYSTEM + Administrators, owner
  Administrators (`config/paths_windows.go`, and `install.ps1`).
- Releases: tag `vX.Y.Z` → `.github/workflows/release.yml`; `install.sh` and
  `install.ps1` carry the binaries' SHA-256 and must be served by the web app
  at `/agent/install.sh` and `/agent/install.ps1` (README → Releasing).
- Support calendars (`checks/ossupport.go`, `checks/windows_patching.go`,
  `checks/macos_support.go`) need a look at every release — macOS's each
  autumn, when a new version ships and the oldest drops out.
