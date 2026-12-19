# CLAUDE.md — Vigrix agent

Go. Linux and Windows. The backend is `../Vigrix-Backend` (agent API
`/api/agent/v1`), the web app `../Vigrix`. Plan: vigrix-backend
`docs/agent-v1-plan.md` (phases 2, 3 and 5).

**Dependencies:** it runs as root / SYSTEM on customer machines, so every
dependency is code we ship there. The Linux build is the standard library only
(`make dist` fails otherwise). The only exception is `golang.org/x/sys`, in
`_windows.go` files only, for the service, the elevation check and the folder ACL.

```bash
make test                     # gofmt + vet (linux and windows) + go test ./...
make dist VERSION=0.1.0       # dist/: 4 binaries, SHA256SUMS, install.sh, install.ps1
go test -tags e2e ./internal/agent/ -run E2E -v   # needs VIGRIX_E2E_SERVER + VIGRIX_E2E_TOKEN
```

- **Read-only, always.** No check writes, deletes, installs or refreshes
  anything (apt is `-s`, dnf `-C`). No listening socket, no remote command:
  the backend may only change `protocol.Config` (intervals). The server URL
  is fixed at enrollment (`config.CheckServer`: HTTPS only).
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
  differences go through `checks.Env.Family` (`linux` / `windows`), and
  `agent.Machine.OS`. CI's windows job is the only place they really run.
- **Checks** (`internal/checks`): ids must exist in the backend's CATALOGUE
  (`src/services/agentChecks.ts`) — that is where title, severity and advice
  live. When a check can't tell, it reports `skipped` with the reason; never a
  guess. Details are plain sentences a non-expert understands, ≤ 500 chars.
- **Events** (`internal/events`, every `eventsEverySeconds`): sshd sign-ins
  (journald cursor, else the auth log by offset), the Windows Security log by
  record id (ONE PowerShell run per look, which also reads Administrators),
  admin group diffs. Where each source stopped lives in `State.Events`; the
  first look only learns. Unsent events: `State.Pending` (≤ 500, `events.Cap`).
- **Protocol** (`internal/protocol`) mirrors the backend's `src/types/agent.ts`.
  Lists are never JSON null (the backend refuses null); stay under its limits
  (200 checks, 2000 packages, 500 ports).
- **Secrets**: the device secret lives only in the 0600 config; never log it.
  The enrollment token goes in via `VIGRIX_TOKEN`, not argv.
- Exit 3 = unknown device (systemd `RestartPreventExitStatus=3`; the Windows
  service stops with service-specific error 3, which its recovery ignores).
- Windows secret: `C:\ProgramData\Vigrix`, ACL SYSTEM + Administrators, owner
  Administrators (`config/paths_windows.go`, and `install.ps1`).
- Releases: tag `vX.Y.Z` → `.github/workflows/release.yml`; `install.sh` and
  `install.ps1` carry the binaries' SHA-256 and must be served by the web app
  at `/agent/install.sh` and `/agent/install.ps1` (README → Releasing).
- Support calendars (`checks/ossupport.go`, `checks/windows_patching.go`) need
  a look at every release.
