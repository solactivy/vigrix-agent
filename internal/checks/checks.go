// Package checks holds the agent's read-only checks. Every id here is in the
// backend's catalogue (vigrix-backend src/services/agentChecks.ts): there it
// gets its title, severity and advice, and a failed check becomes a finding.
//
// A check never changes the machine. When it cannot tell (tool missing, no
// permission, not this kind of machine) it says "skipped" and why: never a
// guess dressed up as pass or fail.
package checks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Env is what a check may look at.
type Env struct {
	Host host.Host
	// Family: linux | windows | macos — which list of checks runs.
	Family    string
	Kind      string              // server | workstation
	OS        inventory.OSRelease // Linux
	Win       inventory.WinInfo   // Windows
	Mac       inventory.MacInfo   // macOS
	Services  map[string]bool     // Windows: running services, lower case
	Listening []protocol.ListeningPort
	Processes map[string]bool // lower case on Windows (without .exe) and macOS
	// ExpectedPorts: public ports this device had when the agent first
	// looked (state.go). New ones since then are a warning.
	ExpectedPorts map[string]bool
	// Container: running in the Docker image, reading the host at /host.
	// Host commands can't run there.
	Container bool
	// Containers: the host's Docker containers and how they run (Linux; the
	// docker check judges them). DockerSkip: why they could not be read, when
	// they couldn't — the docker check then reports "skipped" with it.
	Containers []protocol.Container
	DockerSkip string
	Now        time.Time
	// FirstSeen: when the agent first saw something (a pending update), from
	// its state; it remembers keys it hasn't seen. Nil: no memory (check).
	FirstSeen func(key string) time.Time
	// sys: disks, memory and uptime, read once per report (system.go).
	sys *systemRead
}

type Check struct {
	ID  string
	Run func(ctx context.Context, e *Env) protocol.CheckResult
}

// For: the checks for an OS family, in the order they are reported.
func For(family string) []Check {
	switch family {
	case "windows":
		return Windows()
	case "macos":
		return MacOS()
	}
	return Linux()
}

// Linux: the checks on Linux.
func Linux() []Check {
	return []Check{
		{"fw", Firewall},
		{"edr", MalwareProtection},
		{"upd", SecurityUpdates},
		{"os", OSSupported},
		{"ssh", SSH},
		{"ports", Ports},
		{"admins", Admins},
		{"disk", DiskEncryption},
		{"diskspace", DiskSpace},
		{"boot", SecureBoot},
		{"docker", Docker},
	}
}

// RunAll runs every check, each with its own time limit. A check that panics
// or overruns is reported as skipped, and the others still run.
func RunAll(ctx context.Context, e *Env) []protocol.CheckResult {
	list := For(e.Family)
	out := make([]protocol.CheckResult, 0, len(list))
	for _, c := range list {
		out = append(out, runOne(ctx, e, c))
	}
	return out
}

func runOne(ctx context.Context, e *Env, c Check) (r protocol.CheckResult) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			slog.Error("check crashed", "check", c.ID, "panic", fmt.Sprint(p))
			r = protocol.CheckResult{ID: c.ID, Status: protocol.Skipped, Detail: "The agent could not run this check (internal error)."}
			if own, ok := ownChecks[c.ID]; ok {
				r.Group, r.Title = own[0], own[1]
			}
		}
	}()
	r = c.Run(ctx, e)
	r.ID = c.ID
	if own, ok := ownChecks[c.ID]; ok {
		r.Group, r.Title = own[0], own[1]
	}
	r.Detail = clip(r.Detail, protocol.MaxDetail)
	return r
}

func result(status, format string, a ...any) protocol.CheckResult {
	return protocol.CheckResult{Status: status, Detail: fmt.Sprintf(format, a...)}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n-1]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s + "…"
}

// list "a, b, c and 4 more".
func list(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(items[:max], ", "), len(items)-max)
}

func noTool(err error) bool { return errors.Is(err, host.ErrNoTool) }
