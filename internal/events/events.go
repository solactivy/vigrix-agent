// Package events collects what happened on the machine since the last look,
// for POST /events (backend src/services/agentEvents.ts):
//
//   - failed and successful remote sign-ins: sshd in journald, or
//     /var/log/auth.log and /var/log/secure where there is no journalctl
//     (also in the container); the Windows Security log, events 4625 and
//     4624 (Remote Desktop)
//   - on a Mac: sshd (Remote Login) and screensharingd (Screen Sharing) in
//     the unified log
//   - what the antivirus found: Microsoft Defender's Operational log
//     (1116–1119) on Windows, ClamAV's logs on Linux (clamav.go). Not on a
//     Mac: XProtect keeps its findings where only Full Disk Access reaches
//   - who joined or left the admin groups (sudo, wheel, admin, user id 0;
//     Windows: Administrators; macOS: admin), by comparing with the last look
//
// Read-only, like every check: it follows logs from where it stopped and
// reads group files; it changes nothing. The first look only learns where
// the logs end and who the admins are: history is never sent.
package events

import (
	"context"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// State is where each source stopped, kept in the agent's state file.
type State struct {
	// Journal: journald's cursor after the last sshd entry read.
	Journal string `json:"journal,omitempty"`
	// Since (unix seconds): until journald shows a first sshd entry, read from
	// here. On a Mac: where the next look into the unified log starts.
	Since int64 `json:"since,omitempty"`
	// MacLog: the newest unified log entry already read (RFC 3339, UTC).
	MacLog string `json:"macLog,omitempty"`
	// File: the auth log followed where there is no journalctl.
	File *FilePos `json:"file,omitempty"`
	// WinRecord: the newest Security log record already read.
	WinRecord int64 `json:"winRecord,omitempty"`
	// Defender: the newest record of Microsoft Defender's Operational log
	// already read; DefenderLearned once it was read at all (it may be 0: an
	// empty log).
	Defender        int64 `json:"defender,omitempty"`
	DefenderLearned bool  `json:"defenderLearned,omitempty"`
	// Clam: ClamAV's log files, followed; ClamJournal / ClamSince: its
	// journald entries, as Journal / Since for sshd.
	Clam        map[string]*FilePos `json:"clam,omitempty"`
	ClamJournal string              `json:"clamJournal,omitempty"`
	ClamSince   int64               `json:"clamSince,omitempty"`
	// Admins: "group\tuser" as last seen, sorted. Nil until learned.
	Admins []string `json:"admins,omitempty"`
	// AdminsLearned: Admins holds a real reading (it may be empty).
	AdminsLearned bool `json:"adminsLearned,omitempty"`
}

// FilePos: how far a log file was read, and how it began (to notice rotation).
type FilePos struct {
	Path   string `json:"path"`
	Offset int64  `json:"offset"`
	Head   string `json:"head"`
}

// Env is the machine to look at.
type Env struct {
	Host   host.Host
	Family string // linux | windows | macos
	Now    time.Time
}

// Collect: everything new since st, which it moves forward. A source that
// cannot be read is logged and skipped; the others still answer.
func Collect(ctx context.Context, e Env, st *State) []protocol.Event {
	var out []protocol.Event
	var admins []string
	var adminsErr error
	switch e.Family {
	case "windows":
		var w []protocol.Event
		w, admins, adminsErr = windows(ctx, e, st)
		out = append(out, w...)
	case "macos":
		out = append(out, macLogins(ctx, e, st)...)
		admins, adminsErr = macAdmins(ctx, e.Host)
	default:
		out = append(out, linuxLogins(ctx, e, st)...)
		out = append(out, clamav(ctx, e, st)...)
		admins, adminsErr = linuxAdmins(e.Host)
	}
	if adminsErr != nil {
		slog.Warn("could not read the admin groups", "err", adminsErr)
	} else {
		out = append(out, diffAdmins(st, admins, e.Now)...)
	}
	return Cap(out)
}

// Cap keeps a batch under the backend's limit: the failed sign-ins with the
// most attempts first, then the rest in order.
func Cap(ev []protocol.Event) []protocol.Event {
	if len(ev) <= protocol.MaxEvents {
		return ev
	}
	sort.SliceStable(ev, func(i, j int) bool { return weight(ev[i]) > weight(ev[j]) })
	slog.Warn("too many events for one batch, keeping the largest", "events", len(ev), "kept", protocol.MaxEvents)
	return ev[:protocol.MaxEvents]
}

func weight(e protocol.Event) int {
	if e.Type == protocol.LoginFailed {
		return e.Count
	}
	return 1 << 30 // sign-ins and admin changes are never dropped for failures
}

// ── admins ──────────────────────────────────────────────────────────────────

var linuxAdminGroups = []string{"sudo", "wheel", "admin"}

// linuxAdmins: members of sudo / wheel / admin, and accounts with user id 0
// besides root (group "uid 0").
func linuxAdmins(h host.Host) ([]string, error) {
	passwd, err := h.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, l := range strings.Split(string(passwd), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && f[2] == "0" && f[0] != "root" && f[0] != "" {
			set["uid 0\t"+f[0]] = true
		}
	}
	group, err := h.ReadFile("/etc/group")
	if err != nil {
		return nil, err
	}
	for _, l := range strings.Split(string(group), "\n") {
		f := strings.Split(l, ":")
		if len(f) < 4 || !contains(linuxAdminGroups, f[0]) {
			continue
		}
		for _, u := range strings.Split(f[3], ",") {
			if u = strings.TrimSpace(u); u != "" {
				set[f[0]+"\t"+u] = true
			}
		}
	}
	return sorted(set), nil
}

// diffAdmins: who joined and who left since the last reading. The first
// reading only learns.
func diffAdmins(st *State, now []string, at time.Time) []protocol.Event {
	if !st.AdminsLearned {
		st.Admins, st.AdminsLearned = now, true
		return nil
	}
	before := map[string]bool{}
	for _, k := range st.Admins {
		before[k] = true
	}
	after := map[string]bool{}
	for _, k := range now {
		after[k] = true
	}
	stamp := at.UTC().Format(time.RFC3339)
	var out []protocol.Event
	for _, k := range now {
		if !before[k] {
			g, u, _ := strings.Cut(k, "\t")
			out = append(out, protocol.Event{Type: protocol.AdminAdded, At: stamp, User: u, Group: g})
		}
	}
	for _, k := range st.Admins {
		if !after[k] {
			g, u, _ := strings.Cut(k, "\t")
			out = append(out, protocol.Event{Type: protocol.AdminRemoved, At: stamp, User: u, Group: g})
		}
	}
	st.Admins = now
	return out
}

func sorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}
