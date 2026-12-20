package events

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// ClamAV on Linux: what clamd (scans it was asked for) and clamonacc (on
// access) found. ClamAV detects; it moves or removes a file only when
// clamonacc runs with --move or --remove, and then says so on the next line.
//
// Sources: its log files (Debian and Ubuntu: /var/log/clamav/; RHEL: the
// LogFile in clamd.d/scan.conf), followed by offset like the auth log; and
// journald, where RHEL's clamd and some clamonacc units log. A machine
// without ClamAV costs one stat per program and nothing else.

var clamBinaries = []string{"/usr/sbin/clamd", "/usr/bin/clamd", "/usr/sbin/clamonacc", "/usr/bin/clamonacc", "/usr/bin/clamdscan"}

var clamLogs = []string{"/var/log/clamav/clamav.log", "/var/log/clamav/clamd.log", "/var/log/clamav/clamonacc.log", "/var/log/clamd.scan"}

var (
	// "Sat Dec 19 10:00:00 2026 -> /home/anna/x.exe: Win.Test.EICAR_HDB-1 FOUND" (clamd, LogTime yes),
	// "/tmp/x: Win.Test.EICAR_HDB-1(44d88612fea8a8f36de82e1278abb02f:68) FOUND" (ExtendedDetectionInfo, clamonacc).
	reClamFound = regexp.MustCompile(`^(?:(\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4}) -> )?(.+?): (\S+?)(?:\([0-9a-f]{32,64}:\d+\))? FOUND\s*$`)
	// "/tmp/x: moved to '/quarantine/x'", "/tmp/x: Removed."
	reClamMoved   = regexp.MustCompile(`^(?:\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4} -> )?(.+?): moved to '`)
	reClamRemoved = regexp.MustCompile(`^(?:\w{3} \w{3} [ \d]\d \d\d:\d\d:\d\d \d{4} -> )?(.+?): Removed\.\s*$`)
)

func clamInstalled(h host.Host) bool {
	for _, b := range clamBinaries {
		if _, err := h.Stat(b); err == nil {
			return true
		}
	}
	return false
}

// clamav: detections since the last look, from every source that exists.
func clamav(ctx context.Context, e Env, st *State) []protocol.Event {
	if !clamInstalled(e.Host) {
		return nil
	}
	var lines []sshLine
	if st.Clam == nil {
		st.Clam = map[string]*FilePos{}
	}
	for _, p := range clamLogs {
		fi, err := e.Host.Stat(p)
		if err != nil || !fi.Mode().IsRegular() {
			delete(st.Clam, p)
			continue
		}
		pos := st.Clam[p]
		text, err := followFile(e.Host, p, fi.Size(), &pos)
		st.Clam[p] = pos
		if err != nil {
			slog.Warn("could not read ClamAV's log", "file", p, "err", err)
			continue
		}
		for _, l := range text {
			lines = append(lines, sshLine{at: e.Now, msg: l})
		}
	}
	j, err := fromJournal(ctx, e, []string{"clamd", "clamonacc"}, &st.ClamJournal, &st.ClamSince)
	if err != nil && !errors.Is(err, host.ErrNoTool) {
		slog.Warn("could not read ClamAV's journal", "err", err)
	}
	lines = append(lines, j...)
	return clamEvents(lines, e.Now)
}

// clamEvents: one event per file found, with what happened to it.
func clamEvents(lines []sshLine, now time.Time) []protocol.Event {
	var out []protocol.Event
	byPath := map[string]int{}
	for _, l := range lines {
		msg := strings.TrimSpace(l.msg)
		if m := reClamFound.FindStringSubmatch(msg); m != nil {
			at := l.at
			if m[1] != "" {
				if t, err := time.ParseInLocation("Mon Jan _2 15:04:05 2006", m[1], now.Location()); err == nil {
					at = t
				}
			}
			byPath[m[2]] = len(out)
			out = append(out, protocol.Event{
				Type: protocol.Malware, At: stamp(at), Product: "ClamAV", Threat: clip(m[3], 200), Path: clip(m[2], 400),
				Action: protocol.ActionDetected, Count: 1,
			})
			continue
		}
		if m := reClamMoved.FindStringSubmatch(msg); m != nil {
			if i, ok := byPath[m[1]]; ok {
				out[i].Action = protocol.ActionQuarantined
			}
		} else if m := reClamRemoved.FindStringSubmatch(msg); m != nil {
			if i, ok := byPath[m[1]]; ok {
				out[i].Action = protocol.ActionRemoved
			}
		}
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
