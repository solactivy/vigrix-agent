package events

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path"
	"regexp"
	"strconv"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// On a Mac, sign-ins are in the unified log: sshd (Remote Login) and
// screensharingd (Screen Sharing, Remote Management). One `log show` per
// look, from where the last one stopped; --info because sshd logs sign-ins
// at the info level.
const macPredicate = `process == "sshd" OR process == "sshd-session" OR process == "screensharingd"`

const (
	// The window is read again a little (entries reach the log late); entries
	// up to the last one read are skipped.
	macOverlap = 5 * time.Second
	// After a long sleep, look back no further than this: log show over days is slow.
	macMaxWindow = 24 * time.Hour
	macStamp     = "2006-01-02 15:04:05.999999-0700"
)

// "Authentication: FAILED :: User Name: anna :: Viewer Address: 192.0.2.4 :: Type: DH"
var reScreen = regexp.MustCompile(`Authentication: (FAILED|SUCCEEDED) :: User Name: (.*?) :: Viewer Address: (\S+) :: Type: (.+?)\s*$`)

// macLogins: the sign-ins since the last look. The first look only learns
// where now is.
func macLogins(ctx context.Context, e Env, st *State) []protocol.Event {
	if st.Since == 0 {
		st.Since = e.Now.Unix()
		return nil
	}
	from := time.Unix(st.Since, 0)
	if e.Now.Sub(from) > macMaxWindow {
		from = e.Now.Add(-macMaxWindow)
	}
	out, err := e.Host.Run(ctx, "log", "show", "--style", "ndjson", "--info",
		"--start", "@"+strconv.FormatInt(from.Unix(), 10), "--predicate", macPredicate)
	if err != nil {
		slog.Warn("could not read the sign-ins from the unified log", "err", err)
		return nil
	}
	var last time.Time
	if st.MacLog != "" {
		last, _ = time.Parse(time.RFC3339Nano, st.MacLog)
	}
	var ssh []sshLine
	var screen []screenLine
	newest := last
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var j struct {
			Time    string `json:"timestamp"`
			Message string `json:"eventMessage"`
			Process string `json:"processImagePath"`
		}
		if json.Unmarshal(sc.Bytes(), &j) != nil || j.Time == "" {
			continue // the summary line, or output cut short by the size cap
		}
		at, err := time.Parse(macStamp, j.Time)
		if err != nil || !at.After(last) {
			continue
		}
		if at.After(newest) {
			newest = at
		}
		if path.Base(j.Process) == "screensharingd" {
			if m := reScreen.FindStringSubmatch(j.Message); m != nil {
				screen = append(screen, screenLine{at: at, ok: m[1] == "SUCCEEDED", user: m[2], source: m[3], method: m[4]})
			}
			continue
		}
		ssh = append(ssh, sshLine{at: at, msg: j.Message})
	}
	if !newest.IsZero() {
		st.MacLog = newest.UTC().Format(time.RFC3339Nano)
	}
	st.Since = e.Now.Add(-macOverlap).Unix()
	return append(sshEvents(ssh), screenEvents(screen)...)
}

type screenLine struct {
	at                   time.Time
	ok                   bool
	user, source, method string
}

// screenEvents: failed Screen Sharing sign-ins summed per address (each
// FAILED line one guess), and each successful one.
func screenEvents(lines []screenLine) []protocol.Event {
	bySource := map[string]*protocol.Event{}
	var order []string
	var logins []protocol.Event
	for _, l := range lines {
		user := l.user
		if user == "N/A" || user == "(null)" {
			user = "" // VNC password only: no account name
		}
		if l.ok {
			logins = append(logins, protocol.Event{Type: protocol.Login, At: stamp(l.at), Service: "screenshare", User: user, Source: l.source, Method: l.method})
			continue
		}
		ev := bySource[l.source]
		if ev == nil {
			ev = &protocol.Event{Type: protocol.LoginFailed, At: stamp(l.at), Service: "screenshare", Source: l.source}
			bySource[l.source] = ev
			order = append(order, l.source)
		}
		ev.Count++
		ev.Last = stamp(l.at)
		if user != "" && len(ev.Users) < 10 && !contains(ev.Users, user) {
			ev.Users = append(ev.Users, user)
		}
	}
	out := make([]protocol.Event, 0, len(order)+len(logins))
	for _, s := range order {
		out = append(out, *bySource[s])
	}
	return append(out, logins...)
}

// macAdmins: the admin group ("admin\tuser") and other user id 0 accounts
// ("uid 0\tuser"), as on Linux.
func macAdmins(ctx context.Context, h host.Host) ([]string, error) {
	admins, uid0, err := inventory.MacAdmins(ctx, h)
	if err != nil {
		return nil, err
	}
	set := map[string]bool{}
	for _, u := range admins {
		set["admin\t"+u] = true
	}
	for _, u := range uid0 {
		set["uid 0\t"+u] = true
	}
	return sorted(set), nil
}
