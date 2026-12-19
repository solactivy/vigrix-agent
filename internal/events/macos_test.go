package events

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// ndjson writes log show's lines: one entry per (time, process, message),
// then the summary line it always ends with.
func ndjson(entries ...[3]string) string {
	var b strings.Builder
	for _, e := range entries {
		fmt.Fprintf(&b, `{"timezoneName":"","messageType":"Info","eventType":"logEvent","processImagePath":%q,"timestamp":%q,"eventMessage":%q,"processID":321}`+"\n", e[1], e[0], e[2])
	}
	b.WriteString(`{"count":` + fmt.Sprint(len(entries)) + `,"finished":1}` + "\n")
	return b.String()
}

var ctx = context.Background()

func logCmd(from time.Time) string {
	return fmt.Sprintf("log show --style ndjson --info --start @%d --predicate %s", from.Unix(), macPredicate)
}

const (
	sshd   = "/usr/sbin/sshd"
	screen = "/System/Library/CoreServices/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd"
)

func TestMacLogins(t *testing.T) {
	st := &State{}
	h := &host.Fake{Commands: map[string]string{}}
	// The first look only learns where now is.
	if ev := macLogins(ctx, Env{Host: h, Family: "macos", Now: t0}, st); ev != nil || st.Since != t0.Unix() {
		t.Fatalf("first look: %v, since %d", ev, st.Since)
	}

	now := t0.Add(time.Minute)
	h.Commands[logCmd(t0)] = ndjson(
		[3]string{"2026-12-19 12:00:10.000001+0000", sshd, "Failed password for anna from 203.0.113.9 port 50001 ssh2"},
		[3]string{"2026-12-19 12:00:11.000000+0000", "/usr/libexec/sshd-session", "Failed password for invalid user admin from 203.0.113.9 port 50001 ssh2"},
		[3]string{"2026-12-19 12:00:20.000000+0000", screen, "Authentication: FAILED :: User Name: anna :: Viewer Address: 198.51.100.7 :: Type: DH"},
		[3]string{"2026-12-19 12:00:21.000000+0000", screen, "Authentication: FAILED :: User Name: N/A :: Viewer Address: 198.51.100.7 :: Type: VNC DES"},
		[3]string{"2026-12-19 12:00:30.500000+0000", screen, "Authentication: SUCCEEDED :: User Name: anna :: Viewer Address: 192.168.1.30 :: Type: DH"},
		[3]string{"2026-12-19 12:00:40.000000+0000", sshd, "Accepted publickey for anna from 192.168.1.31 port 52000 ssh2: ED25519 SHA256:abc"},
		[3]string{"2026-12-19 12:00:41.000000+0000", screen, "ScreenSharing: some other line"},
	) + `{"timestamp":"2026-12-19 12:00:4` // cut short by the output cap
	ev := macLogins(ctx, Env{Host: h, Family: "macos", Now: now}, st)
	var got []string
	for _, e := range ev {
		got = append(got, fmt.Sprintf("%s %s %s n=%d users=%s user=%s method=%s at=%s", e.Type, e.Service, e.Source, e.Count, strings.Join(e.Users, ","), e.User, e.Method, e.At))
	}
	want := []string{
		"login-failed ssh 203.0.113.9 n=2 users=anna,admin user= method= at=2026-12-19T12:00:10Z",
		"login ssh 192.168.1.31 n=0 users= user=anna method=publickey at=2026-12-19T12:00:40Z",
		"login-failed screenshare 198.51.100.7 n=2 users=anna user= method= at=2026-12-19T12:00:20Z",
		"login screenshare 192.168.1.30 n=0 users= user=anna method=DH at=2026-12-19T12:00:30Z",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if st.MacLog != "2026-12-19T12:00:41Z" || st.Since != now.Add(-macOverlap).Unix() {
		t.Errorf("state: %q %d", st.MacLog, st.Since)
	}

	// The next look reads the overlap again: what was already read is skipped.
	later := now.Add(time.Minute)
	h.Commands[logCmd(now.Add(-macOverlap))] = ndjson(
		[3]string{"2026-12-19 12:00:40.000000+0000", sshd, "Accepted publickey for anna from 192.168.1.31 port 52000 ssh2: ED25519 SHA256:abc"},
		[3]string{"2026-12-19 12:01:30.000000+0000", sshd, "Failed password for root from 203.0.113.9 port 50002 ssh2"},
	)
	ev = macLogins(ctx, Env{Host: h, Family: "macos", Now: later}, st)
	if len(ev) != 1 || ev[0].Type != protocol.LoginFailed || ev[0].Count != 1 || ev[0].Users[0] != "root" {
		t.Errorf("second look: %+v", ev)
	}

	// Nothing new: the window still moves on, the last entry stays.
	h.Commands[logCmd(later.Add(-macOverlap))] = ndjson()
	if ev := macLogins(ctx, Env{Host: h, Family: "macos", Now: later.Add(time.Minute)}, st); len(ev) != 0 || st.MacLog != "2026-12-19T12:01:30Z" {
		t.Errorf("quiet look: %v %q", ev, st.MacLog)
	}
}

func TestMacLoginsAfterASleep(t *testing.T) {
	// A week asleep: look back one day, not seven.
	st := &State{Since: t0.Add(-7 * 24 * time.Hour).Unix()}
	h := &host.Fake{Commands: map[string]string{logCmd(t0.Add(-macMaxWindow)): ndjson()}}
	macLogins(ctx, Env{Host: h, Family: "macos", Now: t0}, st)
	if st.Since != t0.Add(-macOverlap).Unix() {
		t.Errorf("since: %d", st.Since)
	}
	// log show failing: no events, and the window does not move.
	st = &State{Since: t0.Unix()}
	if ev := macLogins(ctx, Env{Host: &host.Fake{}, Family: "macos", Now: t0.Add(time.Minute)}, st); ev != nil || st.Since != t0.Unix() {
		t.Errorf("log show failing: %v %d", ev, st.Since)
	}
}

func TestMacCollectAdmins(t *testing.T) {
	h := &host.Fake{Commands: map[string]string{
		"dscl . -read /Groups/admin GroupMembership": "GroupMembership: root anna\n",
		"dscl . -list /Users UniqueID":               "anna 501\nroot 0\n",
	}}
	st := &State{}
	if ev := Collect(ctx, Env{Host: h, Family: "macos", Now: t0}, st); len(ev) != 0 || !st.AdminsLearned {
		t.Fatalf("first look learns: %v", ev)
	}
	h.Commands["dscl . -read /Groups/admin GroupMembership"] = "GroupMembership: root anna mallory\n"
	h.Commands["dscl . -list /Users UniqueID"] = "anna 501\nroot 0\ntoor 0\n"
	h.Commands[logCmd(t0)] = ndjson()
	ev := Collect(ctx, Env{Host: h, Family: "macos", Now: t0.Add(time.Minute)}, st)
	var got []string
	for _, e := range ev {
		got = append(got, e.Type+" "+e.Group+" "+e.User)
	}
	if strings.Join(got, ",") != "admin-added admin mallory,admin-added uid 0 toor" {
		t.Errorf("admin changes: %v", got)
	}
}
