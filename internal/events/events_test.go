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

var t0 = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func lines(msgs ...string) []sshLine {
	out := make([]sshLine, len(msgs))
	for i, m := range msgs {
		out[i] = sshLine{at: t0.Add(time.Duration(i) * time.Second), msg: m}
	}
	return out
}

func TestSSHEvents(t *testing.T) {
	ev := sshEvents(lines(
		// one connection, three password guesses for root
		"Failed password for root from 203.0.113.9 port 50001 ssh2",
		"Failed password for root from 203.0.113.9 port 50001 ssh2",
		"Failed password for root from 203.0.113.9 port 50001 ssh2",
		"error: maximum authentication attempts exceeded for root from 203.0.113.9 port 50001 ssh2 [preauth]",
		// an unknown user with password auth on: "Invalid user" + "Failed … invalid user" = one guess, not two
		"Invalid user admin from 203.0.113.9 port 50002",
		"Failed password for invalid user admin from 203.0.113.9 port 50002 ssh2",
		// key-only server: no Failed line at all, still one attempt
		"Invalid user oracle from 198.51.100.7 port 41000",
		"Connection closed by invalid user oracle 198.51.100.7 port 41000 [preauth]",
		"Connection closed by authenticating user root 198.51.100.7 port 41001 [preauth]",
		// a scanner that never tried a name: not a sign-in attempt
		"Connection closed by 192.0.2.1 port 1234 [preauth]",
		"Accepted publickey for deploy from 192.0.2.50 port 52000 ssh2: ED25519 SHA256:abc",
		"pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)",
	))
	if len(ev) != 3 {
		t.Fatalf("events: %+v", ev)
	}
	a, b, ok := ev[0], ev[1], ev[2]
	if a.Type != protocol.LoginFailed || a.Source != "203.0.113.9" || a.Count != 4 || a.Service != "ssh" ||
		strings.Join(a.Users, ",") != "root,admin" || a.At != "2026-12-19T12:00:00Z" || a.Last != "2026-12-19T12:00:05Z" {
		t.Errorf("first source: %+v", a)
	}
	if b.Source != "198.51.100.7" || b.Count != 2 || strings.Join(b.Users, ",") != "oracle,root" {
		t.Errorf("key-only source: %+v", b)
	}
	if ok.Type != protocol.Login || ok.User != "deploy" || ok.Source != "192.0.2.50" || ok.Method != "publickey" {
		t.Errorf("login: %+v", ok)
	}
}

func TestJournal(t *testing.T) {
	ctx := context.Background()
	base := "journalctl --no-pager --quiet --output=json SYSLOG_IDENTIFIER=sshd SYSLOG_IDENTIFIER=sshd-session"
	h := &host.Fake{Commands: map[string]string{"journalctl --version": "systemd 255"}}
	st := &State{}
	e := Env{Host: h, Family: "linux", Now: t0}

	// First look: learns where now is, sends nothing.
	if ev := linuxLogins(ctx, e, st); len(ev) != 0 || st.Since != t0.Unix() {
		t.Fatalf("first look: %+v %+v", ev, st)
	}
	// No sshd entry yet: the window moves along.
	h.Commands[fmt.Sprintf("%s --since=@%d", base, t0.Unix())] = ""
	e.Now = t0.Add(time.Minute)
	linuxLogins(ctx, e, st)
	if st.Journal != "" || st.Since != e.Now.Unix()-2 {
		t.Fatalf("empty look: %+v", st)
	}
	// Entries: read, cursor kept; a cut-off last line is left for the next look.
	us := t0.Add(90 * time.Second).UnixMicro()
	h.Commands[fmt.Sprintf("%s --since=@%d", base, st.Since)] = fmt.Sprintf(
		`{"MESSAGE":"Failed password for root from 203.0.113.9 port 5 ssh2","__CURSOR":"c1","__REALTIME_TIMESTAMP":"%d"}`+"\n"+
			`{"MESSAGE":[1,2,3],"__CURSOR":"c2","__REALTIME_TIMESTAMP":"%d"}`+"\n"+
			`{"MESSAGE":"Failed password for root from 203.0.113.9 port 5 ssh2","__CURS`, us, us)
	ev := linuxLogins(ctx, e, st)
	if len(ev) != 1 || ev[0].Count != 1 || ev[0].At != "2026-12-19T12:01:30Z" || st.Journal != "c2" {
		t.Fatalf("entries: %+v %+v", ev, st)
	}
	// The journal no longer knows the cursor: start again from now.
	h.Commands[base+" --after-cursor=c2"] = ""
	h.Fail = map[string]int{base + " --after-cursor=c2": 1}
	linuxLogins(ctx, e, st)
	if st.Journal != "" || st.Since != e.Now.Unix() {
		t.Fatalf("lost cursor: %+v", st)
	}
}

func TestAuthLogFile(t *testing.T) {
	// No journalctl (the container): /var/log/auth.log, followed from its end.
	old := "Dec 19 11:00:00 srv sshd[1]: Failed password for root from 203.0.113.1 port 1 ssh2\n"
	h := &host.Fake{Files: map[string]string{"/var/log/auth.log": old}}
	st := &State{}
	e := Env{Host: h, Family: "linux", Now: t0}
	if ev := linuxLogins(context.Background(), e, st); len(ev) != 0 || st.File.Offset != int64(len(old)) {
		t.Fatalf("first look must not send history: %+v %+v", ev, st.File)
	}
	h.Files["/var/log/auth.log"] = old +
		"Dec 19 12:00:05 srv sshd[2]: Failed password for root from 203.0.113.2 port 2 ssh2\n" +
		"2026-12-19T12:00:06.123456+00:00 srv sshd-session[3]: Failed password for admin from 203.0.113.2 port 3 ssh2\n" +
		"Dec 19 12:00:07 srv CRON[4]: Failed password for nobody from 203.0.113.3 port 4\n" +
		"Dec 19 12:00:08 srv sshd[5]: Failed password for root from 203.0.113.2 por" // still being written
	ev := linuxLogins(context.Background(), e, st)
	if len(ev) != 1 || ev[0].Source != "203.0.113.2" || ev[0].Count != 2 || strings.Join(ev[0].Users, ",") != "root,admin" {
		t.Fatalf("appended lines: %+v", ev)
	}
	// Rotated: a new file under the same name is read from its start.
	h.Files["/var/log/auth.log"] = "Dec 19 12:01:00 srv sshd[6]: Accepted password for bob from 198.51.100.4 port 9 ssh2\n"
	ev = linuxLogins(context.Background(), e, st)
	if len(ev) != 1 || ev[0].Type != protocol.Login || ev[0].User != "bob" {
		t.Fatalf("after rotation: %+v", ev)
	}
}

func TestSyslogTime(t *testing.T) {
	if got := syslogTime("Dec 31 23:59:00", time.Date(2027, 1, 1, 0, 0, 30, 0, time.UTC)); got.Year() != 2026 {
		t.Errorf("new year's eve line read in January: %v", got)
	}
	if got := syslogTime("2026-12-19T12:00:06.5+01:00", t0); !got.Equal(time.Date(2026, 12, 19, 11, 0, 6, 5e8, time.UTC)) {
		t.Errorf("RFC 3339: %v", got)
	}
}

func TestLinuxAdmins(t *testing.T) {
	h := &host.Fake{Files: map[string]string{
		"/etc/passwd": "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
		"/etc/group":  "sudo:x:27:alice\nwheel:x:10:\ndocker:x:999:alice,bob\n",
	}}
	st := &State{}
	e := Env{Host: h, Family: "linux", Now: t0}
	if ev := Collect(context.Background(), e, st); len(ev) != 0 || !st.AdminsLearned || strings.Join(st.Admins, ",") != "sudo\talice" {
		t.Fatalf("first look learns: %+v %+v", ev, st)
	}
	h.Files["/etc/group"] = "sudo:x:27:bob\nwheel:x:10:eve\n"
	h.Files["/etc/passwd"] += "toor:x:0:0::/root:/bin/sh\n"
	ev := Collect(context.Background(), e, st)
	var got []string
	for _, x := range ev {
		got = append(got, x.Type+" "+x.Group+" "+x.User)
	}
	want := "admin-added sudo bob,admin-added uid 0 toor,admin-added wheel eve,admin-removed sudo alice"
	if strings.Join(got, ",") != want {
		t.Fatalf("changes:\n got %s\nwant %s", strings.Join(got, ","), want)
	}
	// Unreadable: nothing learned, nothing sent.
	st2 := &State{}
	Collect(context.Background(), Env{Host: &host.Fake{}, Family: "linux", Now: t0}, st2)
	if st2.AdminsLearned {
		t.Fatal("learned from nothing")
	}
}

func TestWindows(t *testing.T) {
	ctx := context.Background()
	adm := `{"source":"Get-LocalGroupMember","members":[{"name":"SRV\\Administrator","sid":"S-1-5-21-1-500","kind":"User"}]}`
	h := (&host.Fake{}).PS(WindowsScript(0, -1), `{"newest":1200,"more":false,"failed":[],"logins":[],"admins":`+adm+`}`)
	st := &State{}
	e := Env{Host: h, Family: "windows", Now: t0}
	if ev := Collect(ctx, e, st); len(ev) != 0 || st.WinRecord != 1200 || strings.Join(st.Admins, ",") != `Administrators	SRV\Administrator` {
		t.Fatalf("first look: %+v %+v", ev, st)
	}
	adm2 := `{"source":"Get-LocalGroupMember","members":[{"name":"SRV\\Administrator","sid":"S-1-5-21-1-500","kind":"User"},{"name":"SRV\\helpdesk","sid":"S-1-5-21-1-1004","kind":"User"}]}`
	h.PS(WindowsScript(1200, -1), `{"newest":1350,"more":false,`+
		`"failed":{"source":"203.0.113.9","logonType":"3","n":42,"first":"2026-12-19T11:59:00.0000000Z","last":"2026-12-19T12:00:00.0000000Z","users":["administrator","admin"]},`+
		`"logins":[{"at":"2026-12-19T12:00:30.0000000Z","user":"SRV\\helpdesk","source":"203.0.113.9"}],"admins":`+adm2+`}`)
	ev := Collect(ctx, e, st)
	if len(ev) != 3 || st.WinRecord != 1350 {
		t.Fatalf("events: %+v", ev)
	}
	if f := ev[0]; f.Type != protocol.LoginFailed || f.Service != "network" || f.Count != 42 || f.Source != "203.0.113.9" || strings.Join(f.Users, ",") != "administrator,admin" {
		t.Errorf("failed: %+v", f)
	}
	if l := ev[1]; l.Type != protocol.Login || l.Service != "rdp" || l.User != `SRV\helpdesk` {
		t.Errorf("login: %+v", l)
	}
	if a := ev[2]; a.Type != protocol.AdminAdded || a.Group != "Administrators" || a.User != `SRV\helpdesk` {
		t.Errorf("admin: %+v", a)
	}
	// The admin part failed: sign-ins still come, the admin baseline stays.
	h.PS(WindowsScript(1350, -1), `{"newest":1360,"more":false,"failed":null,"logins":null,"admins":{"__error":"Access denied"}}`)
	if ev := Collect(ctx, e, st); len(ev) != 0 || len(st.Admins) != 2 || st.WinRecord != 1360 {
		t.Fatalf("admins unreadable: %+v %+v", ev, st)
	}
}

// PowerShell keywords can't name a function ("data" opens a data section):
// the script must not define one. powershell.exe catches it in CI; this
// catches it everywhere.
func TestWindowsScriptFunctionNames(t *testing.T) {
	keywords := map[string]bool{"begin": true, "break": true, "catch": true, "class": true, "continue": true, "data": true, "define": true,
		"do": true, "dynamicparam": true, "else": true, "elseif": true, "end": true, "enum": true, "exit": true, "filter": true, "finally": true,
		"for": true, "foreach": true, "from": true, "function": true, "hidden": true, "if": true, "in": true, "param": true, "process": true,
		"return": true, "static": true, "switch": true, "throw": true, "trap": true, "try": true, "until": true, "using": true, "var": true, "while": true}
	for _, l := range strings.Split(WindowsScript(1, 1), "\n") {
		f := strings.Fields(l)
		if len(f) > 1 && f[0] == "function" {
			name := strings.ToLower(strings.SplitN(f[1], "(", 2)[0])
			if keywords[name] {
				t.Errorf("function %q is a PowerShell keyword", name)
			}
		}
	}
}

func TestWindowsScriptIsASCII(t *testing.T) {
	for i, r := range WindowsScript(42, 7) {
		if r > 127 {
			t.Fatalf("non-ASCII %q at %d", r, i)
		}
	}
}

func TestCap(t *testing.T) {
	var ev []protocol.Event
	for i := 0; i < protocol.MaxEvents+20; i++ {
		ev = append(ev, protocol.Event{Type: protocol.LoginFailed, Count: i + 1})
	}
	ev = append(ev, protocol.Event{Type: protocol.AdminAdded, User: "eve", Group: "sudo"})
	got := Cap(ev)
	if len(got) != protocol.MaxEvents || got[0].Type != protocol.AdminAdded || got[len(got)-1].Count != 22 {
		t.Fatalf("cap: %d, first %+v, last %+v", len(got), got[0], got[len(got)-1])
	}
}
