package fixes

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

var ctx = context.Background()

// The backend's FIX_ACTIONS has exactly these (vigrix-backend tests/unit/fixes.test.ts): change both together.
func TestActionIDs(t *testing.T) {
	ids := IDs("linux")
	sort.Strings(ids)
	if want := []string{"fw-on", "ssh-keys-only", "upd-security"}; !reflect.DeepEqual(ids, want) {
		t.Fatalf("IDs = %v, want %v", ids, want)
	}
	if len(IDs("windows")) != 0 || len(IDs("macos")) != 0 || IDs("windows") == nil {
		t.Fatal("no actions (and an empty list, never nil) on Windows and macOS yet")
	}
	if !CanUndo("ssh-keys-only") || !CanUndo("fw-on") || CanUndo("upd-security") {
		t.Fatal("updates are the one fix without an undo")
	}
	if Get("rm-rf") != nil {
		t.Fatal("unknown ids are nothing")
	}
}

func env(f *host.Fake, w *host.FakeWriter) *Env {
	return &Env{Host: f, W: w, OS: inventory.OSRelease{ID: "ubuntu", IDLike: "debian"}, Now: time.Now(), Log: &Log{}}
}

func persistCount(n *int) func() { return func() { *n++ } }

// ── ssh-keys-only ───────────────────────────────────────────────────────────

const sshBefore = "port 22\npasswordauthentication yes\nkbdinteractiveauthentication no\nusepam yes\npermitrootlogin yes\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"
const sshAfter = "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\npermitrootlogin prohibit-password\nauthorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\n"

func sshMachine() (*host.Fake, *host.FakeWriter) {
	f := &host.Fake{
		Files: map[string]string{
			sshMain:                            "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nPermitRootLogin yes\n",
			"/etc/passwd":                      "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n",
			"/etc/group":                       "root:x:0:\nsudo:x:27:alice\nusers:x:100:bob\n",
			"/home/alice/.ssh/authorized_keys": "ssh-ed25519 AAAAC3Nza alice@laptop\n",
		},
		Commands: map[string]string{"systemctl --version": "systemd 255", "sshd -T": sshBefore, "sshd -t": "", "systemctl reload ssh": ""},
	}
	w := &host.FakeWriter{F: f, Effects: map[string]host.Effect{
		"systemctl reload ssh": {Commands: map[string]string{"sshd -T": sshAfter}},
	}}
	return f, w
}

func TestSSHKeysOnly(t *testing.T) {
	f, w := sshMachine()
	e, b, n := env(f, w), &Backup{}, 0
	out := Run(ctx, sshKeysOnly{}, e, b, persistCount(&n))
	if out.Status != protocol.FixApplied || !out.Changed {
		t.Fatalf("outcome %+v; log %v", out, e.Log.Lines)
	}
	if want := []string{"write " + sshDropIn, "sshd -t", "systemctl reload ssh"}; !reflect.DeepEqual(w.Ran, want) {
		t.Fatalf("ran %v, want %v", w.Ran, want)
	}
	if f.Files[sshDropIn] != sshConf || !b.Files[sshDropIn].Absent || n == 0 {
		t.Fatalf("drop-in %q, backup %+v, persisted %d times", f.Files[sshDropIn], b, n)
	}
	if !strings.Contains(strings.Join(e.Log.Lines, "\n"), "SSH keys found for: alice") {
		t.Fatalf("log %v", e.Log.Lines)
	}

	// Undo: the drop-in goes, SSH reloads.
	w.Ran = nil
	if err := Undo(ctx, sshKeysOnly{}, e, b); err != nil {
		t.Fatal(err)
	}
	if _, there := f.Files[sshDropIn]; there || !reflect.DeepEqual(w.Ran, []string{"remove " + sshDropIn, "sshd -t", "systemctl reload ssh"}) {
		t.Fatalf("after undo: ran %v", w.Ran)
	}
}

func TestSSHKeysOnlyRefuses(t *testing.T) {
	cases := map[string]func(f *host.Fake){
		"no admin has a key": func(f *host.Fake) { delete(f.Files, "/home/alice/.ssh/authorized_keys") },
		"an empty key file":  func(f *host.Fake) { f.Files["/home/alice/.ssh/authorized_keys"] = "" },
		"a non-admin's key does not count": func(f *host.Fake) {
			delete(f.Files, "/home/alice/.ssh/authorized_keys")
			f.Files["/home/bob/.ssh/authorized_keys"] = "ssh-ed25519 AAAA bob"
		},
		"no Include": func(f *host.Fake) { f.Files[sshMain] = "PasswordAuthentication yes\n" },
		"set before the Include": func(f *host.Fake) {
			f.Files[sshMain] = "PasswordAuthentication yes\nInclude /etc/ssh/sshd_config.d/*.conf\n"
		},
		"Include only inside Match":  func(f *host.Fake) { f.Files[sshMain] = "Match User x\nInclude /etc/ssh/sshd_config.d/*.conf\n" },
		"someone else's drop-in":     func(f *host.Fake) { f.Files[sshDropIn] = "PasswordAuthentication yes\n" },
		"no systemd":                 func(f *host.Fake) { delete(f.Commands, "systemctl --version") },
		"the config is broken first": func(f *host.Fake) { f.Fail = map[string]int{"sshd -t": 255} },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			f, w := sshMachine()
			breakIt(f)
			out := Run(ctx, sshKeysOnly{}, env(f, w), &Backup{}, func() {})
			if out.Status != protocol.FixFailed || out.Changed || len(w.Ran) != 0 {
				t.Fatalf("outcome %+v, ran %v: must refuse and change nothing", out, w.Ran)
			}
			if !strings.HasPrefix(out.Detail, "Nothing was changed: ") {
				t.Fatalf("detail %q", out.Detail)
			}
		})
	}
	// A key for root counts (PermitRootLogin prohibit-password keeps it working).
	f, w := sshMachine()
	delete(f.Files, "/home/alice/.ssh/authorized_keys")
	f.Files["/root/.ssh/authorized_keys"] = "ssh-ed25519 AAAA root"
	if out := Run(ctx, sshKeysOnly{}, env(f, w), &Backup{}, func() {}); out.Status != protocol.FixApplied {
		t.Fatalf("root's key: %+v", out)
	}
	// A relative Include works too.
	f, w = sshMachine()
	f.Files[sshMain] = "Include sshd_config.d/*.conf\n"
	if out := Run(ctx, sshKeysOnly{}, env(f, w), &Backup{}, func() {}); out.Status != protocol.FixApplied {
		t.Fatalf("relative include: %+v", out)
	}
}

// The check still fails after the change (another file wins): undone.
func TestSSHKeysOnlyRollsBack(t *testing.T) {
	f, w := sshMachine()
	w.Effects = nil // sshd -T keeps saying passwords are on
	e := env(f, w)
	out := Run(ctx, sshKeysOnly{}, e, &Backup{}, func() {})
	if out.Status != protocol.FixRolledBack || out.Changed {
		t.Fatalf("outcome %+v; log %v", out, e.Log.Lines)
	}
	if _, there := f.Files[sshDropIn]; there {
		t.Fatal("the drop-in must be gone after the rollback")
	}
	if !strings.Contains(out.Detail, "The check did not pass afterwards") || !strings.Contains(out.Detail, "undone") {
		t.Fatalf("detail %q", out.Detail)
	}
}

// sshd -t fails on the new file: undone, and SSH is never reloaded with it.
func TestSSHKeysOnlyBadConfig(t *testing.T) {
	f, w := sshMachine()
	wr := &failAfterWrite{FakeWriter: w}
	e := env(f, w)
	e.W = wr
	out := Run(ctx, sshKeysOnly{}, e, &Backup{}, func() {})
	if out.Status != protocol.FixRolledBack {
		t.Fatalf("outcome %+v; log %v", out, e.Log.Lines)
	}
	want := []string{"write " + sshDropIn, "sshd -t", "remove " + sshDropIn, "sshd -t", "systemctl reload ssh"}
	if !reflect.DeepEqual(w.Ran, want) {
		t.Fatalf("ran %v, want %v (the only reload is after the file is gone)", w.Ran, want)
	}
}

// failAfterWrite: sshd -t fails while the drop-in is there.
type failAfterWrite struct{ *host.FakeWriter }

func (w *failAfterWrite) Change(ctx context.Context, d time.Duration, name string, args ...string) ([]byte, error) {
	if _, there := w.F.Files[sshDropIn]; there && name == "sshd" {
		w.Ran = append(w.Ran, "sshd -t")
		return nil, &host.ExitError{Code: 255, Stderr: "Bad configuration option"}
	}
	return w.FakeWriter.Change(ctx, d, name, args...)
}

// ── fw-on ───────────────────────────────────────────────────────────────────

func fwMachine() (*host.Fake, *host.FakeWriter) {
	f := &host.Fake{
		Files: map[string]string{ufwDefaults: "IPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n"},
		Commands: map[string]string{
			"ufw status": "Status: inactive\n", "sshd -T": "port 22\nport 2222\n",
			"ufw allow 22/tcp": "Rules updated\n", "ufw allow 443/tcp": "Rules updated\n", "ufw allow 2222/tcp": "Rules updated\n",
			"ufw --force enable":  "Firewall is active and enabled on system startup\n",
			"ufw --force disable": "Firewall stopped\n", "ufw delete allow 22/tcp": "", "ufw delete allow 443/tcp": "", "ufw delete allow 2222/tcp": "",
			"ufw default deny incoming": "",
		},
	}
	w := &host.FakeWriter{F: f, Effects: map[string]host.Effect{
		"ufw --force enable":  {Commands: map[string]string{"ufw status": "Status: active\n"}},
		"ufw --force disable": {Commands: map[string]string{"ufw status": "Status: inactive\n"}},
	}}
	return f, w
}

func fwEnv(f *host.Fake, w *host.FakeWriter) *Env {
	e := env(f, w)
	e.Listening = []protocol.ListeningPort{
		{Port: 443, Proto: "tcp", Address: "0.0.0.0", Public: true},
		{Port: 5432, Proto: "tcp", Address: "127.0.0.1"}, // local only: not opened
		{Port: 443, Proto: "tcp", Address: "::", Public: true},
	}
	return e
}

func TestFirewallOn(t *testing.T) {
	f, w := fwMachine()
	e, b := fwEnv(f, w), &Backup{}
	out := Run(ctx, firewallOn{}, e, b, func() {})
	if out.Status != protocol.FixApplied {
		t.Fatalf("outcome %+v; log %v", out, e.Log.Lines)
	}
	// Ubuntu already drops by default: no "ufw default".
	if want := []string{"ufw allow 22/tcp", "ufw allow 443/tcp", "ufw allow 2222/tcp", "ufw --force enable"}; !reflect.DeepEqual(w.Ran, want) {
		t.Fatalf("ran %v, want %v", w.Ran, want)
	}
	if !reflect.DeepEqual(b.Added, []string{"22/tcp", "443/tcp", "2222/tcp"}) || !b.Done["enabled"] {
		t.Fatalf("backup %+v", b)
	}
	w.Ran = nil
	if err := Undo(ctx, firewallOn{}, e, b); err != nil {
		t.Fatal(err)
	}
	want := []string{"ufw --force disable", "ufw delete allow 2222/tcp", "ufw delete allow 443/tcp", "ufw delete allow 22/tcp", "write " + ufwDefaults}
	if !reflect.DeepEqual(w.Ran, want) {
		t.Fatalf("undo ran %v, want %v", w.Ran, want)
	}
}

func TestFirewallOnKeepsExistingRulesAndSetsTheDefault(t *testing.T) {
	f, w := fwMachine()
	f.Commands["ufw allow 22/tcp"] = "Skipping adding existing rule\n"
	f.Files[ufwDefaults] = "DEFAULT_INPUT_POLICY=\"ACCEPT\"\n"
	e, b := fwEnv(f, w), &Backup{}
	if out := Run(ctx, firewallOn{}, e, b, func() {}); out.Status != protocol.FixApplied {
		t.Fatalf("outcome %+v", out)
	}
	if !reflect.DeepEqual(b.Added, []string{"443/tcp", "2222/tcp"}) {
		t.Fatalf("a rule that was there before is not ours to delete: %v", b.Added)
	}
	if !strings.Contains(strings.Join(w.Ran, "|"), "ufw default deny incoming") {
		t.Fatalf("an ACCEPT default must become deny: %v", w.Ran)
	}
}

func TestFirewallOnRefuses(t *testing.T) {
	cases := map[string]func(f *host.Fake){
		"no ufw":     func(f *host.Fake) { delete(f.Commands, "ufw status") },
		"already on": func(f *host.Fake) { f.Commands["ufw status"] = "Status: active\n" },
		"firewalld":  func(f *host.Fake) { f.Commands["firewall-cmd --state"] = "running\n" },
		"nftables in charge": func(f *host.Fake) {
			f.Commands["nft list ruleset"] = "table inet filter {\n chain input {\n  type filter hook input priority filter; policy drop;\n }\n}\n"
		},
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			f, w := fwMachine()
			breakIt(f)
			if out := Run(ctx, firewallOn{}, fwEnv(f, w), &Backup{}, func() {}); out.Status != protocol.FixFailed || len(w.Ran) != 0 {
				t.Fatalf("outcome %+v, ran %v", out, w.Ran)
			}
		})
	}
}

// ufw enable fails halfway: the rules it added are deleted again.
func TestFirewallOnUndoesHalfway(t *testing.T) {
	f, w := fwMachine()
	f.Fail = map[string]int{"ufw --force enable": 1}
	e, b := fwEnv(f, w), &Backup{}
	out := Run(ctx, firewallOn{}, e, b, func() {})
	if out.Status != protocol.FixRolledBack {
		t.Fatalf("outcome %+v; log %v", out, e.Log.Lines)
	}
	ran := strings.Join(w.Ran, "|")
	for _, want := range []string{"ufw delete allow 22/tcp", "ufw delete allow 443/tcp", "ufw --force disable"} {
		if !strings.Contains(ran, want) {
			t.Fatalf("undo must run %q: %v", want, w.Ran)
		}
	}
}

// ── upd-security ────────────────────────────────────────────────────────────

const aptPending = "Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n"

func updMachine() (*host.Fake, *host.FakeWriter) {
	f := &host.Fake{
		Files:    map[string]string{"/usr/bin/unattended-upgrade": "#!/usr/bin/python3\n"},
		Commands: map[string]string{"apt-get -s -o Debug::NoLocking=1 dist-upgrade": aptPending, "apt-get update -q": "", "unattended-upgrade": ""},
		Disks:    map[string]host.Space{"/var": {Total: 40 << 30, Avail: 10 << 30}},
	}
	w := &host.FakeWriter{F: f, Effects: map[string]host.Effect{
		"unattended-upgrade": {Commands: map[string]string{"apt-get -s -o Debug::NoLocking=1 dist-upgrade": ""}},
	}}
	return f, w
}

func TestSecurityUpdates(t *testing.T) {
	f, w := updMachine()
	e := env(f, w)
	out := Run(ctx, securityUpdates{}, e, &Backup{}, func() {})
	if out.Status != protocol.FixApplied || !out.Changed || out.Detail != "Applied, and the check passes on the device." {
		t.Fatalf("outcome %+v; log %v", out, e.Log.Lines)
	}
	if !reflect.DeepEqual(w.Ran, []string{"apt-get update -q", "unattended-upgrade"}) {
		t.Fatalf("ran %v", w.Ran)
	}
	// Waiting for a restart counts as done, and says so — the agent never restarts.
	f, w = updMachine()
	w.Effects["unattended-upgrade"] = host.Effect{Commands: map[string]string{"apt-get -s -o Debug::NoLocking=1 dist-upgrade": ""}, Files: map[string]string{"/run/reboot-required": "*** System restart required ***"}}
	out = Run(ctx, securityUpdates{}, env(f, w), &Backup{}, func() {})
	if out.Status != protocol.FixApplied || !strings.Contains(out.Detail, "A restart is needed") {
		t.Fatalf("outcome %+v", out)
	}
	// dnf on the Red Hat family.
	f, w = updMachine()
	f.Commands = map[string]string{"dnf -y upgrade --security": "", "dnf -q -C updateinfo list --security": ""}
	e = env(f, w)
	e.OS = inventory.OSRelease{ID: "rocky", IDLike: "rhel centos fedora"}
	if out := Run(ctx, securityUpdates{}, e, &Backup{}, func() {}); out.Status != protocol.FixApplied || !reflect.DeepEqual(w.Ran, []string{"dnf -y upgrade --security"}) {
		t.Fatalf("dnf: %+v, ran %v", out, w.Ran)
	}
}

func TestSecurityUpdatesRefusesAndFails(t *testing.T) {
	cases := map[string]func(f *host.Fake, e *Env){
		"no unattended-upgrades": func(f *host.Fake, _ *Env) { delete(f.Files, "/usr/bin/unattended-upgrade") },
		"under 1 GB free":        func(f *host.Fake, _ *Env) { f.Disks["/var"] = host.Space{Total: 40 << 30, Avail: 300 << 20} },
		"unknown system":         func(_ *host.Fake, e *Env) { e.OS = inventory.OSRelease{ID: "alpine"} },
	}
	for name, breakIt := range cases {
		t.Run(name, func(t *testing.T) {
			f, w := updMachine()
			e := env(f, w)
			breakIt(f, e)
			if out := Run(ctx, securityUpdates{}, e, &Backup{}, func() {}); out.Status != protocol.FixFailed || out.Changed || len(w.Ran) != 0 {
				t.Fatalf("outcome %+v, ran %v", out, w.Ran)
			}
		})
	}
	// Installing fails halfway: not applied — and it says some of it may be done (no undo).
	f, w := updMachine()
	f.Fail = map[string]int{"unattended-upgrade": 1}
	out := Run(ctx, securityUpdates{}, env(f, w), &Backup{}, func() {})
	if out.Status != protocol.FixFailed || !strings.Contains(out.Detail, "can't be undone") {
		t.Fatalf("outcome %+v", out)
	}
}

// ── the backup and the log ──────────────────────────────────────────────────

func TestBackupKeepsTheFirstCopy(t *testing.T) {
	f := &host.Fake{Files: map[string]string{"/etc/x": "before"}}
	b := &Backup{}
	if err := b.Save(f, "/etc/x"); err != nil {
		t.Fatal(err)
	}
	f.Files["/etc/x"] = "changed"
	b.Save(f, "/etc/x")
	if string(b.Files["/etc/x"].Data) != "before" {
		t.Fatal("a second Save must not replace the original")
	}
}

func TestLogIsCapped(t *testing.T) {
	l := &Log{}
	for i := 0; i < 80; i++ {
		l.Add("step %d %s", i, strings.Repeat("x", 400))
	}
	if len(l.Lines) != maxLines || l.Lines[maxLines-1] != "… (more steps not shown)" || len([]rune(l.Lines[0])) > maxLine {
		t.Fatalf("%d lines, last %q", len(l.Lines), l.Lines[len(l.Lines)-1])
	}
}
