package checks

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

var now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func env(h *host.Fake) *Env {
	return &Env{Host: h, Kind: "server", Processes: map[string]bool{}, Now: now}
}

func expect(t *testing.T, name string, r protocol.CheckResult, status, detailPart string) {
	t.Helper()
	if r.Status != status || !strings.Contains(r.Detail, detailPart) {
		t.Errorf("%s: got %s %q, want %s containing %q", name, r.Status, r.Detail, status, detailPart)
	}
}

var ctx = context.Background()

func TestFirewall(t *testing.T) {
	expect(t, "ufw active", Firewall(ctx, env(&host.Fake{Commands: map[string]string{"ufw status": "Status: active\n"}})), protocol.Pass, "ufw")
	expect(t, "firewalld", Firewall(ctx, env(&host.Fake{Commands: map[string]string{"firewall-cmd --state": "running\n"}})), protocol.Pass, "firewalld")
	nft := "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t}\n}\n"
	expect(t, "nft drop", Firewall(ctx, env(&host.Fake{Commands: map[string]string{"nft list ruleset": nft}})), protocol.Pass, "nftables")
	expect(t, "iptables policy", Firewall(ctx, env(&host.Fake{Commands: map[string]string{"iptables -S INPUT": "-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n"}})), protocol.Pass, "DROP")
	expect(t, "iptables catch-all", Firewall(ctx, env(&host.Fake{Commands: map[string]string{"iptables -S INPUT": "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\n"}})), protocol.Pass, "REJECT")
	open := &host.Fake{
		Commands: map[string]string{"ufw status": "Status: inactive\n", "iptables -S INPUT": "-P INPUT ACCEPT\n-A INPUT -p tcp --dport 22 -j DROP\n"},
	}
	expect(t, "nothing blocks", Firewall(ctx, env(open)), protocol.Fail, "Nothing blocks")
	expect(t, "no tools", Firewall(ctx, env(&host.Fake{})), protocol.Skipped, "No firewall tool")
	c := env(&host.Fake{})
	c.Container = true
	expect(t, "container", Firewall(ctx, c), protocol.Skipped, "container")
	// firewalld installed but stopped (exits non-zero): read, not running.
	stopped := &host.Fake{Commands: map[string]string{"firewall-cmd --state": "not running\n"}, Fail: map[string]int{"firewall-cmd --state": 252}}
	expect(t, "firewalld stopped", Firewall(ctx, env(stopped)), protocol.Fail, "Nothing blocks")
}

func TestMalwareProtection(t *testing.T) {
	e := env(&host.Fake{})
	expect(t, "none on a server", MalwareProtection(ctx, e), protocol.Warn, "common on Linux servers")
	e.Kind = "workstation"
	expect(t, "none on a workstation", MalwareProtection(ctx, e), protocol.Fail, "No antivirus")

	e = env(&host.Fake{})
	e.Processes = map[string]bool{"falcon-sensor": true, "sshd": true}
	expect(t, "falcon", MalwareProtection(ctx, e), protocol.Pass, "CrowdStrike Falcon running")

	fresh := &host.Fake{Files: map[string]string{"/var/lib/clamav/daily.cld": "x"}, ModTimes: map[string]time.Time{"/var/lib/clamav/daily.cld": now.Add(-24 * time.Hour)}}
	e = env(fresh)
	e.Processes = map[string]bool{"clamd": true}
	expect(t, "clamav fresh", MalwareProtection(ctx, e), protocol.Pass, "ClamAV running")
	fresh.ModTimes["/var/lib/clamav/daily.cld"] = now.Add(-10 * 24 * time.Hour)
	expect(t, "clamav stale", MalwareProtection(ctx, e), protocol.Warn, "10 days old")
}

const aptSim = `NOTE: This is only a simulation!
Reading package lists...
Inst libssl3t64 [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
Inst vim [2:9.1.0016-1ubuntu7.3] (2:9.1.0016-1ubuntu7.5 Ubuntu:24.04/noble-updates [amd64])
Conf openssl (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-updates, Ubuntu:24.04/noble-security [amd64])
`

func TestSecurityUpdates(t *testing.T) {
	apt := "apt-get -s -o Debug::NoLocking=1 dist-upgrade"
	h := &host.Fake{Commands: map[string]string{apt: aptSim}}
	expect(t, "apt pending", SecurityUpdates(ctx, env(h)), protocol.Fail, "2 security update(s) waiting: libssl3t64, openssl")

	h = &host.Fake{Commands: map[string]string{apt: "Inst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\n"}, Files: map[string]string{}}
	expect(t, "apt clean", SecurityUpdates(ctx, env(h)), protocol.Pass, "No security updates")

	h.Files["/run/reboot-required"] = ""
	expect(t, "reboot pending", SecurityUpdates(ctx, env(h)), protocol.Warn, "restart")

	dnf := &host.Fake{Commands: map[string]string{"dnf -q -C updateinfo list --security": "RHSA-2024:1234 Important/Sec. openssl-1:3.0.7-27.el9.x86_64\nRHSA-2024:1235 Moderate/Sec. curl-7.76.1-29.el9.x86_64\n"}}
	expect(t, "dnf pending", SecurityUpdates(ctx, env(dnf)), protocol.Fail, "2 security update(s)")
	expect(t, "no manager", SecurityUpdates(ctx, env(&host.Fake{})), protocol.Skipped, "No supported package manager")
}

func TestSecurityUpdatesStaleLists(t *testing.T) {
	h := &host.Fake{
		Commands: map[string]string{"apt-get -s -o Debug::NoLocking=1 dist-upgrade": ""},
		Files:    map[string]string{"/var/cache/apt/pkgcache.bin": ""},
		ModTimes: map[string]time.Time{"/var/cache/apt/pkgcache.bin": now.Add(-40 * 24 * time.Hour)},
	}
	expect(t, "stale lists", SecurityUpdates(ctx, env(h)), protocol.Warn, "40 days old")
	h.Files["/var/lib/apt/periodic/update-success-stamp"] = ""
	h.ModTimes["/var/lib/apt/periodic/update-success-stamp"] = now.Add(-2 * time.Hour)
	expect(t, "refreshed by the daily job", SecurityUpdates(ctx, env(h)), protocol.Pass, "No security updates")
}

func TestOSSupported(t *testing.T) {
	cases := []struct {
		os     inventory.OSRelease
		esm    bool
		status string
		part   string
	}{
		{inventory.OSRelease{ID: "ubuntu", VersionID: "24.04", PrettyName: "Ubuntu 24.04.1 LTS"}, false, protocol.Pass, "until 2029-05-31"},
		{inventory.OSRelease{ID: "ubuntu", VersionID: "20.04", PrettyName: "Ubuntu 20.04.6 LTS"}, false, protocol.Fail, "Without Ubuntu Pro"},
		{inventory.OSRelease{ID: "ubuntu", VersionID: "20.04", PrettyName: "Ubuntu 20.04.6 LTS"}, true, protocol.Pass, "Ubuntu Pro (ESM) covers it until 2030"},
		{inventory.OSRelease{ID: "debian", VersionID: "11", PrettyName: "Debian GNU/Linux 11 (bullseye)"}, false, protocol.Fail, "ended 2026-08-31"},
		{inventory.OSRelease{ID: "debian", VersionID: "12", PrettyName: "Debian GNU/Linux 12 (bookworm)"}, false, protocol.Pass, "2028"},
		{inventory.OSRelease{ID: "rocky", VersionID: "9.4", PrettyName: "Rocky Linux 9.4"}, false, protocol.Pass, "2032"},
		{inventory.OSRelease{ID: "centos", VersionID: "7", PrettyName: "CentOS Linux 7 (Core)"}, false, protocol.Fail, "ended 2024"},
		{inventory.OSRelease{ID: "centos", VersionID: "9", PrettyName: "CentOS Stream 9"}, false, protocol.Pass, "2027"},
		{inventory.OSRelease{ID: "ubuntu", VersionID: "25.10", PrettyName: "Ubuntu 25.10"}, false, protocol.Fail, "ended 2026-07-09"},
		{inventory.OSRelease{ID: "arch", PrettyName: "Arch Linux"}, false, protocol.Skipped, "not in the agent's support calendar"},
	}
	for _, c := range cases {
		h := &host.Fake{}
		if c.esm {
			h.Files = map[string]string{"/etc/apt/sources.list.d/ubuntu-esm-infra.sources": ""}
		}
		e := env(h)
		e.OS = c.os
		expect(t, c.os.PrettyName, OSSupported(ctx, e), c.status, c.part)
	}
	// Ending within 90 days: a warning.
	e := env(&host.Fake{})
	e.OS = inventory.OSRelease{ID: "ubuntu", VersionID: "22.04", PrettyName: "Ubuntu 22.04"}
	e.Now = time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC)
	expect(t, "ending soon", OSSupported(ctx, e), protocol.Warn, "plan the upgrade")
}

func TestSSH(t *testing.T) {
	expect(t, "no ssh", SSH(ctx, env(&host.Fake{})), protocol.Skipped, "No SSH server")

	good := &host.Fake{Files: map[string]string{"/etc/ssh/sshd_config": ""}, Commands: map[string]string{"sshd -T": "port 22\npasswordauthentication no\nkbdinteractiveauthentication no\nusepam yes\npermitrootlogin without-password\n"}}
	expect(t, "keys only", SSH(ctx, env(good)), protocol.Pass, "keys only; root login without-password (effective")

	bad := &host.Fake{Files: map[string]string{"/etc/ssh/sshd_config": ""}, Commands: map[string]string{"sshd -T": "passwordauthentication yes\npermitrootlogin yes\n"}}
	expect(t, "passwords and root", SSH(ctx, env(bad)), protocol.Fail, "password login is on; root may log in directly")

	pam := &host.Fake{Files: map[string]string{"/etc/ssh/sshd_config": ""}, Commands: map[string]string{"sshd -T": "passwordauthentication no\nkbdinteractiveauthentication yes\nusepam yes\npermitrootlogin no\n"}}
	expect(t, "kbd-interactive via PAM", SSH(ctx, env(pam)), protocol.Fail, "keyboard-interactive")

	// Without sshd -T: the files, first value wins, Include first, Match ignored.
	files := &host.Fake{Files: map[string]string{
		"/etc/ssh/sshd_config":                     "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\nUsePAM yes\nKbdInteractiveAuthentication no\nMatch User deploy\n  PermitRootLogin yes\n",
		"/etc/ssh/sshd_config.d/50-hardening.conf": "PasswordAuthentication no\n",
	}}
	expect(t, "files: include wins", SSH(ctx, env(files)), protocol.Pass, "root login prohibit-password (sshd_config)")

	defaults := &host.Fake{Files: map[string]string{"/etc/ssh/sshd_config": "# all defaults\n"}}
	expect(t, "files: OpenSSH defaults allow passwords", SSH(ctx, env(defaults)), protocol.Fail, "password login is on")
}

func TestPorts(t *testing.T) {
	e := env(&host.Fake{})
	e.Listening = []protocol.ListeningPort{
		{Port: 22, Proto: "tcp", Address: "0.0.0.0", Process: "sshd", Public: true},
		{Port: 22, Proto: "tcp", Address: "::", Process: "sshd", Public: true},
		{Port: 5432, Proto: "tcp", Address: "127.0.0.1", Process: "postgres"},
	}
	expect(t, "only ssh public", Ports(ctx, e), protocol.Pass, "22/tcp (sshd)")
	e.Listening = append(e.Listening, protocol.ListeningPort{Port: 6379, Proto: "tcp", Address: "0.0.0.0", Process: "docker-proxy", Public: true})
	expect(t, "redis public", Ports(ctx, e), protocol.Fail, "Redis 6379/tcp (docker-proxy)")

	e.Listening = e.Listening[:3]
	e.Listening = append(e.Listening, protocol.ListeningPort{Port: 8080, Proto: "tcp", Address: "0.0.0.0", Process: "node", Public: true})
	e.ExpectedPorts = map[string]bool{"tcp/22": true}
	expect(t, "new port", Ports(ctx, e), protocol.Warn, "8080/tcp (node)")
	e.ExpectedPorts["tcp/8080"] = true
	expect(t, "learned port", Ports(ctx, e), protocol.Pass, "8080/tcp")

	expect(t, "nothing public", Ports(ctx, env(&host.Fake{})), protocol.Pass, "Nothing listens")
}

func TestAdmins(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n"
	h := &host.Fake{Files: map[string]string{"/etc/passwd": passwd, "/etc/group": "sudo:x:27:alice\nusers:x:100:bob\n"}}
	expect(t, "one admin", Admins(ctx, env(h)), protocol.Pass, "alice")

	h.Files["/etc/group"] = "sudo:x:27:a,b,c\nwheel:x:10:d,e\n"
	expect(t, "many admins", Admins(ctx, env(h)), protocol.Warn, "5 accounts")

	h.Files["/etc/passwd"] = passwd + "toor:x:0:0::/root:/bin/sh\n"
	expect(t, "second uid 0", Admins(ctx, env(h)), protocol.Fail, "toor")

	expect(t, "no passwd", Admins(ctx, env(&host.Fake{})), protocol.Skipped, "/etc/passwd")
}

func TestDiskEncryption(t *testing.T) {
	plain := &host.Fake{Files: map[string]string{"/proc/1/mounts": "/dev/sda1 / ext4 rw,relatime 0 0\n"}}
	expect(t, "plain server", DiskEncryption(ctx, env(plain)), protocol.Warn, "usual for virtual servers")
	e := env(plain)
	e.Kind = "workstation"
	expect(t, "plain workstation", DiskEncryption(ctx, e), protocol.Fail, "/dev/sda1")

	// LVM on LUKS: root is dm-1 (LVM), whose slave dm-0 is the crypt device.
	luks := &host.Fake{Files: map[string]string{
		"/proc/1/mounts":              "/dev/mapper/vg-root / ext4 rw 0 0\n",
		"/sys/block/dm-0/dm/name":     "nvme0n1p3_crypt\n",
		"/sys/block/dm-0/dm/uuid":     "CRYPT-LUKS2-abc-nvme0n1p3_crypt\n",
		"/sys/block/dm-1/dm/name":     "vg-root\n",
		"/sys/block/dm-1/dm/uuid":     "LVM-xyz\n",
		"/sys/block/dm-1/slaves/dm-0": "",
	}}
	expect(t, "lvm on luks", DiskEncryption(ctx, env(luks)), protocol.Pass, "encrypted")

	zfs := &host.Fake{Files: map[string]string{"/proc/1/mounts": "rpool/ROOT/ubuntu / zfs rw 0 0\n"}}
	expect(t, "zfs", DiskEncryption(ctx, env(zfs)), protocol.Skipped, "ZFS")
}

func TestSecureBoot(t *testing.T) {
	expect(t, "bios server", SecureBoot(ctx, env(&host.Fake{})), protocol.Skipped, "without UEFI")
	on := &host.Fake{Files: map[string]string{"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": "\x06\x00\x00\x00\x01"}}
	expect(t, "on", SecureBoot(ctx, env(on)), protocol.Pass, "on")
	off := &host.Fake{Files: map[string]string{"/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c": "\x06\x00\x00\x00\x00"}}
	e := env(off)
	e.Kind = "workstation"
	expect(t, "off workstation", SecureBoot(ctx, e), protocol.Fail, "off")
}

func TestRunAllSurvivesAPanic(t *testing.T) {
	e := env(&host.Fake{})
	e.Processes = nil // nil map reads are fine; this stays a smoke test of the whole set
	res := RunAll(ctx, e)
	if len(res) != len(Linux()) {
		t.Fatalf("got %d results, want %d", len(res), len(Linux()))
	}
	for _, r := range res {
		if r.ID == "" || r.Status == "" || len(r.Detail) > protocol.MaxDetail {
			t.Errorf("bad result %+v", r)
		}
	}
	r := runOne(ctx, e, Check{ID: "boom", Run: func(context.Context, *Env) protocol.CheckResult { panic("x") }})
	if r.Status != protocol.Skipped || r.ID != "boom" {
		t.Fatalf("panic: %+v", r)
	}
}
