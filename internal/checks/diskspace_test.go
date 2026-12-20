package checks

import (
	"strings"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// sp: a file system of total GB with avail GB left (Free = Avail: no reserve).
func sp(totalGB, availGB float64) host.Space {
	t, a := uint64(totalGB*gib), uint64(availGB*gib)
	return host.Space{Total: t, Free: a, Avail: a}
}

func TestVolumeJudge(t *testing.T) {
	cases := []struct {
		name   string
		s      host.Space
		status string
	}{
		{"half full", sp(100, 50), protocol.Pass},
		{"92% of 10 TB: 800 GB free is plenty", sp(10240, 819), protocol.Pass},
		{"92% of 100 GB", sp(100, 8), protocol.Warn},
		{"96% of 100 GB", sp(100, 4), protocol.Fail},
		{"96% of a 1 GB /boot", sp(1, 0.04), protocol.Fail},
		{"98% of 2 TB: 40 GB left is a warning, not a failure", sp(2048, 40), protocol.Warn},
		{"nothing left", sp(5000, 0), protocol.Fail},
		{"inodes nearly gone", host.Space{Total: 100 * gib, Free: 60 * gib, Avail: 60 * gib, Files: 1000, FilesFree: 20}, protocol.Fail},
		{"inodes getting short", host.Space{Total: 100 * gib, Free: 60 * gib, Avail: 60 * gib, Files: 1000, FilesFree: 80}, protocol.Warn},
	}
	for _, c := range cases {
		if st, why := (volume{name: "/", space: c.s}).judge(); st != c.status {
			t.Errorf("%s: got %s (%s), want %s", c.name, st, why, c.status)
		}
	}
	// Root's reserve counts as used, as in df: 100 GB, 10 GB free for root, 5 GB for others = 95 %.
	v := volume{name: "/", space: host.Space{Total: 100 * gib, Free: 10 * gib, Avail: 5 * gib}}
	if p := v.usedPct(); p < 94.7 || p > 94.8 {
		t.Errorf("used %% with a reserve: got %.2f, want 94.7", p)
	}
}

const mountinfo = `22 1 252:1 / / rw,relatime shared:1 - ext4 /dev/mapper/vg-root rw
23 22 0:21 / /proc rw - proc proc rw
24 22 252:2 / /var rw,relatime shared:2 - xfs /dev/sdb1 rw
25 22 0:5 / /dev rw - devtmpfs udev rw
26 22 7:1 / /snap/core22/1380 ro - squashfs /dev/loop1 ro
27 22 0:30 / /run rw - tmpfs tmpfs rw
28 24 252:2 /lib/docker /var/lib/docker rw - xfs /dev/sdb1 rw
29 22 0:40 / /var/lib/docker/overlay2/abc/merged rw - overlay overlay rw
30 22 0:45 / /srv/data rw - zfs tank/data rw
31 22 0:46 / /srv/backup rw - zfs tank/backup rw
32 22 252:1 /home /home rw - ext4 /dev/mapper/vg-root rw
33 22 8:1 / /boot/efi rw - vfat /dev/sda1 rw
34 22 8:2 / /mnt/my\040disk rw - ext4 /dev/sdc1 rw
35 22 0:50 / /mnt/nfs rw - nfs4 server:/export rw
`

func TestDiskSpaceLinux(t *testing.T) {
	h := &host.Fake{
		Files: map[string]string{"/proc/1/mountinfo": mountinfo},
		Disks: map[string]host.Space{
			"/":            sp(50, 30),
			"/var":         sp(200, 6), // 97 % → fail
			"/srv/data":    sp(1000, 600),
			"/srv/backup":  sp(1000, 600), // same pool: not twice
			"/home":        sp(50, 30),    // bind of the root disk: not twice
			"/mnt/my disk": sp(500, 45),   // 91 % → warn
			"/boot/efi":    sp(0.5, 0.01),
			"/mnt/nfs":     sp(100, 1),
		},
	}
	r := DiskSpace(ctx, env(h))
	expect(t, "linux", r, protocol.Fail, "/var is 97% full (6.0 GB free of 200 GB)")
	if !strings.Contains(r.Detail, "Getting full: /mnt/my disk is 91% full") {
		t.Errorf("the warning should be named too: %q", r.Detail)
	}
	for _, not := range []string{"/boot/efi", "/mnt/nfs", "/snap", "/home", "docker"} {
		if strings.Contains(r.Detail, not) {
			t.Errorf("%s should be left out: %q", not, r.Detail)
		}
	}

	h.Disks["/var"], h.Disks["/mnt/my disk"] = sp(200, 100), sp(500, 300)
	expect(t, "linux all fine", DiskSpace(ctx, env(h)), protocol.Pass, "4 disks checked; the fullest is /var at 50%")

	expect(t, "no mountinfo", DiskSpace(ctx, env(&host.Fake{})), protocol.Skipped, "could not be read")
	expect(t, "only tmpfs", DiskSpace(ctx, env(&host.Fake{Files: map[string]string{"/proc/self/mountinfo": "27 22 0:30 / /run rw - tmpfs tmpfs rw\n"}})),
		protocol.Skipped, "No local disk")
}

func TestUnescapeMount(t *testing.T) {
	for in, want := range map[string]string{`/mnt/a\040b`: "/mnt/a b", `/x\134y`: `/x\y`, `/plain`: "/plain", `/end\04`: `/end\04`} {
		if got := unescapeMount(in); got != want {
			t.Errorf("unescapeMount(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMacDiskSpace(t *testing.T) {
	r := MacDiskSpace(ctx, macEnv(&host.Fake{Disks: map[string]host.Space{"/System/Volumes/Data": sp(494, 12)}}))
	expect(t, "mac nearly full", r, protocol.Fail, "the startup disk is 98% full")
	if !strings.Contains(r.Detail, "purgeable") {
		t.Errorf("a full Mac should mention purgeable space: %q", r.Detail)
	}
	expect(t, "mac fine", MacDiskSpace(ctx, macEnv(&host.Fake{Disks: map[string]host.Space{"/": sp(494, 300)}})), protocol.Pass, "The startup disk is 39% full (300 GB free).")
	expect(t, "mac unknown", MacDiskSpace(ctx, macEnv(&host.Fake{})), protocol.Skipped, "could not be measured")
}

func TestWinDiskSpace(t *testing.T) {
	sys := func(disks string) string {
		return `{"disks":` + disks + `,"memTotalKB":"16777216","memFreeKB":"8388608","boot":""}`
	}
	two := `[{"drive":"C:","size":"127381999616","free":"3221225472"},{"drive":"D:","size":"536870912000","free":"429496729600"}]`
	expect(t, "C: full", WinDiskSpace(ctx, winEnv(ps1(winSystemScript, sys(two)), "server")), protocol.Fail, "C: is 97% full (3.0 GB free of 119 GB)")
	one := `{"drive":"C:","size":"127381999616","free":"63690999808"}` // 5.1 prints one item as an object
	expect(t, "one drive", WinDiskSpace(ctx, winEnv(ps1(winSystemScript, sys(one)), "workstation")), protocol.Pass, "C: is 50% full (59 GB free).")
	expect(t, "no drives", WinDiskSpace(ctx, winEnv(ps1(winSystemScript, sys(`null`)), "server")), protocol.Skipped, "No local disk")
	expect(t, "no PowerShell", WinDiskSpace(ctx, winEnv(&host.Fake{}, "server")), protocol.Skipped, "PowerShell")
}
