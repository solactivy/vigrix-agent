package checks

import (
	"strings"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

const meminfo = `MemTotal:       16303428 kB
MemFree:          812344 kB
MemAvailable:    9123456 kB
Buffers:          123456 kB
SwapTotal:       2097148 kB
SwapFree:        1048574 kB
`

func TestReadSystemLinux(t *testing.T) {
	h := &host.Fake{
		Files: map[string]string{
			"/proc/1/mountinfo": "22 1 252:1 / / rw - ext4 /dev/sda1 rw\n24 22 252:2 / /var rw - xfs /dev/sdb1 rw\n",
			"/proc/meminfo":     meminfo,
			"/proc/stat":        "cpu  1 2 3\nbtime 1766131200\nprocesses 42\n",
		},
		Disks: map[string]host.Space{
			"/":    {Total: 50 << 30, Free: 20 << 30, Avail: 18 << 30},
			"/var": {Total: 200 << 30, Free: 150 << 30, Avail: 150 << 30},
		},
	}
	e := env(h)
	s := ReadSystem(ctx, e)
	if len(s.Disks) != 2 || s.Disks[0] != (protocol.Disk{Mount: "/", Total: 50 << 30, Used: 30 << 30, Avail: 18 << 30}) {
		t.Fatalf("disks %+v", s.Disks)
	}
	if m := s.Memory; m == nil || m.Total != 16303428*1024 || m.Available != 9123456*1024 || m.SwapTotal != 2097148*1024 || m.SwapUsed != 1048574*1024 {
		t.Fatalf("memory %+v", s.Memory)
	}
	if s.BootedAt != "2025-12-19T08:00:00Z" {
		t.Fatalf("booted %q", s.BootedAt)
	}
	// The disk check reads nothing again: the same reading.
	h.Disks["/var"] = host.Space{Total: 200 << 30, Free: 1 << 30, Avail: 1 << 30}
	expect(t, "same reading", DiskSpace(ctx, e), protocol.Pass, "2 disks checked")

	// Nothing readable: no memory, no boot, a skipped disk check — never a guess.
	bare := env(&host.Fake{})
	s = ReadSystem(ctx, bare)
	if s.Memory != nil || s.BootedAt != "" || s.Disks == nil || len(s.Disks) != 0 {
		t.Fatalf("bare %+v", s)
	}
	// An old kernel without MemAvailable: no guess at it either.
	if linuxMemory(&host.Fake{Files: map[string]string{"/proc/meminfo": "MemTotal: 1000 kB\nMemFree: 10 kB\n"}}) != nil {
		t.Error("memory without MemAvailable")
	}
}

func TestReadSystemMac(t *testing.T) {
	vm := `Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               12000.
Pages active:                            400000.
Pages inactive:                          380000.
Pages speculative:                         8000.
Pages throttled:                              0.
Pages wired down:                        150000.
`
	h := &host.Fake{
		Commands: map[string]string{
			"sysctl -n hw.memsize":    "34359738368\n",
			"vm_stat":                 vm,
			"sysctl -n vm.swapusage":  "total = 2048.00M  used = 1093.25M  free = 954.75M  (encrypted)\n",
			"sysctl -n kern.boottime": "{ sec = 1766131200, usec = 523419 } Fri Dec 19 08:00:00 2025\n",
		},
		Disks: map[string]host.Space{"/System/Volumes/Data": {Total: 494 << 30, Free: 146 << 30, Avail: 146 << 30}},
	}
	s := ReadSystem(ctx, macEnv(h))
	if len(s.Disks) != 1 || s.Disks[0].Mount != "the startup disk" || s.Disks[0].Used != 348<<30 {
		t.Fatalf("disks %+v", s.Disks)
	}
	if m := s.Memory; m == nil || m.Total != 32<<30 || m.Available != (12000+380000+8000)*16384 || m.SwapTotal != 2048<<20 || m.SwapUsed != uint64(1093.25*(1<<20)) {
		t.Fatalf("memory %+v", s.Memory)
	}
	if s.BootedAt != "2025-12-19T08:00:00Z" {
		t.Fatalf("booted %q", s.BootedAt)
	}
}

func TestReadSystemWindows(t *testing.T) {
	out := `{"disks":[{"drive":"C:","size":"127381999616","free":"63690999808"},{"drive":"E:","size":"1048576","free":"0"}],` +
		`"memTotalKB":"16777216","memFreeKB":"4194304","pageTotalMB":"2432","pageUsedMB":"310","boot":"2026-12-18T06:12:03.5000000Z"}`
	e := winEnv(ps1(winSystemScript, out), "server")
	s := ReadSystem(ctx, e)
	if len(s.Disks) != 1 || s.Disks[0].Mount != "C:" || s.Disks[0].Avail != 63690999808 {
		t.Fatalf("disks %+v (a 1 MB drive is left out)", s.Disks)
	}
	if m := s.Memory; m == nil || m.Total != 16<<30 || m.Available != 4<<30 || m.SwapTotal != 2432<<20 || m.SwapUsed != 310<<20 {
		t.Fatalf("memory %+v", s.Memory)
	}
	if s.BootedAt != "2026-12-18T06:12:03Z" {
		t.Fatalf("booted %q", s.BootedAt)
	}
	expect(t, "disk check from the same run", WinDiskSpace(ctx, e), protocol.Pass, "C: is 50% full")
	// PowerShell missing: the disk check says why, the snapshot has nothing.
	e = winEnv(&host.Fake{}, "server")
	if s := ReadSystem(ctx, e); s.Memory != nil || len(s.Disks) != 0 {
		t.Fatalf("no PowerShell: %+v", s)
	}
	if r := WinDiskSpace(ctx, e); r.Status != protocol.Skipped || !strings.Contains(r.Detail, "PowerShell") {
		t.Fatalf("%+v", r)
	}
}
