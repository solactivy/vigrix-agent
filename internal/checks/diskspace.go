package checks

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Disk space (check "diskspace"): is any local file system (nearly) full?
// A full disk stops databases, logs, updates and backups, and on Linux a
// full /boot stops kernel updates. Read-only: statfs(2) on Linux and macOS,
// Win32_LogicalDisk on Windows.
//
// A volume is full when little is left in BOTH ways, so a 10 TB disk at 92 %
// (800 GB free) is fine and a 1 GB /boot at 96 % is not:
//
//	fail: under 5 % and under 20 GB free, or nothing left at all
//	warn: under 10 % and under 50 GB free
//
// File systems with a fixed number of inodes (ext4) also fail under 5 % of
// inodes free, warn under 10 %: full inodes look like a full disk.
const (
	gib          = 1 << 30
	spaceFailPct = 5
	spaceFailAbs = 20 * gib
	spaceWarnPct = 10
	spaceWarnAbs = 50 * gib
	inodeFailPct = 5
	inodeWarnPct = 10
	// Smaller file systems are left out (a tiny /boot/efi, firmware partitions).
	spaceMinSize = 64 << 20
)

// volume is one file system, as the OS reports it.
type volume struct {
	name  string // "/", "/var", "C:"
	space host.Space
}

func (v volume) usedPct() float64 {
	// As df does: used / (used + available), so root's reserve counts as used.
	used := v.space.Total - v.space.Free
	if used+v.space.Avail == 0 {
		return 0
	}
	return float64(used) * 100 / float64(used+v.space.Avail)
}

func (v volume) inodePct() float64 {
	if v.space.Files == 0 {
		return 0
	}
	return float64(v.space.Files-v.space.FilesFree) * 100 / float64(v.space.Files)
}

// status of one volume, and why.
func (v volume) judge() (string, string) {
	freePct := 100 - v.usedPct()
	avail := v.space.Avail
	switch {
	case avail == 0 || (freePct < spaceFailPct && avail < spaceFailAbs):
		return protocol.Fail, fmt.Sprintf("%s is %.0f%% full (%s free of %s)", v.name, v.usedPct(), size(avail), size(v.space.Total))
	case v.space.Files > 0 && 100-v.inodePct() < inodeFailPct:
		return protocol.Fail, fmt.Sprintf("%s has used %.0f%% of its inodes (files), so no new file can be made although %s is free", v.name, v.inodePct(), size(avail))
	case freePct < spaceWarnPct && avail < spaceWarnAbs:
		return protocol.Warn, fmt.Sprintf("%s is %.0f%% full (%s free of %s)", v.name, v.usedPct(), size(avail), size(v.space.Total))
	case v.space.Files > 0 && 100-v.inodePct() < inodeWarnPct:
		return protocol.Warn, fmt.Sprintf("%s has used %.0f%% of its inodes (files)", v.name, v.inodePct())
	}
	return protocol.Pass, ""
}

// judgeSpace: the worst volume decides; the detail names every full one.
func judgeSpace(vols []volume, note string) protocol.CheckResult {
	if len(vols) == 0 {
		return result(protocol.Skipped, "No local disk was found to measure.")
	}
	var fails, warns []string
	fullest := vols[0]
	for _, v := range vols {
		st, why := v.judge()
		switch st {
		case protocol.Fail:
			fails = append(fails, why)
		case protocol.Warn:
			warns = append(warns, why)
		}
		if v.usedPct() > fullest.usedPct() {
			fullest = v
		}
	}
	join := func(xs []string) string { return strings.Join(xs, "; ") }
	switch {
	case len(fails) > 0:
		d := "Almost no space left: " + join(fails) + "."
		if len(warns) > 0 {
			d += " Getting full: " + join(warns) + "."
		}
		return result(protocol.Fail, "%s%s", d, note)
	case len(warns) > 0:
		return result(protocol.Warn, "Getting full: %s.%s", join(warns), note)
	}
	if len(vols) == 1 {
		return result(protocol.Pass, "%s is %.0f%% full (%s free).", capitalize(fullest.name), fullest.usedPct(), size(fullest.space.Avail))
	}
	return result(protocol.Pass, "%d disks checked; the fullest is %s at %.0f%% (%s free).", len(vols), fullest.name, fullest.usedPct(), size(fullest.space.Avail))
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// size: "820 MB", "3.4 GB", "1.8 TB" (binary units, as df -h and Windows count).
func size(b uint64) string {
	switch {
	case b >= 1<<40:
		return fmt.Sprintf("%.1f TB", float64(b)/(1<<40))
	case b >= 10*gib:
		return fmt.Sprintf("%.0f GB", float64(b)/gib)
	case b >= gib:
		return fmt.Sprintf("%.1f GB", float64(b)/gib)
	}
	return fmt.Sprintf("%.0f MB", float64(b)/(1<<20))
}

// ── Linux ───────────────────────────────────────────────────────────────────

// File systems on disks. Not: tmpfs, overlay (containers), squashfs (snaps,
// always 100 %), network file systems (their server's business), vfat (EFI).
var diskFS = map[string]bool{
	"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "zfs": true, "f2fs": true,
	"jfs": true, "reiserfs": true, "bcachefs": true, "ntfs": true, "ntfs3": true, "exfat": true,
}

// Mount points below these are someone else's copies of a disk already counted.
var skipMounts = []string{"/snap/", "/var/lib/docker/", "/var/lib/containers/", "/var/lib/kubelet/", "/run/", "/proc/", "/sys/", "/dev/"}

// DiskSpace (Linux): every local disk file system, once each. /proc/1/mountinfo
// is the host's view, also from the container (--pid host) and from inside
// systemd's sandbox; /proc/self/mountinfo where that can't be read.
func DiskSpace(_ context.Context, e *Env) protocol.CheckResult {
	var info []byte
	var err error
	for _, p := range []string{"/proc/1/mountinfo", "/proc/self/mountinfo"} {
		if info, err = e.Host.ReadFile(p); err == nil {
			break
		}
	}
	if err != nil {
		return result(protocol.Skipped, "The mounted file systems could not be read.")
	}
	seen := map[string]bool{}
	var vols []volume
	for _, m := range parseMountinfo(string(info)) {
		if !diskFS[m.fstype] || skipped(m.mount) {
			continue
		}
		// Once per file system: the same disk (or ZFS pool, btrfs volume) mounted twice counts once.
		key := m.dev
		switch {
		case m.fstype == "zfs":
			key, _, _ = strings.Cut(m.source, "/")
			key = "zfs:" + key
		case m.fstype == "btrfs" || strings.HasPrefix(m.source, "/dev/"):
			key = m.fstype + ":" + m.source
		}
		if seen[key] {
			continue
		}
		s, err := e.Host.Statfs(m.mount)
		if err != nil || s.Total < spaceMinSize {
			continue
		}
		seen[key] = true
		vols = append(vols, volume{name: m.mount, space: s})
	}
	return judgeSpace(vols, "")
}

func skipped(mount string) bool {
	for _, p := range skipMounts {
		if strings.HasPrefix(mount+"/", p) {
			return true
		}
	}
	return false
}

type mountEntry struct{ dev, mount, fstype, source string }

// parseMountinfo: "36 35 98:0 /mnt1 /mnt/parent rw,noatime master:1 - ext3 /dev/root rw",
// shortest mount point first (so "/" names the root disk, not a bind mount of it).
func parseMountinfo(s string) []mountEntry {
	var out []mountEntry
	for _, l := range strings.Split(s, "\n") {
		pre, post, ok := strings.Cut(l, " - ")
		if !ok {
			continue
		}
		f, g := strings.Fields(pre), strings.Fields(post)
		if len(f) < 5 || len(g) < 2 {
			continue
		}
		out = append(out, mountEntry{dev: f[2], mount: unescapeMount(f[4]), fstype: g[0], source: unescapeMount(g[1])})
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].mount) < len(out[j].mount) })
	return out
}

// unescapeMount: the kernel writes space, tab, newline and backslash as \040 \011 \012 \134.
func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ── macOS ───────────────────────────────────────────────────────────────────

// MacDiskSpace: the startup disk. Its volumes share one APFS container, and
// the Data volume (/System/Volumes/Data) is where everything written lives.
// External disks (/Volumes) are left out: a full backup disk is normal.
func MacDiskSpace(_ context.Context, e *Env) protocol.CheckResult {
	for _, p := range []string{"/System/Volumes/Data", "/"} {
		if s, err := e.Host.Statfs(p); err == nil && s.Total > 0 {
			return judgeSpace([]volume{{name: "the startup disk", space: s}},
				" macOS may also free some \"purgeable\" space (caches, iCloud copies) on its own, so Finder can show a little more.")
		}
	}
	return result(protocol.Skipped, "The startup disk could not be measured.")
}

// ── Windows ─────────────────────────────────────────────────────────────────

// Local fixed disks (DriveType 3): not removable, network or optical drives.
const winSpaceScript = `
@(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  [ordered]@{ drive = [string]$_.DeviceID; size = [string]$_.Size; free = [string]$_.FreeSpace } })
`

// WinDiskSpace: every local fixed drive (C:, D: …).
func WinDiskSpace(ctx context.Context, e *Env) protocol.CheckResult {
	var j host.List[struct {
		Drive string `json:"drive"`
		Size  string `json:"size"` // strings: 5.1 prints UInt64 as numbers JSON may round
		Free  string `json:"free"`
	}]
	if r, ok := ps(ctx, e, winSpaceScript, &j); !ok {
		return r
	}
	var vols []volume
	for _, d := range j {
		total, err1 := strconv.ParseUint(d.Size, 10, 64)
		free, err2 := strconv.ParseUint(d.Free, 10, 64)
		if err1 != nil || err2 != nil || total < spaceMinSize || d.Drive == "" {
			continue
		}
		// Windows has no reserve for administrators: free is what anyone may use.
		vols = append(vols, volume{name: d.Drive, space: host.Space{Total: total, Free: free, Avail: free}})
	}
	return judgeSpace(vols, "")
}
