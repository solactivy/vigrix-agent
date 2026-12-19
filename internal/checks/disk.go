package checks

import (
	"context"
	"path"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// DiskEncryption: is the root file system on dm-crypt (LUKS), directly or
// below LVM? Not encrypted fails on a workstation and is a warning on a
// server (most virtual servers' disks are not, and the risk there is a stolen
// disk or snapshot).
func DiskEncryption(_ context.Context, e *Env) protocol.CheckResult {
	dev, fstype, ok := rootMount(e.Host)
	if !ok {
		return result(protocol.Skipped, "The disk holding the system could not be found.")
	}
	switch fstype {
	case "zfs":
		return result(protocol.Skipped, "The system is on ZFS; its native encryption isn't checked yet.")
	case "overlay", "tmpfs", "squashfs":
		return result(protocol.Skipped, "The system runs from %s, not from a disk.", fstype)
	}
	dm := dmName(e.Host, dev)
	if dm != "" && encrypted(e.Host, dm, 0) {
		return result(protocol.Pass, "The system disk is encrypted (dm-crypt/LUKS).")
	}
	if e.Kind == "workstation" {
		return result(protocol.Fail, "The system disk (%s) is not encrypted.", dev)
	}
	return result(protocol.Warn, "The system disk (%s) is not encrypted — usual for virtual servers; it matters if a disk or snapshot leaves your hands.", dev)
}

// rootMount: device and type of "/". /proc/1/mounts is the host's view even
// from inside the container (with --pid host).
func rootMount(h host.Host) (string, string, bool) {
	for _, p := range []string{"/proc/1/mounts", "/proc/mounts"} {
		b, err := h.ReadFile(p)
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			if len(f) >= 3 && f[1] == "/" && f[2] != "rootfs" {
				return f[0], f[2], true
			}
		}
	}
	return "", "", false
}

// dmName: "dm-0" for /dev/dm-0 or /dev/mapper/<name>; "" for a plain partition.
func dmName(h host.Host, dev string) string {
	if strings.HasPrefix(dev, "/dev/dm-") {
		return path.Base(dev)
	}
	if !strings.HasPrefix(dev, "/dev/mapper/") {
		return ""
	}
	want := path.Base(dev)
	dirs, _ := h.Glob("/sys/block/dm-*")
	for _, d := range dirs {
		if b, err := h.ReadFile(d + "/dm/name"); err == nil && strings.TrimSpace(string(b)) == want {
			return path.Base(d)
		}
	}
	return ""
}

// encrypted: this device-mapper device, or one below it, is dm-crypt.
func encrypted(h host.Host, dm string, depth int) bool {
	if depth > 8 {
		return false
	}
	if b, err := h.ReadFile("/sys/block/" + dm + "/dm/uuid"); err == nil && strings.HasPrefix(strings.TrimSpace(string(b)), "CRYPT-") {
		return true
	}
	slaves, _ := h.ReadDir("/sys/block/" + dm + "/slaves")
	for _, s := range slaves {
		if strings.HasPrefix(s.Name(), "dm-") && encrypted(h, s.Name(), depth+1) {
			return true
		}
	}
	return false
}
