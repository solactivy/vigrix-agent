// Package inventory says what the machine is: its OS, its stable id, whether
// it is a server or a workstation, what listens on it and what is installed.
package inventory

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"runtime"
	"sort"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// OSRelease is /etc/os-release, the fields the agent uses.
type OSRelease struct {
	ID         string // ubuntu, debian, rhel, rocky, almalinux, centos, sles …
	IDLike     string
	VersionID  string // 24.04, 12, 9.4
	PrettyName string // Ubuntu 24.04.1 LTS
}

func ParseOSRelease(b []byte) OSRelease {
	var r OSRelease
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			r.ID = strings.ToLower(v)
		case "ID_LIKE":
			r.IDLike = strings.ToLower(v)
		case "VERSION_ID":
			r.VersionID = v
		case "PRETTY_NAME":
			r.PrettyName = v
		}
	}
	return r
}

func ReadOSRelease(h host.Host) OSRelease {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := h.ReadFile(p); err == nil {
			return ParseOSRelease(b)
		}
	}
	return OSRelease{}
}

// MachineID is the machine's own stable id (systemd's /etc/machine-id). The
// backend hashes it with the workspace: a reinstall finds its old asset.
func MachineID(h host.Host) (string, error) {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := h.ReadFile(p); err == nil {
			if id := strings.TrimSpace(string(b)); len(id) >= 8 {
				return id, nil
			}
		}
	}
	return "", errors.New("no machine id in /etc/machine-id or /var/lib/dbus/machine-id")
}

// Hostname of the machine: the host's /etc/hostname (in a container that is
// the HOST's name), else the kernel's.
func Hostname(h host.Host) string {
	if b, err := h.ReadFile("/etc/hostname"); err == nil {
		if n := strings.TrimSpace(string(b)); n != "" {
			return n
		}
	}
	if b, err := h.ReadFile("/proc/sys/kernel/hostname"); err == nil {
		if n := strings.TrimSpace(string(b)); n != "" {
			return n
		}
	}
	n, _ := os.Hostname()
	return n
}

// Arch as the backend and the download names say it.
func Arch() string { return runtime.GOARCH }

// GuessKind: a machine that boots into a desktop is a workstation, the rest
// are servers. The install command can say it outright (--kind).
func GuessKind(h host.Host) string {
	if t, err := h.Readlink("/etc/systemd/system/default.target"); err == nil && strings.Contains(t, "graphical.target") {
		return "workstation"
	}
	return "server"
}

// ── software ────────────────────────────────────────────────────────────────

// Software installed through the package manager (dpkg or rpm), by name,
// at most protocol.MaxSoftware.
func Software(ctx context.Context, h host.Host) []protocol.Software {
	var out []protocol.Software
	if b, err := h.Run(ctx, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${db:Status-Abbrev}\n"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(l, "\t")
			if len(f) == 3 && strings.HasPrefix(f[2], "ii") {
				out = append(out, protocol.Software{Name: f[0], Version: f[1]})
			}
		}
	} else if b, err := h.Run(ctx, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if n, v, ok := strings.Cut(l, "\t"); ok && n != "gpg-pubkey" {
				out = append(out, protocol.Software{Name: n, Version: v})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > protocol.MaxSoftware {
		out = out[:protocol.MaxSoftware]
	}
	return out
}
