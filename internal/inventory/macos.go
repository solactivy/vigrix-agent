package inventory

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/plist"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// MacInfo is what a Mac says about itself (sw_vers).
type MacInfo struct {
	Version string // 26.3, 15.7.2, 10.15.7
	Build   string // 25D125
}

// macNames: the name Apple gives each major version.
var macNames = map[string]string{
	"10.15": "Catalina", "11": "Big Sur", "12": "Monterey", "13": "Ventura", "14": "Sonoma", "15": "Sequoia", "26": "Tahoe",
	"27": "Golden Gate",
}

// Major: "26", "15" — or "10.15" for the versions before 11.
func (m MacInfo) Major() string {
	p := strings.Split(m.Version, ".")
	if len(p) >= 2 && p[0] == "10" {
		return "10." + p[1]
	}
	return p[0]
}

// PrettyName: "macOS Tahoe 26.3".
func (m MacInfo) PrettyName() string {
	if m.Version == "" {
		return "macOS"
	}
	if n := macNames[m.Major()]; n != "" {
		return "macOS " + n + " " + m.Version
	}
	return "macOS " + m.Version
}

// ReadMac: the macOS version, from sw_vers.
func ReadMac(ctx context.Context, h host.Host) (MacInfo, error) {
	out, err := h.Run(ctx, "sw_vers")
	if err != nil {
		return MacInfo{}, fmt.Errorf("sw_vers: %w", err)
	}
	var m MacInfo
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "ProductVersion":
			m.Version = strings.TrimSpace(v)
		case "BuildVersion":
			m.Build = strings.TrimSpace(v)
		}
	}
	if m.Version == "" {
		return m, errors.New("sw_vers printed no ProductVersion")
	}
	return m, nil
}

var reUUID = regexp.MustCompile(`"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"`)

// MacMachineID: the Mac's hardware UUID (IOPlatformUUID), which stays the
// same across reinstalls of macOS, like /etc/machine-id on Linux.
func MacMachineID(ctx context.Context, h host.Host) (string, error) {
	out, err := h.Run(ctx, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice")
	if err != nil {
		return "", fmt.Errorf("ioreg: %w", err)
	}
	m := reUUID.FindSubmatch(out)
	if m == nil {
		return "", errors.New("ioreg showed no IOPlatformUUID")
	}
	return strings.ToLower(string(m[1])), nil
}

// MacHostname: the Mac's local network name ("Annas-MacBook-Pro"), else the kernel's.
func MacHostname(ctx context.Context, h host.Host) string {
	if out, err := h.Run(ctx, "scutil", "--get", "LocalHostName"); err == nil {
		if n := strings.TrimSpace(string(out)); n != "" {
			return n
		}
	}
	n, _ := os.Hostname()
	return strings.TrimSuffix(n, ".local")
}

// ── listening ports ─────────────────────────────────────────────────────────

// macMaxUDPPort: from here up, macOS hands out ports to client sockets.
const macMaxUDPPort = 49152

// MacListening: TCP sockets in LISTEN and bound UDP service sockets, with the
// program that owns each (lsof, which sees every process when run as root).
func MacListening(ctx context.Context, h host.Host) []protocol.ListeningPort {
	b, err := h.Run(ctx, "lsof", "-nP", "-w", "+c", "0", "-iTCP", "-sTCP:LISTEN", "-iUDP", "-F", "pctPn")
	var ee *host.ExitError
	if err != nil && !errors.As(err, &ee) {
		slog.Warn("could not list the listening ports", "err", err)
		return []protocol.ListeningPort{}
	}
	// lsof exits 1 when nothing matched, or when some file could not be
	// looked at: what it printed is still right.
	return parseLsof(b)
}

// parseLsof reads lsof's field output (-F pctPn): a "p" line starts a
// process, "c" names it, "f" starts one of its files, then "t" (IPv4 or
// IPv6), "P" (TCP or UDP) and "n" (the address).
func parseLsof(b []byte) []protocol.ListeningPort {
	out := []protocol.ListeningPort{}
	seen := map[string]bool{}
	var cmd, family, proto, name string
	flush := func() {
		defer func() { family, proto, name = "", "", "" }()
		if name == "" || strings.Contains(name, "->") { // a connected socket, not a service
			return
		}
		i := strings.LastIndexByte(name, ':')
		if i < 0 {
			return
		}
		port, err := strconv.Atoi(name[i+1:])
		if err != nil || port == 0 {
			return
		}
		p := strings.ToLower(proto)
		if p != "tcp" && p != "udp" || (p == "udp" && port >= macMaxUDPPort) {
			return
		}
		addr, loopback := lsofAddr(name[:i], family)
		key := p + " " + addr + " " + strconv.Itoa(port)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, protocol.ListeningPort{Port: port, Proto: p, Address: addr, Process: cmd, Public: !loopback})
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			continue
		}
		v := l[1:]
		switch l[0] {
		case 'p':
			flush()
			cmd = ""
		case 'c':
			cmd = v
		case 'f':
			flush()
		case 't':
			family = v
		case 'P':
			proto = v
		case 'n':
			name = v
		}
	}
	flush()
	sortPorts(out)
	if len(out) > protocol.MaxListening {
		out = out[:protocol.MaxListening]
	}
	return out
}

// lsofAddr: "*" → every address of the family; "[::1]" → ::1. A zone on the
// loopback interface (fe80::1%lo0) counts as loopback.
func lsofAddr(a, family string) (string, bool) {
	a = strings.TrimSuffix(strings.TrimPrefix(a, "["), "]")
	if a == "*" {
		if family == "IPv6" {
			return "::", false
		}
		return "0.0.0.0", false
	}
	ip, zone, _ := strings.Cut(a, "%")
	if zone == "lo0" {
		return a, true
	}
	if p := net.ParseIP(ip); p != nil {
		return p.String(), p.IsLoopback()
	}
	return a, false
}

// MacProcesses: the names of running programs, lower case, each once.
func MacProcesses(ctx context.Context, h host.Host) map[string]bool {
	out := map[string]bool{}
	b, err := h.Run(ctx, "ps", "-axo", "comm=")
	if err != nil {
		slog.Warn("could not list the running programs", "err", err)
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out[strings.ToLower(path.Base(l))] = true
		}
	}
	return out
}

// ── software ────────────────────────────────────────────────────────────────

// Where apps are installed for everyone. Apple's own apps (/System/Applications)
// come with macOS and its version.
var macAppGlobs = []string{"/Applications/*.app", "/Applications/*/*.app", "/Library/Application Support/*/*.app"}

// MacSoftware: the installed apps, by name and version, from each app's Info.plist.
func MacSoftware(ctx context.Context, h host.Host) []protocol.Software {
	var out []protocol.Software
	seen := map[string]bool{}
	for _, g := range macAppGlobs {
		apps, _ := h.Glob(g)
		for _, app := range apps {
			d, err := plist.Read(ctx, h, app+"/Contents/Info.plist")
			if err != nil {
				continue
			}
			name := d.String("CFBundleName")
			if name == "" || strings.HasPrefix(name, "$(") {
				name = strings.TrimSuffix(path.Base(app), ".app")
			}
			version := d.String("CFBundleShortVersionString")
			if version == "" {
				version = d.String("CFBundleVersion")
			}
			if k := name + "\t" + version; !seen[k] {
				seen[k] = true
				out = append(out, protocol.Software{Name: name, Version: version})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if len(out) > protocol.MaxSoftware {
		out = out[:protocol.MaxSoftware]
	}
	return out
}

// ── administrators ──────────────────────────────────────────────────────────

// MacAdmins: the members of the admin group except root (always one), and
// accounts with user id 0 besides root. From Directory Services (dscl): on a
// Mac /etc/passwd and /etc/group are only used in single-user mode.
func MacAdmins(ctx context.Context, h host.Host) (admins, uid0 []string, err error) {
	out, err := h.Run(ctx, "dscl", ".", "-read", "/Groups/admin", "GroupMembership")
	if err != nil {
		return nil, nil, fmt.Errorf("dscl (admin group): %w", err)
	}
	set := map[string]bool{}
	for _, l := range strings.Split(string(out), "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "GroupMembership:")
		if !ok {
			continue
		}
		for _, u := range strings.Fields(v) {
			if u != "root" {
				set[u] = true
			}
		}
	}
	for u := range set {
		admins = append(admins, u)
	}
	sort.Strings(admins)
	users, err := h.Run(ctx, "dscl", ".", "-list", "/Users", "UniqueID")
	if err != nil {
		return nil, nil, fmt.Errorf("dscl (user ids): %w", err)
	}
	for _, l := range strings.Split(string(users), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 && f[1] == "0" && f[0] != "root" {
			uid0 = append(uid0, f[0])
		}
	}
	sort.Strings(uid0)
	return admins, uid0, nil
}
