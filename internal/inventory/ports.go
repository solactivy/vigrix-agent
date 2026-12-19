package inventory

import (
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// A socket line from /proc/net/{tcp,tcp6,udp,udp6}.
type socket struct {
	addr  net.IP
	port  int
	state string
	inode string
}

// parseProcNet reads one /proc/net table. Addresses are hex in the host's
// byte order per 32-bit word (little-endian on amd64 and arm64).
func parseProcNet(b []byte) []socket {
	var out []socket
	lines := strings.Split(string(b), "\n")
	for _, l := range lines[1:] {
		f := strings.Fields(l)
		if len(f) < 10 {
			continue
		}
		ip, port, ok := parseHexAddr(f[1])
		if !ok {
			continue
		}
		out = append(out, socket{addr: ip, port: port, state: f[3], inode: f[9]})
	}
	return out
}

func parseHexAddr(s string) (net.IP, int, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return nil, 0, false
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0, false
	}
	// Each 32-bit word is little-endian.
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		ip[w], ip[w+1], ip[w+2], ip[w+3] = raw[w+3], raw[w+2], raw[w+1], raw[w]
	}
	return ip, int(port), true
}

const (
	tcpListen  = "0A"
	udpUnconn  = "07"
	maxUDPPort = 32768 // above: ephemeral client sockets, not services
)

// Listening: every TCP socket in LISTEN and every bound UDP service socket,
// with the program that owns it. Public = bound beyond loopback.
func Listening(h host.Host) []protocol.ListeningPort {
	owners := socketOwners(h)
	seen := map[string]bool{}
	// Never nil: an empty list is "nothing listens"; JSON null is refused by the backend.
	out := []protocol.ListeningPort{}
	add := func(proto string, s socket) {
		addr := s.addr.String()
		key := proto + " " + addr + " " + strconv.Itoa(s.port)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, protocol.ListeningPort{
			Port: s.port, Proto: proto, Address: addr, Process: owners[s.inode], Public: !s.addr.IsLoopback(),
		})
	}
	for _, t := range []struct{ file, proto, state string }{
		{"/proc/net/tcp", "tcp", tcpListen}, {"/proc/net/tcp6", "tcp", tcpListen},
		{"/proc/net/udp", "udp", udpUnconn}, {"/proc/net/udp6", "udp", udpUnconn},
	} {
		b, err := h.ReadFile(t.file)
		if err != nil {
			continue
		}
		for _, s := range parseProcNet(b) {
			if s.state != t.state || (t.proto == "udp" && s.port >= maxUDPPort) || s.port == 0 {
				continue
			}
			add(t.proto, s)
		}
	}
	sortPorts(out)
	if len(out) > protocol.MaxListening {
		out = out[:protocol.MaxListening]
	}
	return out
}

func sortPorts(out []protocol.ListeningPort) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Address < out[j].Address
	})
}

// socketOwners maps socket inode → program name, from /proc/<pid>/fd links.
func socketOwners(h host.Host) map[string]string {
	owners := map[string]string{}
	pids, err := h.ReadDir("/proc")
	if err != nil {
		return owners
	}
	for _, p := range pids {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		fds, err := h.ReadDir("/proc/" + p.Name() + "/fd")
		if err != nil {
			continue
		}
		comm := ""
		for _, fd := range fds {
			t, err := h.Readlink("/proc/" + p.Name() + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(t, "socket:[") {
				continue
			}
			if comm == "" {
				b, _ := h.ReadFile("/proc/" + p.Name() + "/comm")
				comm = strings.TrimSpace(string(b))
			}
			inode := strings.TrimSuffix(strings.TrimPrefix(t, "socket:["), "]")
			if _, taken := owners[inode]; !taken {
				owners[inode] = comm
			}
		}
	}
	return owners
}

// Processes: the names of running programs (/proc/<pid>/comm), each once.
func Processes(h host.Host) map[string]bool {
	out := map[string]bool{}
	pids, err := h.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, p := range pids {
		if _, err := strconv.Atoi(p.Name()); err != nil {
			continue
		}
		if b, err := h.ReadFile("/proc/" + p.Name() + "/comm"); err == nil {
			out[strings.TrimSpace(string(b))] = true
		}
	}
	return out
}
