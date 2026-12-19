package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Services that should never listen beyond the device: databases, caches,
// admin and remote-desktop ports, unencrypted logins. Reachable from the
// network, each is a classic way in.
var risky = map[int]string{
	21: "FTP", 23: "Telnet", 111: "rpcbind", 139: "NetBIOS", 445: "SMB", 873: "rsync", 1433: "SQL Server", 1521: "Oracle",
	2049: "NFS", 2375: "Docker API (no TLS)", 2376: "Docker API", 2379: "etcd", 3306: "MySQL/MariaDB", 3389: "Remote Desktop",
	5432: "PostgreSQL", 5601: "Kibana", 5900: "VNC", 5984: "CouchDB", 6379: "Redis", 8086: "InfluxDB", 8500: "Consul",
	9042: "Cassandra", 9200: "Elasticsearch", 9300: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 11434: "Ollama",
	15672: "RabbitMQ admin", 27017: "MongoDB",
}

// On Windows these listen on every machine and have their own checks or
// belong to the OS (RPC, NetBIOS, file sharing, Remote Desktop → rdp).
var windowsOwn = map[int]bool{135: true, 137: true, 138: true, 139: true, 445: true, 3389: true}

// On a Mac, macOS's own listeners (AirPlay receiver, Continuity, Bonjour,
// launchd holding the sockets of the Sharing services) are not news; Screen
// Sharing's 5900 has its own check (screenshare).
var macOwn = map[string]bool{
	"rapportd": true, "controlcenter": true, "mdnsresponder": true, "sharingd": true, "launchd": true,
	"identityservicesd": true, "airplayxpchelper": true, "remoted": true,
}

// riskyOn: a risky service for this device's OS.
func riskyOn(e *Env, port int) bool {
	if e.Family == "windows" && windowsOwn[port] || e.Family == "macos" && port == 5900 {
		return false
	}
	_, ok := risky[port]
	return ok
}

// PortKey names a port for the baseline: "tcp/5432".
func PortKey(p protocol.ListeningPort) string { return p.Proto + "/" + strconv.Itoa(p.Port) }

func describe(p protocol.ListeningPort) string {
	s := fmt.Sprintf("%d/%s", p.Port, p.Proto)
	if name, ok := risky[p.Port]; ok {
		s = name + " " + s
	}
	if p.Process != "" {
		s += " (" + p.Process + ")"
	}
	return s
}

// Ports: risky services listening beyond loopback fail; other public ports
// that were not there when the agent first looked are a warning.
func Ports(_ context.Context, e *Env) protocol.CheckResult {
	var bad, fresh, public []string
	seen := map[string]bool{}
	for _, p := range e.Listening {
		if !p.Public || seen[PortKey(p)] {
			continue
		}
		seen[PortKey(p)] = true
		public = append(public, describe(p))
		if riskyOn(e, p.Port) {
			bad = append(bad, describe(p))
		} else if e.ExpectedPorts != nil && !e.ExpectedPorts[PortKey(p)] && !osOwnPort(e, p) {
			fresh = append(fresh, describe(p))
		}
	}
	switch {
	case len(bad) > 0:
		return result(protocol.Fail, "Listening beyond this device: %s. Bind it to 127.0.0.1 or allow it only from the addresses that need it.", list(bad, 5))
	case len(fresh) > 0:
		return result(protocol.Warn, "New since the agent started watching: %s.", list(fresh, 5))
	case len(public) == 0:
		return result(protocol.Pass, "Nothing listens beyond this device.")
	}
	return result(protocol.Pass, "Listening beyond this device: %s.", list(public, 8))
}

// osOwnPort: a port the OS hands out or holds itself, never "new" news:
// Windows' RPC range; on a Mac the client range and macOS's own listeners.
func osOwnPort(e *Env, p protocol.ListeningPort) bool {
	switch e.Family {
	case "windows":
		return p.Port >= 49152
	case "macos":
		return p.Port >= 49152 || macOwn[strings.ToLower(p.Process)]
	}
	return false
}
