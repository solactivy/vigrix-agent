// Package protocol is the agent's side of the contract with the backend
// (vigrix-backend src/types/agent.ts, served under /api/agent/v1). Change it
// only together with the backend, and only in ways an older agent still
// understands.
package protocol

// EnrollRequest is POST /enroll.
type EnrollRequest struct {
	Token     string `json:"token"`
	MachineID string `json:"machineId"`
	Hostname  string `json:"hostname"`
	OS        string `json:"os"` // linux | windows | macos
	OSName    string `json:"osName,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Kind      string `json:"kind"` // server | workstation
	Version   string `json:"version"`
}

// Config is everything the backend may change. No commands, no URLs. (Besides
// these intervals, the heartbeat may offer a newer version: HeartbeatResponse.Update.)
type Config struct {
	HeartbeatSeconds   int `json:"heartbeatSeconds"`
	ChecksEveryMinutes int `json:"checksEveryMinutes"`
	// EventsEverySeconds: how often to send events (0: the default, a minute).
	EventsEverySeconds int `json:"eventsEverySeconds,omitempty"`
}

type EnrollResponse struct {
	DeviceID string `json:"deviceId"`
	Secret   string `json:"secret"`
	Config   Config `json:"config"`
}

// HeartbeatRequest is POST /heartbeat, every minute.
type HeartbeatRequest struct {
	Version string `json:"version"`
	OSName  string `json:"osName,omitempty"`
	// Update: whether this installation can update itself, and how the last try went (0.3.0+).
	Update *UpdateStatus `json:"update,omitempty"`
	// Fixes: whether this device's own administrator allowed fixes, and the
	// fix actions this build knows (0.5.0+). Always sent: false + [] means none.
	Fixes *FixesStatus `json:"fixes,omitempty"`
	// Access: Vigrix Access on this server (0.6.0+, Linux): allowed here or
	// not, the ports, the public key, what went wrong and who connected.
	Access *AccessStatus `json:"access,omitempty"`
}

// AccessStatus: what Vigrix needs to know about the tunnel. Ports and
// Handshakes are never nil.
type AccessStatus struct {
	Enabled bool `json:"enabled"`
	// Ports: the TCP ports the tunnel reaches — chosen on this server only.
	Ports []int `json:"ports"`
	// PublicKey: the server's WireGuard public key; the private key stays here.
	PublicKey  string            `json:"publicKey,omitempty"`
	Error      string            `json:"error,omitempty"`
	Handshakes []AccessHandshake `json:"handshakes"`
}

// AccessHandshake: a person's device (by its public key) and its last handshake (RFC 3339).
type AccessHandshake struct {
	PublicKey string `json:"publicKey"`
	At        string `json:"at"`
}

// FixesStatus: what Vigrix needs before it offers a fix. Actions is never nil.
type FixesStatus struct {
	Enabled bool     `json:"enabled"`
	Actions []string `json:"actions"`
}

// UpdateStatus: what Vigrix shows next to the device's automatic-update switch.
type UpdateStatus struct {
	Supported bool `json:"supported"`
	// Reason: why not, when it can't (installed before 0.3.0, Docker, run by hand).
	Reason string `json:"reason,omitempty"`
	// FailedVersion / Error: the last try that did not work. The agent tries a version again after 6 hours.
	FailedVersion string `json:"failedVersion,omitempty"`
	Error         string `json:"error,omitempty"`
}

type HeartbeatResponse struct {
	Config Config `json:"config"`
	// Update: a newer release to install — only when automatic updates are on for this
	// device. Just a version: the agent fetches it from its own repository's GitHub
	// release and installs it only if the release key signed it (internal/update).
	Update *UpdateOffer `json:"update,omitempty"`
	// Fixes: an approved fix to apply (at most one) — only when this device
	// allowed fixes and Vigrix's active response is on. Just ids: the agent
	// runs only actions compiled into it (internal/fixes), never a command.
	Fixes []FixOffer `json:"fixes,omitempty"`
	// Access: the tunnel this server should have — only when its
	// administrator allowed Access here. Absent: no tunnel (the agent takes it
	// down). Public keys, addresses and relay endpoints only, each checked
	// (access.Check); the ports come from this server's config, never from here.
	Access *AccessOffer `json:"access,omitempty"`
}

// AccessOffer: the server's own tunnel address and the people's devices that may connect.
type AccessOffer struct {
	Address string       `json:"address"`
	Peers   []AccessPeer `json:"peers"`
}

// AccessPeer: one person's device.
type AccessPeer struct {
	// Name: whose device, in words ("Andreas (MacBook)") — only shown by `access status`.
	Name      string `json:"name,omitempty"`
	PublicKey string `json:"publicKey"`
	// Address: the device's tunnel address (one /32).
	Address string `json:"address"`
	// Endpoint: host:port on the Vigrix relay, paired with this device.
	Endpoint string `json:"endpoint"`
}

// FixOffer: the fix's id in Vigrix, and which of the agent's own actions it is.
type FixOffer struct {
	ID     string `json:"id"`
	Action string `json:"action"`
}

// Results of a fix (POST /fixes/:id/result).
const (
	FixApplied    = "applied"     // done, and the check passes on the device
	FixFailed     = "failed"      // nothing changed
	FixRolledBack = "rolled-back" // changed, then undone
)

// FixResultRequest is POST /fixes/:id/result, once, after POST /fixes/:id/start.
type FixResultRequest struct {
	Status string `json:"status"`
	// Detail: one sentence for a person (≤ 500).
	Detail string `json:"detail"`
	// Log: what the agent did, step by step (≤ 50 lines). Never nil.
	Log []string `json:"log"`
}

type UpdateOffer struct {
	Version string `json:"version"`
}

// Status of one check.
const (
	Pass    = "pass"
	Fail    = "fail"
	Warn    = "warn"
	Skipped = "skipped"
)

// CheckResult is one check. For catalogue ids the backend uses its own title
// and group; the agent's own checks must carry both.
type CheckResult struct {
	ID     string `json:"id"`
	Group  string `json:"group,omitempty"`
	Title  string `json:"title,omitempty"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type Software struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// ListeningPort is a socket waiting for connections on the device.
type ListeningPort struct {
	Port    int    `json:"port"`
	Proto   string `json:"proto"` // tcp | udp
	Address string `json:"address"`
	Process string `json:"process,omitempty"`
	// Public: bound beyond loopback, so reachable from the network (firewall permitting).
	Public bool `json:"public"`
}

// Container is a Docker container on the host and how it runs — enough to tell
// whether it holds dangerous power over the host (privileged, the Docker socket
// mounted, or the host network). Read-only: the agent never controls Docker.
type Container struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Image       string `json:"image"`
	Privileged  bool   `json:"privileged"`
	SocketMount bool   `json:"socketMount"`
	HostNetwork bool   `json:"hostNetwork"`
	// Reasons: human labels for why it counts as privileged
	// ("--privileged", "Docker socket mounted", "host network").
	Reasons []string `json:"reasons,omitempty"`
	// Ports: what it exposes, published ones first (at most 50).
	Ports []ContainerPort `json:"ports,omitempty"`
	// Project: its Docker Compose project, when it has one.
	Project string `json:"project,omitempty"`
}

// ContainerPort: a port of a container. Published: the host port it is
// reachable on (0: not published); Address: the host address it is bound to.
type ContainerPort struct {
	Port      int    `json:"port"`
	Published int    `json:"published,omitempty"`
	Proto     string `json:"proto"`
	Address   string `json:"address,omitempty"`
}

// Dangerous: the container holds host-level power — a break-out from it is a
// break-out onto the host. The backend decides the same way (agentChecks.ts).
func (c Container) Dangerous() bool { return c.Privileged || c.SocketMount || c.HostNetwork }

// ChecksRequest is POST /checks: the whole picture, not a delta.
type ChecksRequest struct {
	Checks    []CheckResult   `json:"checks"`
	Software  []Software      `json:"software,omitempty"`
	Listening []ListeningPort `json:"listening"`
	// System: disks, memory and uptime, for the device's System tab (0.4.0+).
	System *SystemInfo `json:"system,omitempty"`
	// Containers: the running Docker containers on this host (0.5.0+, Linux).
	// Absent (nil): the agent could not look (no Docker, or the container
	// image) — Vigrix keeps what it knew. An empty list: Docker runs nothing,
	// so every container Vigrix knew on this host has stopped.
	Containers *[]Container `json:"containers,omitempty"`
}

// SystemInfo is shown on the device as it is; the disk-space check judges the disks.
type SystemInfo struct {
	Disks  []Disk  `json:"disks"`
	Memory *Memory `json:"memory,omitempty"`
	// BootedAt: when the device last started (RFC 3339, UTC).
	BootedAt string `json:"bootedAt,omitempty"`
}

// Disk is one local file system, in bytes. Used + Avail can be less than
// Total: the root reserve of ext4 counts as neither.
type Disk struct {
	Mount string `json:"mount"` // "/", "/var", "C:", "the startup disk"
	Total uint64 `json:"total"`
	Used  uint64 `json:"used"`
	Avail uint64 `json:"avail"`
}

// Memory in bytes. Available: what programs can still get without swapping.
// Swap: the swap space (Windows: the page files).
type Memory struct {
	Total     uint64 `json:"total"`
	Available uint64 `json:"available"`
	SwapTotal uint64 `json:"swapTotal,omitempty"`
	SwapUsed  uint64 `json:"swapUsed,omitempty"`
}

type ChecksResponse struct {
	Opened   int `json:"opened"`
	Reopened int `json:"reopened"`
	Fixed    int `json:"fixed"`
	Risk     int `json:"risk"`
}

// Event kinds (POST /events).
const (
	LoginFailed  = "login-failed"
	Login        = "login"
	AdminAdded   = "admin-added"
	AdminRemoved = "admin-removed"
	// Malware: the antivirus on the device found something (Microsoft
	// Defender, ClamAV). One event per detection and look.
	Malware = "malware"
)

// What the antivirus did about a detection.
const (
	ActionDetected    = "detected" // nothing yet, or nothing it reports
	ActionQuarantined = "quarantined"
	ActionRemoved     = "removed"
	ActionCleaned     = "cleaned"
	ActionBlocked     = "blocked"
	ActionAllowed     = "allowed" // someone allowed it: it stays
	ActionFailed      = "failed"  // it tried and could not
)

// Event is one thing that happened. Which fields are set depends on Type:
// login-failed (Source, Count, Users, Service, At..Last), login (User,
// Source, Service, Method), admin-added / admin-removed (User, Group),
// malware (Product, Threat, Path, Action, Detection, Severity, User, Count:
// how many files).
type Event struct {
	Type    string   `json:"type"`
	At      string   `json:"at"`
	Last    string   `json:"last,omitempty"`
	Count   int      `json:"count,omitempty"`
	Service string   `json:"service,omitempty"` // ssh | rdp | network
	Source  string   `json:"source,omitempty"`
	User    string   `json:"user,omitempty"`
	Users   []string `json:"users,omitempty"`
	Method  string   `json:"method,omitempty"`
	Group   string   `json:"group,omitempty"`
	// malware
	Product   string `json:"product,omitempty"`   // Microsoft Defender, ClamAV
	Threat    string `json:"threat,omitempty"`    // the product's name for it
	Path      string `json:"path,omitempty"`      // the file (the first, when several)
	Action    string `json:"action,omitempty"`    // Action*
	Detection string `json:"detection,omitempty"` // the product's id for this detection, when it has one
	Severity  string `json:"severity,omitempty"`  // the product's own rating (Severe, High …)
}

// EventsRequest is POST /events: what happened since the last batch.
type EventsRequest struct {
	Events []Event `json:"events"`
}

type EventsResponse struct {
	Accepted int `json:"accepted"`
	Alerts   int `json:"alerts"`
}

// Backend limits (parseChecks in the backend): longer lists are refused.
const (
	MaxChecks     = 200
	MaxSoftware   = 2000
	MaxListening  = 500
	MaxDetail     = 500
	MaxEvents     = 500
	MaxDisks      = 50
	MaxContainers = 500
)
