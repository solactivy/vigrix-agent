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

// Config is everything the backend may change. No commands, no URLs.
type Config struct {
	HeartbeatSeconds   int `json:"heartbeatSeconds"`
	ChecksEveryMinutes int `json:"checksEveryMinutes"`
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
}

type HeartbeatResponse struct {
	Config Config `json:"config"`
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

// ChecksRequest is POST /checks: the whole picture, not a delta.
type ChecksRequest struct {
	Checks    []CheckResult   `json:"checks"`
	Software  []Software      `json:"software,omitempty"`
	Listening []ListeningPort `json:"listening"`
}

type ChecksResponse struct {
	Opened   int `json:"opened"`
	Reopened int `json:"reopened"`
	Fixed    int `json:"fixed"`
	Risk     int `json:"risk"`
}

// Backend limits (parseChecks in the backend): longer lists are refused.
const (
	MaxChecks    = 200
	MaxSoftware  = 2000
	MaxListening = 500
	MaxDetail    = 500
)
