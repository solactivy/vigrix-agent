// Package config is the agent's own file: where it reports to, its device id
// and secret. Root-only (0600 in a 0700 directory); the secret is never
// logged. The server URL is set once at enrollment and never changed by the
// server.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// DefaultPath and DefaultStateDir are per OS (paths_*.go): on Linux and macOS
// /etc/vigrix/agent.json, state in /var/lib/vigrix (macOS: /Library/Application
// Support/Vigrix); on Windows both in
// C:\ProgramData\Vigrix, readable by SYSTEM and Administrators only.
const ContainerPath = "/var/lib/vigrix/agent.json"

type Config struct {
	Server   string          `json:"server"`
	DeviceID string          `json:"deviceId"`
	Secret   string          `json:"secret"`
	Kind     string          `json:"kind"`
	Remote   protocol.Config `json:"remote"`
	// Fixes: this device's own administrator allowed approved fixes
	// (`vigrix-agent fixes on`). Set only on the device — like Server, the
	// backend can never change it.
	Fixes bool `json:"fixes,omitempty"`
	// FixesOnly: if set, only these fix actions (`fixes on --only a,b`).
	FixesOnly []string `json:"fixesOnly,omitempty"`
	// Access: this server's administrator allowed Vigrix Access (`vigrix-agent
	// access on`), for these TCP ports. Set only here — Vigrix can't turn it
	// on or widen the ports.
	Access      bool  `json:"access,omitempty"`
	AccessPorts []int `json:"accessPorts,omitempty"`
}

// FixAllowed: whether this device's administrator allows the fix action id.
func (c *Config) FixAllowed(id string) bool {
	if !c.Fixes {
		return false
	}
	if len(c.FixesOnly) == 0 {
		return true
	}
	for _, a := range c.FixesOnly {
		if a == id {
			return true
		}
	}
	return false
}

// ErrNotEnrolled: no config file yet.
var ErrNotEnrolled = errors.New("this device is not enrolled — run the install command from Vigrix (Agents → Add a device)")

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotEnrolled
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", path, err)
	}
	if c.Server == "" || c.Secret == "" || c.DeviceID == "" {
		return nil, fmt.Errorf("%s is incomplete — reinstall the agent", path)
	}
	return &c, nil
}

// Save writes the file atomically: a crash never leaves half a secret.
func Save(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(path, b)
}

// Update changes the file in place: it reads what is there now, lets change
// edit it and writes it back. The running agent and `vigrix-agent fixes`
// both write this file — neither may write back an older copy of the other's
// settings.
func Update(path string, change func(*Config)) (*Config, error) {
	c, err := Load(path)
	if err != nil {
		return nil, err
	}
	change(c)
	if err := Save(path, c); err != nil {
		return nil, err
	}
	return c, nil
}

// PrepareDir creates dir for the agent's own files: 0700 on Linux; on
// Windows (which ignores mode bits) the agent's directory gets an ACL that
// lets only SYSTEM and Administrators in.
func PrepareDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := protectDir(dir); err != nil {
		return fmt.Errorf("could not restrict %s to SYSTEM and Administrators: %w", dir, err)
	}
	return nil
}

// WriteFileAtomic writes b to path with mode 0600, in a 0700 directory.
func WriteFileAtomic(path string, b []byte) error {
	dir := filepath.Dir(path)
	if err := PrepareDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// CheckServer: the Vigrix address the agent will talk to. HTTPS only — plain
// HTTP just for a local development backend, and only when asked for.
func CheckServer(raw string, allowHTTP bool) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("%q is not a server address (expected https://vigrix.example.com)", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("%q: give only the server address, e.g. https://%s", raw, u.Host)
	}
	switch u.Scheme {
	case "https":
	case "http":
		h := u.Hostname()
		if !allowHTTP || !(h == "localhost" || net.ParseIP(h).IsLoopback()) {
			return "", fmt.Errorf("%q: the agent only talks HTTPS (plain HTTP only to localhost, with --allow-http)", raw)
		}
	default:
		return "", fmt.Errorf("%q: the agent only talks HTTPS", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}
