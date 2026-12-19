//go:build !windows

package config

var (
	DefaultPath     = "/etc/vigrix/agent.json"
	DefaultStateDir = "/var/lib/vigrix"
)

// protectDir: on Linux and macOS the 0700 directory and 0600 files do it.
func protectDir(string) error { return nil }
