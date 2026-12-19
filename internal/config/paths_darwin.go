//go:build darwin

package config

// On a Mac the config sits where it does on Linux (/etc is /private/etc);
// the state goes where macOS keeps system-wide program data (/var/lib is not
// a macOS directory). Both are root-only: a 0700 directory, 0600 files.
var (
	DefaultPath     = "/etc/vigrix/agent.json"
	DefaultStateDir = "/Library/Application Support/Vigrix"
)

func protectDir(string) error { return nil }
