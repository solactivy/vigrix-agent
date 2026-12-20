//go:build !windows

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
)

// binDirs: where commands are looked up, root-owned system directories only.
// On a Mac never /usr/local: Homebrew makes /usr/local/bin writable by the
// user on Intel Macs, and a root agent must not run what a user can replace.
// Everything listed there is on macOS's sealed, read-only system volume.
var binDirs = func() []string {
	if runtime.GOOS == "darwin" {
		return []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/libexec", "/usr/libexec/ApplicationFirewall"}
	}
	return []string{"/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin"}
}()

func lookPath(name string) string {
	for _, d := range binDirs {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

// commandEnv: TZ=UTC so that tools print times the agent reads the same way
// everywhere (macOS's log show prints local time otherwise).
func commandEnv() []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "TZ=UTC"}
}

func prepare(*exec.Cmd) {}

// writable: access(2) with W_OK — for root, no only on a read-only mount
// (the systemd unit's ProtectSystem=strict, or a read-only file system).
func writable(path string) bool { return syscall.Access(path, 2) == nil }
