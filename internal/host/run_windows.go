//go:build windows

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

// systemRoot: C:\Windows. The service runs as SYSTEM with the system's own
// environment, so %SystemRoot% is the machine's.
func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" && filepath.IsAbs(r) {
		return r
	}
	return `C:\Windows`
}

func binDirs() []string {
	s := filepath.Join(systemRoot(), "System32")
	return []string{s, filepath.Join(s, "WindowsPowerShell", "v1.0"), filepath.Join(s, "OpenSSH"), filepath.Join(s, "wbem")}
}

// lookPath: only programs that ship with Windows, by full name (powershell.exe).
func lookPath(name string) string {
	if !strings.HasSuffix(strings.ToLower(name), ".exe") || strings.ContainsAny(name, `\/:`) {
		return ""
	}
	for _, d := range binDirs() {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// commandEnv: the service's own environment (PowerShell needs SystemRoot,
// ProgramData, TEMP …), with PATH limited to the system directories.
func commandEnv() []string {
	env := []string{"PATH=" + strings.Join(binDirs(), ";")}
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !strings.EqualFold(k, "PATH") {
			env = append(env, kv)
		}
	}
	return env
}

const createNoWindow = 0x08000000

// prepare: no console window flashing up on the user's desktop.
func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// writable: Windows has no read-only sandbox for the agent.
func writable(string) bool { return true }
