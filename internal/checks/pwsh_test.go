package checks

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
)

// TestPowerShellScriptsParse: every script the agent runs on Windows is valid
// PowerShell. Runs on Windows (Windows PowerShell 5.1, what the agent uses)
// and wherever VIGRIX_PWSH names a PowerShell; skipped otherwise.
func TestPowerShellScriptsParse(t *testing.T) {
	exe := os.Getenv("VIGRIX_PWSH")
	if exe == "" && runtime.GOOS == "windows" {
		exe = "powershell.exe"
	}
	if exe == "" {
		t.Skip("no PowerShell here: set VIGRIX_PWSH to parse the Windows scripts")
	}
	scripts := WindowsScripts()
	scripts["inventory"] = inventory.WindowsScript()
	dir := t.TempDir()
	for name, s := range scripts {
		file := filepath.Join(dir, name+".ps1")
		if err := os.WriteFile(file, []byte(host.Framed(s)), 0o600); err != nil {
			t.Fatal(err)
		}
		parse := `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + file + `', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
		if out, err := exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", parse).CombinedOutput(); err != nil {
			t.Errorf("%s does not parse: %v\n%s", name, err, out)
		}
	}
}
