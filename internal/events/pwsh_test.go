package events

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
)

// TestWindowsScriptParses: the events script is valid Windows PowerShell 5.1
// (on Windows, or wherever VIGRIX_PWSH names a PowerShell).
func TestWindowsScriptParses(t *testing.T) {
	exe := os.Getenv("VIGRIX_PWSH")
	if exe == "" && runtime.GOOS == "windows" {
		exe = "powershell.exe"
	}
	if exe == "" {
		t.Skip("no PowerShell here: set VIGRIX_PWSH to parse the Windows script")
	}
	file := filepath.Join(t.TempDir(), "events.ps1")
	if err := os.WriteFile(file, []byte(host.Framed(WindowsScript(1))), 0o600); err != nil {
		t.Fatal(err)
	}
	parse := `$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('` + file + `', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.ToString() }; exit 1 }`
	if out, err := exec.Command(exe, "-NoProfile", "-NonInteractive", "-Command", parse).CombinedOutput(); err != nil {
		t.Fatalf("the events script does not parse: %v\n%s", err, out)
	}
}

// TestWindowsScriptRuns: on a real Windows (CI's runner, as administrator)
// the script reads the Security log and Administrators and the agent can
// decode what it prints — the first look and a look back over the last records.
func TestWindowsScriptRuns(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("reads the real Security log: Windows only")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := host.Real{Timeout: 90 * time.Second}
	st := &State{}
	e := Env{Host: h, Family: "windows", Now: time.Now()}
	_, admins, err := windows(ctx, e, st)
	if err != nil {
		t.Fatalf("first look: %v", err)
	}
	t.Logf("Security log ends at record %d; Administrators %v", st.WinRecord, admins)
	if st.WinRecord == 0 {
		t.Skip("the Security log could not be read here (not elevated?)")
	}
	st.WinRecord -= 2000 // look back: whatever sign-ins the runner had
	if st.WinRecord < 1 {
		st.WinRecord = 1
	}
	ev, admins, err := windows(ctx, e, st)
	if err != nil {
		t.Fatalf("look back: %v", err)
	}
	if len(admins) == 0 {
		t.Error("no member of Administrators read")
	}
	for _, x := range ev {
		t.Logf("  %+v", x)
	}
}
