package events

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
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
	if err := os.WriteFile(file, []byte(host.Framed(WindowsScript(1, 1))), 0o600); err != nil {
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

// TestDefenderEICAR: on CI's Windows runner (VIGRIX_CI_EICAR=1), Defender
// scans the EICAR test file — the industry's harmless "virus" — and the
// agent's next look reports the detection. Skipped where Defender can't scan.
func TestDefenderEICAR(t *testing.T) {
	if runtime.GOOS != "windows" || os.Getenv("VIGRIX_CI_EICAR") != "1" {
		t.Skip("writes the EICAR test file and asks Defender to scan it: CI's Windows runner only (VIGRIX_CI_EICAR=1)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	h := host.Real{Timeout: 90 * time.Second}
	st := &State{}
	e := Env{Host: h, Family: "windows", Now: time.Now()}
	if _, _, err := windows(ctx, e, st); err != nil {
		t.Fatalf("first look: %v", err)
	}
	if !st.DefenderLearned {
		t.Skip("no Defender Operational log here")
	}
	// CI points this at a folder Defender doesn't exclude (the runner image excludes its drives).
	dir := os.Getenv("VIGRIX_EICAR_DIR")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// In two halves, so that this source file is not itself a detection.
	eicar := `X5O!P%@AP[4\PZX54(P^)7CC)7}$` + `EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`
	if err := os.WriteFile(filepath.Join(dir, "eicar.com"), []byte(eicar), 0o600); err != nil {
		t.Skipf("Defender took the file away as it was written (real-time protection): %v", err)
	}
	scan := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"Start-MpScan -ScanType CustomScan -ScanPath '"+dir+"'")
	if out, err := scan.CombinedOutput(); err != nil {
		t.Skipf("Defender could not scan here: %v %s", err, out)
	}
	var got []string
	for i := 0; i < 12; i++ {
		ev, _, err := windows(ctx, Env{Host: h, Family: "windows", Now: time.Now()}, st)
		if err != nil {
			t.Fatalf("look: %v", err)
		}
		for _, x := range ev {
			t.Logf("  %+v", x)
			if x.Type == "malware" && strings.Contains(strings.ToUpper(x.Threat), "EICAR") {
				got = append(got, x.Action)
			}
		}
		if len(got) > 0 {
			t.Logf("Defender's EICAR detection reported, action(s) %v", got)
			return
		}
		time.Sleep(5 * time.Second)
	}
	// What Defender itself says, to tell "it found nothing" from "we didn't read it".
	diag := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"Get-MpComputerStatus | Select-Object AMRunningMode,AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureVersion | Format-List; "+
			"Get-MpThreatDetection | Select-Object ThreatID,InitialDetectionTime,ActionSuccess,Resources | Format-List; "+
			"Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 15 | Select-Object Id,RecordId,TimeCreated | Format-Table -AutoSize")
	out, _ := diag.CombinedOutput()
	t.Logf("agent's Defender record now %d; Defender says:\n%s", st.Defender, out)
	found := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"if (Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -FilterXPath '*[System[EventID=1116]]' -MaxEvents 1 -ErrorAction SilentlyContinue) { 'yes' }")
	if b, _ := found.Output(); !strings.Contains(string(b), "yes") {
		t.Skip("Defender itself logged no detection here (exclusions, or a scan that found nothing): nothing the agent could report")
	}
	t.Fatal("Defender logged a detection (1116), but the agent reported none")
}
