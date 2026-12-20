package update

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestHelperSleep is not a test: TestInstallOverRunning starts a copy of this
// test binary running it, as a stand-in for the running agent.
func TestHelperSleep(t *testing.T) {
	if os.Getenv("VIGRIX_HELPER_SLEEP") != "1" {
		t.Skip("helper")
	}
	time.Sleep(20 * time.Second)
}

// TestInstallOverRunning: the agent replaces its own binary WHILE it runs —
// on Windows by moving the running .exe aside, elsewhere by renaming over it.
func TestInstallOverRunning(t *testing.T) {
	key := testKey(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "vigrix-agent"+filepath.Ext(self))
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestHelperSleep$")
	cmd.Env = append(os.Environ(), "VIGRIX_HELPER_SLEEP=1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(300 * time.Millisecond)

	if err := Install(release(t, key, "0.4.0", []byte("the new agent")), exe, "0.3.0"); err != nil {
		t.Fatalf("replacing the running agent: %v", err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "the new agent" {
		t.Fatal("not replaced")
	}
	cmd.Process.Kill()
	cmd.Wait()
	CleanOld(exe)
	if _, err := os.Stat(exe + ".old"); !os.IsNotExist(err) {
		t.Error("the old binary was left behind")
	}
}
