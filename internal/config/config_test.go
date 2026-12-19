package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCheckServer(t *testing.T) {
	ok := map[string]string{
		"https://vigrix.kern.awagenta.ai":   "https://vigrix.kern.awagenta.ai",
		"https://vigrix.kern.awagenta.ai/ ": "https://vigrix.kern.awagenta.ai",
		"https://example.com:8443":          "https://example.com:8443",
	}
	for in, want := range ok {
		if got, err := CheckServer(in, false); err != nil || got != want {
			t.Errorf("CheckServer(%q) = %q, %v", in, got, err)
		}
	}
	for _, bad := range []string{"http://example.com", "ftp://example.com", "example.com", "https://u:p@example.com", "https://example.com/api", "https://example.com?x=1", ""} {
		if _, err := CheckServer(bad, false); err == nil {
			t.Errorf("CheckServer(%q) should fail", bad)
		}
	}
	if _, err := CheckServer("http://localhost:3007", true); err != nil {
		t.Errorf("http to localhost with allowHTTP: %v", err)
	}
	if _, err := CheckServer("http://10.0.0.5:3007", true); err == nil {
		t.Error("http beyond localhost must fail even with allowHTTP")
	}
}

func TestSaveLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vigrix", "agent.json")
	if _, err := Load(p); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("Load before Save: %v", err)
	}
	c := &Config{Server: "https://x.example", DeviceID: "dev-abc", Secret: "vgds_secret", Kind: "server"}
	if err := Save(p, c); err != nil {
		t.Fatal(err)
	}
	// Windows has no mode bits: there the agent's directory gets an ACL (paths_windows.go).
	if runtime.GOOS != "windows" {
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("file mode %v, want 0600", fi.Mode().Perm())
		}
		di, _ := os.Stat(filepath.Dir(p))
		if di.Mode().Perm() != 0o700 {
			t.Fatalf("dir mode %v, want 0700", di.Mode().Perm())
		}
	}
	got, err := Load(p)
	if err != nil || *got != *c {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	os.WriteFile(p, []byte(`{"server":"https://x"}`), 0o600)
	if _, err := Load(p); err == nil {
		t.Fatal("incomplete config should fail")
	}
}
