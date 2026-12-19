package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func port(p int) protocol.ListeningPort {
	return protocol.ListeningPort{Port: p, Proto: "tcp", Address: "0.0.0.0", Public: true}
}

func TestBaselineLearnsPorts(t *testing.T) {
	s := &State{}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	exp := s.observe([]protocol.ListeningPort{port(22), {Port: 5432, Proto: "tcp", Address: "127.0.0.1"}}, t0)
	if !exp["tcp/22"] || exp["tcp/5432"] {
		t.Fatalf("first look: what is open is expected, loopback is not tracked: %v", exp)
	}
	exp = s.observe([]protocol.ListeningPort{port(22), port(8080)}, t0.Add(time.Hour))
	if exp["tcp/8080"] {
		t.Fatal("a new port is not expected yet")
	}
	exp = s.observe([]protocol.ListeningPort{port(22), port(8080)}, t0.Add(25*time.Hour))
	if !exp["tcp/8080"] {
		t.Fatal("after a day it is learned")
	}
	exp = s.observe([]protocol.ListeningPort{port(22)}, t0.Add(40*24*time.Hour))
	if _, kept := s.Ports["tcp/8080"]; kept || exp["tcp/8080"] {
		t.Fatal("a port gone for a month is forgotten")
	}
}

func TestStateSurvivesAFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	s := loadState(p)
	s.observe([]protocol.ListeningPort{port(22)}, time.Now())
	if err := s.save(p); err != nil {
		t.Fatal(err)
	}
	if got := loadState(p); got.Ports["tcp/22"].Last.IsZero() {
		t.Fatalf("reloaded state lost the port: %+v", got)
	}
}

func TestStatePath(t *testing.T) {
	if p := StatePathFor(config.DefaultPath); p != filepath.Join(config.DefaultStateDir, "state.json") {
		t.Errorf("default: %s", p)
	}
	if p := StatePathFor(filepath.Join("x", "agent.json")); p != filepath.Join("x", "state.json") {
		t.Errorf("custom: %s", p)
	}
	if runtime.GOOS == "linux" {
		if p := StatePathFor(config.DefaultPath); p != "/var/lib/vigrix/state.json" {
			t.Errorf("default on Linux: %s", p)
		}
		if p := StatePathFor(config.ContainerPath); p != "/var/lib/vigrix/state.json" {
			t.Errorf("container: %s", p)
		}
	}
}

// A device at work against a fake backend: it beats, reports, picks up new
// settings, and stops when Vigrix no longer knows it.
func TestRun(t *testing.T) {
	startJitter = 0
	var mu sync.Mutex
	var beats, reports int
	var report protocol.ChecksRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer vgds_s" {
			w.WriteHeader(401)
			return
		}
		switch r.URL.Path {
		case "/api/agent/v1/heartbeat":
			beats++
			json.NewEncoder(w).Encode(protocol.HeartbeatResponse{Config: protocol.Config{HeartbeatSeconds: 45, ChecksEveryMinutes: 30}})
		case "/api/agent/v1/checks":
			reports++
			json.NewDecoder(r.Body).Decode(&report)
			// After the first report the device is removed in Vigrix.
			w.WriteHeader(200)
			w.Write([]byte(`{"opened":1,"reopened":0,"fixed":0,"risk":20}`))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent.json")
	cfg := &config.Config{Server: srv.URL, DeviceID: "dev-1", Secret: "vgds_s", Kind: "server"}
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	m := Machine{Host: &host.Fake{Files: map[string]string{"/etc/os-release": "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n"}}}
	a := &Agent{Machine: m, Config: cfg, ConfigPath: cfgPath, StatePath: filepath.Join(dir, "state.json")}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	// Wait for the first report, then remove the device.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := reports
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	if beats < 1 || reports != 1 {
		t.Fatalf("beats=%d reports=%d", beats, reports)
	}
	if len(report.Checks) == 0 || report.Listening == nil {
		t.Fatalf("report without checks or listening list: %+v", report)
	}
	mu.Unlock()

	saved, _ := config.Load(cfgPath)
	if saved.Remote.HeartbeatSeconds != 45 || saved.Remote.ChecksEveryMinutes != 30 {
		t.Fatalf("new settings not stored: %+v", saved.Remote)
	}

	// The device is removed: the next contact gets unknown_device and the agent stops.
	a.Config.Secret = "vgds_removed"
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
		w.Write([]byte(`{"error":"unknown_device","message":"gone"}`))
	})
	cancel() // end this run; a fresh one meets the removal at once
	<-done

	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if err := a.Run(ctx2); !errors.Is(err, client.ErrUnknownDevice) {
		t.Fatalf("Run after removal = %v, want ErrUnknownDevice", err)
	}
}
