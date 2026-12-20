package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
	"github.com/solactivy/vigrix-agent/internal/update"
)

// A device whose owner turned updates on: Vigrix offers 0.9.0 on the
// heartbeat, the agent installs it and stops (ErrUpdated) so its service
// manager starts the new one; it tells Vigrix whether it can update.
func TestRunUpdates(t *testing.T) {
	startJitter = 0
	var mu sync.Mutex
	var sent []protocol.HeartbeatRequest
	offer := &protocol.UpdateOffer{Version: "0.9.0"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/agent/v1/heartbeat":
			var hb protocol.HeartbeatRequest
			json.NewDecoder(r.Body).Decode(&hb)
			sent = append(sent, hb)
			json.NewEncoder(w).Encode(protocol.HeartbeatResponse{Update: offer})
		default:
			w.Write([]byte(`{}`))
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfg := &config.Config{Server: srv.URL, DeviceID: "dev-1", Secret: "vgds_s", Kind: "server"}
	var installed []string
	var fetchErr error
	u := &Updater{
		Supported: true,
		Fetch: func(_ context.Context, v, cur string) (*update.Release, error) {
			if fetchErr != nil {
				return nil, fetchErr
			}
			return &update.Release{Version: v}, nil
		},
		Install: func(r *update.Release) error { installed = append(installed, r.Version); return nil },
	}
	a := &Agent{Machine: Machine{Host: &host.Fake{}}, Config: cfg, ConfigPath: filepath.Join(dir, "agent.json"), StatePath: filepath.Join(dir, "state.json"), Updater: u}
	run := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return a.Run(ctx)
	}

	// A failing download: reported on the next heartbeat, not tried again for 6 hours.
	fetchErr = errors.New("could not download release-manifest.txt: HTTP 404")
	if err := run(); err != nil {
		t.Fatalf("a failed update must not stop the agent: %v", err)
	}
	st := loadState(a.StatePath)
	if st.Update == nil || st.Update.Version != "0.9.0" || !strings.Contains(st.Update.Error, "HTTP 404") || len(installed) != 0 {
		t.Fatalf("after a failed try: %+v %v", st.Update, installed)
	}
	mu.Lock()
	if first := sent[0]; first.Update == nil || !first.Update.Supported || first.Update.Error != "" {
		t.Errorf("before any try: %+v", first.Update)
	}
	mu.Unlock()

	// Six hours later it tries again, and this time it works.
	st.Update.At = time.Now().Add(-7 * time.Hour)
	st.save(a.StatePath)
	fetchErr = nil
	if err := run(); !errors.Is(err, ErrUpdated) {
		t.Fatalf("installed: want ErrUpdated, got %v", err)
	}
	if strings.Join(installed, ",") != "0.9.0" {
		t.Fatalf("installed %v", installed)
	}
	mu.Lock()
	if hb := sent[1]; hb.Update == nil || hb.Update.FailedVersion != "0.9.0" || !strings.Contains(hb.Update.Error, "HTTP 404") {
		t.Errorf("the next heartbeat should say what failed: %+v", hb.Update)
	}
	mu.Unlock()
	// Restarted but still the old version (version.Version is 0.0.0 here): that is an error to report.
	a.afterUpdate(loadState(a.StatePath))
	if st := loadState(a.StatePath); st.Update == nil || !strings.Contains(st.Update.Error, "still runs 0.0.0") {
		t.Fatalf("after a restart into the old version: %+v", st.Update)
	}
}

func TestNoUpdateWhenUnsupportedOrNotNewer(t *testing.T) {
	dir := t.TempDir()
	called := false
	a := &Agent{StatePath: filepath.Join(dir, "state.json"), Updater: &Updater{
		Supported: false, Reason: "Installed before agent 0.3.0",
		Install: func(*update.Release) error { called = true; return nil },
		Fetch:   func(context.Context, string, string) (*update.Release, error) { return &update.Release{}, nil },
	}}
	st := &State{}
	if err := a.maybeUpdate(context.Background(), st, &protocol.UpdateOffer{Version: "0.9.0"}, time.Now()); err != nil || called {
		t.Fatal("updated although this installation can't")
	}
	if s := a.updateStatus(st); s.Supported || s.Reason == "" {
		t.Errorf("status %+v", s)
	}
	a.Updater.Supported = true
	for _, v := range []string{"0.0.0", "", "latest", "../x"} {
		if err := a.maybeUpdate(context.Background(), st, &protocol.UpdateOffer{Version: v}, time.Now()); err != nil || called {
			t.Fatalf("offer %q: updated", v)
		}
	}
	if (&Agent{}).updateStatus(st) != nil {
		t.Error("no updater: say nothing")
	}
}

// Linux: apply-update left an error before this start; the agent reports it.
func TestAfterUpdateReadsApplyResult(t *testing.T) {
	dir := t.TempDir()
	res := update.ResultPath(dir)
	config.WriteFileAtomic(res, []byte(`{"version":"0.9.0","error":"the release is not signed by the Vigrix release key"}`))
	a := &Agent{StatePath: filepath.Join(dir, "state.json"), Updater: &Updater{Supported: true, ResultPath: res}}
	st := &State{Update: &UpdateTry{Version: "0.9.0", At: time.Now()}}
	a.afterUpdate(st)
	if st.Update == nil || !strings.Contains(st.Update.Error, "could not be installed: the release is not signed") {
		t.Fatalf("%+v", st.Update)
	}
	if update.TakeResult(res) != nil {
		t.Error("the result file should be gone")
	}
}
