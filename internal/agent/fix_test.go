package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/fixes"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

const dropIn = "/etc/ssh/sshd_config.d/00-vigrix.conf"

// vigrix: a fake backend that records what the agent says about fixes.
type vigrix struct {
	mu        sync.Mutex
	calls     []string // "start fix-1", "heartbeat", "result fix-1"
	results   []protocol.FixResultRequest
	beatFails bool // the heartbeat answers 503 (Vigrix unreachable after the change)
	startCode int  // answer to start (0: 200)
	resultBad bool // the result answers 503 once
	srv       *httptest.Server
}

func newVigrix(t *testing.T) *vigrix {
	v := &vigrix{}
	v.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v.mu.Lock()
		defer v.mu.Unlock()
		p := strings.TrimPrefix(r.URL.Path, "/api/agent/v1")
		switch {
		case p == "/heartbeat":
			v.calls = append(v.calls, "heartbeat")
			if v.beatFails {
				w.WriteHeader(503)
				return
			}
			w.Write([]byte(`{"config":{"heartbeatSeconds":60,"checksEveryMinutes":15}}`))
		case strings.HasSuffix(p, "/start"):
			v.calls = append(v.calls, "start "+strings.Split(p, "/")[2])
			if v.startCode != 0 {
				w.WriteHeader(v.startCode)
				w.Write([]byte(`{"error":"not_allowed","message":"Fixes are no longer allowed on this device"}`))
				return
			}
			w.Write([]byte(`{}`))
		case strings.HasSuffix(p, "/result"):
			v.calls = append(v.calls, "result "+strings.Split(p, "/")[2])
			if v.resultBad {
				v.resultBad = false
				w.WriteHeader(503)
				return
			}
			var res protocol.FixResultRequest
			json.NewDecoder(r.Body).Decode(&res)
			v.results = append(v.results, res)
			w.Write([]byte(`{}`))
		default:
			w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(v.srv.Close)
	return v
}

func (v *vigrix) seen() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string(nil), v.calls...)
}

// sshDevice: a Linux machine where ssh-keys-only can be applied, with fixes allowed on it.
func sshDevice(t *testing.T, v *vigrix) (*Agent, *host.Fake, *host.FakeWriter) {
	f := &host.Fake{
		Files: map[string]string{
			"/etc/ssh/sshd_config":             "Include /etc/ssh/sshd_config.d/*.conf\n",
			"/etc/passwd":                      "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
			"/etc/group":                       "sudo:x:27:alice\n",
			"/home/alice/.ssh/authorized_keys": "ssh-ed25519 AAAA alice\n",
		},
		Commands: map[string]string{"systemctl --version": "systemd 255", "sshd -T": "passwordauthentication yes\npermitrootlogin yes\n", "sshd -t": "", "systemctl reload ssh": ""},
	}
	w := &host.FakeWriter{F: f, Effects: map[string]host.Effect{
		"systemctl reload ssh": {Commands: map[string]string{"sshd -T": "passwordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin prohibit-password\n"}},
	}}
	dir := t.TempDir()
	cfg := &config.Config{Server: v.srv.URL, DeviceID: "dev-1", Secret: "vgds_s", Kind: "server", Fixes: true}
	cfgPath := filepath.Join(dir, "agent.json")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	a := &Agent{Machine: Machine{Host: f, OS: "linux"}, Config: cfg, ConfigPath: cfgPath, StatePath: filepath.Join(dir, "state.json"), Fixes: fixes.NewKitFor(f, w, "linux")}
	return a, f, w
}

var offerSSH = []protocol.FixOffer{{ID: "fix-1", Action: "ssh-keys-only"}}

func fixClient(a *Agent) *client.Client { return client.New(a.Config.Server, a.Config.Secret) }

func TestFixApplied(t *testing.T) {
	v := newVigrix(t)
	a, f, _ := sshDevice(t, v)
	st := &State{}
	if err := a.fixTurn(context.Background(), fixClient(a), st, offerSSH); err != nil {
		t.Fatal(err)
	}
	if want := []string{"start fix-1", "heartbeat", "result fix-1"}; !reflect.DeepEqual(v.seen(), want) {
		t.Fatalf("calls %v, want %v", v.seen(), want)
	}
	res := v.results[0]
	if res.Status != protocol.FixApplied || res.Log == nil || !strings.Contains(strings.Join(res.Log, "\n"), "Vigrix still reachable after the change") {
		t.Fatalf("result %+v", res)
	}
	if _, there := f.Files[dropIn]; !there || st.Fix != nil || !st.fixDone("fix-1") {
		t.Fatalf("drop-in written %v, state %+v", f.Files[dropIn] != "", st)
	}
	// Offered again (a lost answer, say): never a second run.
	if err := a.fixTurn(context.Background(), fixClient(a), st, offerSSH); err != nil || len(v.seen()) != 3 {
		t.Fatalf("a finished fix ran again: %v %v", v.seen(), err)
	}
}

// Nothing happens, and nothing is said to Vigrix, unless the device's own administrator allows it.
func TestFixNeedsTheDevicesConsent(t *testing.T) {
	cases := map[string]func(a *Agent){
		"fixes off on the device": func(a *Agent) { a.Config.Fixes = false },
		"not on the --only list":  func(a *Agent) { a.Config.FixesOnly = []string{"fw-on"} },
		"an action it doesn't know": func(a *Agent) {
			offerSSH[0].Action = "rm-rf"
			t.Cleanup(func() { offerSSH[0].Action = "ssh-keys-only" })
		},
		"no kit (the Docker agent)": func(a *Agent) { a.Fixes = nil },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			v := newVigrix(t)
			a, _, w := sshDevice(t, v)
			setup(a)
			if err := a.fixTurn(context.Background(), fixClient(a), &State{}, offerSSH); err != nil {
				t.Fatal(err)
			}
			if len(v.seen()) != 0 || len(w.Ran) != 0 {
				t.Fatalf("calls %v, changes %v", v.seen(), w.Ran)
			}
		})
	}
}

func TestFixStartRefused(t *testing.T) {
	v := newVigrix(t)
	v.startCode = 409
	a, _, w := sshDevice(t, v)
	st := &State{}
	a.fixTurn(context.Background(), fixClient(a), st, offerSSH)
	if len(w.Ran) != 0 || st.Fix != nil || !st.fixDone("fix-1") {
		t.Fatalf("refused start: changes %v, state %+v", w.Ran, st)
	}
}

// The dead-man switch: after the change Vigrix doesn't answer — the change is undone by itself.
func TestFixUndoneWhenVigrixIsUnreachable(t *testing.T) {
	confirmWithin, confirmEvery = 150*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { confirmWithin, confirmEvery = 2*time.Minute, 10*time.Second })
	v := newVigrix(t)
	v.beatFails = true
	a, f, _ := sshDevice(t, v)
	st := &State{}
	if err := a.fixTurn(context.Background(), fixClient(a), st, offerSSH); err != nil {
		t.Fatal(err)
	}
	if _, there := f.Files[dropIn]; there {
		t.Fatal("the change must be undone when Vigrix can't be reached")
	}
	if len(v.results) != 1 || v.results[0].Status != protocol.FixRolledBack || !strings.Contains(v.results[0].Detail, "could not reach Vigrix") {
		t.Fatalf("results %+v", v.results)
	}
}

// Stopped halfway (power cut while applying): the next start undoes and reports.
func TestFixResumedAfterACrash(t *testing.T) {
	v := newVigrix(t)
	a, f, _ := sshDevice(t, v)
	f.Files[dropIn] = "# Written by the Vigrix agent (fix ssh-keys-only).\nPasswordAuthentication no\n"
	st := &State{Fix: &FixRun{ID: "fix-9", Action: "ssh-keys-only", Phase: phaseApplying,
		Backup: fixes.Backup{Files: map[string]fixes.SavedFile{dropIn: {Absent: true}}}}}
	if err := a.fixTurn(context.Background(), fixClient(a), st, nil); err != nil {
		t.Fatal(err)
	}
	if _, there := f.Files[dropIn]; there {
		t.Fatal("a fix stopped halfway must be undone")
	}
	if len(v.results) != 1 || v.results[0].Status != protocol.FixRolledBack || st.Fix != nil || !st.fixDone("fix-9") {
		t.Fatalf("results %+v, state %+v", v.results, st.Fix)
	}
	// Stopped before the first change: reported as not applied, nothing undone.
	st = &State{Fix: &FixRun{ID: "fix-10", Action: "ssh-keys-only", Phase: phaseStarting}}
	a.fixTurn(context.Background(), fixClient(a), st, nil)
	if last := v.results[len(v.results)-1]; last.Status != protocol.FixFailed {
		t.Fatalf("result %+v", last)
	}
}

// A result Vigrix didn't get is kept and sent at the next turn; no new fix starts meanwhile.
func TestFixResultIsKeptUntilDelivered(t *testing.T) {
	v := newVigrix(t)
	v.resultBad = true
	a, _, _ := sshDevice(t, v)
	st := &State{}
	a.fixTurn(context.Background(), fixClient(a), st, offerSSH)
	if st.Fix == nil || st.Fix.Phase != phaseReporting || len(v.results) != 0 {
		t.Fatalf("an undelivered result must wait in the state: %+v", st.Fix)
	}
	a.fixTurn(context.Background(), fixClient(a), st, []protocol.FixOffer{{ID: "fix-2", Action: "ssh-keys-only"}})
	if len(v.results) != 1 || v.results[0].Status != protocol.FixApplied || st.Fix != nil {
		t.Fatalf("results %+v", v.results)
	}
	for _, c := range v.seen() {
		if c == "start fix-2" {
			t.Fatal("a second fix started before the first one's result was delivered")
		}
	}
}

func TestFixesStatusAndConsent(t *testing.T) {
	v := newVigrix(t)
	a, _, _ := sshDevice(t, v)
	if s := a.fixesStatus(); !s.Enabled || len(s.Actions) != 3 {
		t.Fatalf("status %+v", s)
	}
	// `vigrix-agent fixes off` writes the file; the agent reads it before the next heartbeat.
	if _, err := config.Update(a.ConfigPath, func(c *config.Config) { c.Fixes = false }); err != nil {
		t.Fatal(err)
	}
	a.refreshConsent()
	if s := a.fixesStatus(); s.Enabled {
		t.Fatal("fixes off on the device must say so at the next heartbeat")
	}
	a.Fixes = nil
	if s := a.fixesStatus(); s.Enabled || s.Actions == nil || len(s.Actions) != 0 {
		t.Fatalf("no kit: %+v", s)
	}
}

// Allowed on the device, but the service still runs in its read-only sandbox
// (fixes turned on before 0.6.0): the agent says no, so Vigrix offers nothing that must fail.
func TestFixesNotWhileSandboxed(t *testing.T) {
	v := newVigrix(t)
	a, _, w := sshDevice(t, v)
	w.ReadOnly = map[string]bool{"/etc": true}
	if s := a.fixesStatus(); s.Enabled {
		t.Fatalf("sandboxed, yet: %+v", s)
	}
	w.ReadOnly = nil
	if s := a.fixesStatus(); !s.Enabled {
		t.Fatalf("sandbox lifted, yet: %+v", s)
	}
}
