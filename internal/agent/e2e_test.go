//go:build e2e

// End to end against a running Vigrix backend: enroll, heartbeat, report a
// realistic Ubuntu server and a Windows workstation, and check the backend
// took them.
//
//	VIGRIX_E2E_SERVER=http://localhost:3999 VIGRIX_E2E_TOKEN=vgen_… go test -tags e2e ./internal/agent/ -run E2E -v
package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/checks"
	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/events"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
	"github.com/solactivy/vigrix-agent/internal/version"
)

func ubuntuServer() *host.Fake {
	return &host.Fake{
		Files: map[string]string{
			"/etc/os-release":      "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n",
			"/etc/machine-id":      "e2e0e2e0e2e0e2e0e2e0e2e0e2e0e2e0\n",
			"/etc/hostname":        "srv-e2e-01\n",
			"/etc/passwd":          "root:x:0:0::/root:/bin/bash\nops:x:1000:1000::/home/ops:/bin/bash\n",
			"/etc/group":           "sudo:x:27:ops\n",
			"/etc/ssh/sshd_config": "",
			"/proc/1/mounts":       "/dev/sda1 / ext4 rw 0 0\n",
			"/proc/net/tcp": `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0 100 0 0 10 0
   1: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 200 1 0 100 0 0 10 0
`,
			"/proc/10/comm": "sshd\n", "/proc/20/comm": "postgres\n",
		},
		Links: map[string]string{"/proc/10/fd/3": "socket:[100]", "/proc/20/fd/3": "socket:[200]"},
		Commands: map[string]string{
			"ufw status":        "Status: inactive\n",
			"iptables -S INPUT": "-P INPUT ACCEPT\n",
			"sshd -T":           "passwordauthentication yes\npermitrootlogin prohibit-password\nusepam yes\nkbdinteractiveauthentication no\n",
			"apt-get -s -o Debug::NoLocking=1 dist-upgrade":                  "Inst openssl [3.0.13-0ubuntu3.1] (3.0.13-0ubuntu3.4 Ubuntu:24.04/noble-security [amd64])\n",
			"dpkg-query -W -f=${Package}\t${Version}\t${db:Status-Abbrev}\n": "openssl\t3.0.13-0ubuntu3.1\tii \n",
		},
	}
}

// A Windows 10 laptop in poor shape: Public firewall off, Defender's
// real-time protection off, a security update missing, Windows 10 out of
// support, Remote Desktop open to any address, SMBv1 on, no BitLocker.
func windowsLaptop() *host.Fake {
	sc := checks.WindowsScripts()
	f := (&host.Fake{}).PS(inventory.WindowsScript(), `{"errors":{},"os":{"caption":"Microsoft Windows 10 Pro","displayVersion":"22H2","edition":"Professional","build":19045,"ubr":6456,"productType":1},`+
		`"machineGuid":"e2e0e2e0-aaaa-bbbb-cccc-000000000001","uuid":"4c4c4544-e2e0","hostname":"LT-E2E-01","procs":[{"id":900,"n":"svchost"}],`+
		`"tcp":[{"a":"0.0.0.0","p":3389,"pid":900},{"a":"0.0.0.0","p":445,"pid":4}],"udp":null,"software":{"n":"7-Zip 24.08 (x64)","v":"24.08"},"services":["TermService"]}`)
	f.PS(sc["fw"], `{"profiles":[{"name":"Domain","enabled":"True","inbound":"Block"},{"name":"Private","enabled":"True","inbound":"Block"},{"name":"Public","enabled":"False","inbound":"Block"}],"products":[]}`)
	f.PS(sc["edr"], `{"defender":{"av":true,"rtp":false,"mode":"Normal","signatures":""},"defenderError":"","products":[]}`)
	f.PS(sc["upd"], `{"lastSearch":"`+time.Now().UTC().Add(-2*time.Hour).Format(time.RFC3339)+`","lastInstall":"","reboot":false,"pending":[{"title":"2026-12 Security Update (KB5070002)","severity":"Critical","kb":["5070002"],"categories":["0FA1201D-4330-4FA8-8AE9-B877473B6441"]}]}`)
	f.PS(sc["rdp"], `{"deny":0,"polDeny":-1,"nla":1,"polNla":-1,"port":3389,"profiles":[{"name":"Domain","enabled":"True","inbound":"Block"}],"products":[],"rules":{"name":"Remote Desktop - User Mode (TCP-In)","profile":"Any","remote":"Any"}}`)
	f.PS(sc["smb1"], `{"server":1,"client":2,"serverError":""}`)
	f.PS(sc["admins"], `{"source":"Get-LocalGroupMember","members":[{"name":"LT-E2E-01\\Administrator","sid":"S-1-5-21-1-2-3-500","kind":"User"}]}`)
	f.PS(sc["disk"], `{"system":"C:","volumes":[{"drive":"C:","protection":0,"type":0}]}`)
	f.PS(sc["boot"], `{"uefi":true,"on":true,"error":""}`)
	f.PS(sc["lock"], `{"inactivity":-1,"users":[]}`)
	return f
}

func TestE2E(t *testing.T) {
	// fw, upd, ssh and ports fail on this machine: four findings, all high.
	runE2E(t, Machine{Host: ubuntuServer()}, 4, 4*20+2*2)
}

func TestE2EWindows(t *testing.T) {
	// fw, edr, upd, os, smb1 (high), rdp (critical), disk (medium): seven
	// findings, risk over the cap.
	runE2E(t, Machine{Host: windowsLaptop(), OS: "windows"}, 7, 100)
}

func runE2E(t *testing.T, m Machine, wantOpened, wantRisk int) {
	server, token := os.Getenv("VIGRIX_E2E_SERVER"), os.Getenv("VIGRIX_E2E_TOKEN")
	if server == "" || token == "" {
		t.Skip("set VIGRIX_E2E_SERVER and VIGRIX_E2E_TOKEN")
	}
	version.Version = "0.1.0"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfgPath := filepath.Join(t.TempDir(), "agent.json")

	cfg, err := Enroll(ctx, m, server, token, "", cfgPath)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	t.Logf("enrolled as %s (%s)", cfg.DeviceID, cfg.Kind)
	cl := client.New(server, cfg.Secret)
	if _, err := cl.Heartbeat(ctx, protocol.HeartbeatRequest{Version: version.Version}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	rep := Collect(ctx, m, cfg.Kind, loadState(filepath.Join(t.TempDir(), "state.json")), time.Now())
	for _, c := range rep.Checks {
		t.Logf("  %-6s %-7s %s", c.ID, c.Status, c.Detail)
	}
	res, err := cl.Report(ctx, rep)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	t.Logf("backend: %+v", res)
	if res.Opened != wantOpened || res.Risk != wantRisk {
		t.Fatalf("want %d opened, risk %d; got %+v", wantOpened, wantRisk, res)
	}
	// Reporting the same again opens nothing new.
	if res, err = cl.Report(ctx, Collect(ctx, m, cfg.Kind, nil, time.Now())); err != nil || res.Opened != 0 {
		t.Fatalf("second report: %+v, %v", res, err)
	}
	if err := cl.Unenroll(ctx); err != nil {
		t.Fatalf("unenroll: %v", err)
	}
	if _, err := cl.Heartbeat(ctx, protocol.HeartbeatRequest{Version: version.Version}); err != client.ErrUnknownDevice {
		t.Fatalf("after unenroll: %v, want ErrUnknownDevice", err)
	}
}

// Events end to end: a server's auth log shows password guessing and then a
// sign-in from the guessing address, sudo gains a member, and a new port
// opens. The backend must answer with alerts (on a plan with r-admin-added:
// three from the events; Free: two). Set VIGRIX_E2E_EVENT_ALERTS to the
// expected number.
func TestE2EEvents(t *testing.T) {
	server, token := os.Getenv("VIGRIX_E2E_SERVER"), os.Getenv("VIGRIX_E2E_TOKEN")
	if server == "" || token == "" {
		t.Skip("set VIGRIX_E2E_SERVER and VIGRIX_E2E_TOKEN")
	}
	want := 3
	if v := os.Getenv("VIGRIX_E2E_EVENT_ALERTS"); v != "" {
		fmt.Sscan(v, &want)
	}
	version.Version = "0.3.0"
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	h := ubuntuServer()
	h.Files["/etc/machine-id"] = "e2e1e2e1e2e1e2e1e2e1e2e1e2e1e2e1\n"
	h.Files["/etc/hostname"] = "srv-e2e-events\n"
	h.Files["/var/log/auth.log"] = "Dec 19 08:00:00 srv sshd[1]: Server listening on 0.0.0.0 port 22.\n"
	m := Machine{Host: h}
	dir := t.TempDir()
	cfg, err := Enroll(ctx, m, server, token, "server", filepath.Join(dir, "agent.json"))
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	cl := client.New(server, cfg.Secret)
	a := &Agent{Machine: m, Config: cfg, StatePath: filepath.Join(dir, "state.json")}
	st := loadState(a.StatePath)

	// First report: the port baseline. First look: where the log ends, who the admins are.
	if _, err := cl.Report(ctx, Collect(ctx, m, cfg.Kind, st, time.Now())); err != nil {
		t.Fatalf("report: %v", err)
	}
	if err := a.sendEvents(ctx, cl, st, time.Now()); err != nil {
		t.Fatalf("first look: %v", err)
	}

	now := time.Now()
	stampAt := func(d time.Duration) string { return now.Add(d).Format("Jan _2 15:04:05") }
	log := h.Files["/var/log/auth.log"]
	for i := 0; i < 14; i++ {
		log += fmt.Sprintf("%s srv-e2e-events sshd[%d]: Failed password for root from 203.0.113.99 port %d ssh2\n", stampAt(time.Duration(i-60)*time.Second), 100+i, 40000+i)
	}
	log += fmt.Sprintf("%s srv-e2e-events sshd[200]: Accepted password for root from 203.0.113.99 port 41000 ssh2\n", stampAt(-5*time.Second))
	h.Files["/var/log/auth.log"] = log
	h.Files["/etc/group"] = "sudo:x:27:ops,backdoor\n"

	sent := len(st.Pending)
	evs := events.Collect(ctx, events.Env{Host: h, Family: "linux", Now: time.Now()}, &st.Events)
	for _, e := range evs {
		t.Logf("  event %+v", e)
	}
	res, err := cl.Events(ctx, protocol.EventsRequest{Events: evs})
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	t.Logf("backend: %+v (pending before %d)", res, sent)
	if res.Accepted != 3 || res.Alerts != want {
		t.Fatalf("want 3 accepted and %d alerts, got %+v", want, res)
	}

	// A new public port on the server: r-new-port (no answer field for it — the backend log and the web app show it).
	h.Files["/proc/net/tcp"] += "   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 300 1 0 100 0 0 10 0\n"
	if _, err := cl.Report(ctx, Collect(ctx, m, cfg.Kind, st, time.Now())); err != nil {
		t.Fatalf("report with a new port: %v", err)
	}
	t.Logf("device %s left enrolled: look at its alerts in the backend", cfg.DeviceID)
}
