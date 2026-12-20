package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

const winSnapshot = `{"errors":{},"os":{"caption":"Microsoft Windows 11 Pro","displayVersion":"25H2","edition":"Professional","build":26200,"ubr":7462,"productType":1},` +
	`"machineGuid":"6f1c2e9a-1111-2222-3333-444455556666","uuid":"4c4c4544-0042","hostname":"WS-ANNA",` +
	`"procs":[{"id":900,"n":"svchost"}],"tcp":[{"a":"0.0.0.0","p":135,"pid":900}],"udp":null,` +
	`"software":[{"n":"7-Zip 24.08 (x64)","v":"24.08"},{"n":"Mozilla Firefox (x64 de)","v":"133.0"}],"services":["WinDefend","sshd"]}`

func windowsMachine() Machine {
	return Machine{Host: (&host.Fake{}).PS(inventory.WindowsScript(), winSnapshot), OS: "windows"}
}

func TestEnrollWindows(t *testing.T) {
	var got protocol.EnrollRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
		json.NewEncoder(w).Encode(protocol.EnrollResponse{DeviceID: "dev-w1", Secret: "vgds_w"})
	}))
	defer srv.Close()
	c, err := Enroll(context.Background(), windowsMachine(), srv.URL, "vgen_t", "", filepath.Join(t.TempDir(), "agent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if got.OS != "windows" || got.Kind != "workstation" || got.Hostname != "WS-ANNA" || got.OSName != "Windows 11 Pro 25H2 (build 26200.7462)" ||
		got.MachineID != "6f1c2e9a-1111-2222-3333-444455556666/4c4c4544-0042" || c.Kind != "workstation" {
		t.Fatalf("enrolled as %+v (config %+v)", got, c)
	}
}

func TestCollectWindows(t *testing.T) {
	rep := Collect(context.Background(), windowsMachine(), "workstation", nil, time.Now())
	if len(rep.Checks) != 13 || len(rep.Software) != 2 || len(rep.Listening) != 1 || !rep.Listening[0].Public {
		t.Fatalf("report %+v", rep)
	}
	for _, c := range rep.Checks {
		if c.ID == "os" && c.Status != protocol.Pass {
			t.Errorf("os: %+v", c)
		}
		if c.ID == "ssh" && c.Status == protocol.Skipped && c.Detail == "No SSH server on this device." {
			t.Errorf("ssh: the sshd service runs: %+v", c)
		}
	}
	// No Windows inventory at all: still a report, never a null port list.
	rep = Collect(context.Background(), Machine{Host: &host.Fake{}, OS: "windows"}, "server", nil, time.Now())
	if rep.Listening == nil || len(rep.Checks) != 13 {
		t.Fatalf("empty machine: %+v", rep)
	}
	if b, _ := json.Marshal(rep); !strings.Contains(string(b), `"listening":[]`) {
		t.Fatalf("listening must be [] on the wire: %s", b)
	}
}
