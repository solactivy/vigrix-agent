package inventory

import (
	"context"
	"strings"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
)

// As Windows PowerShell 5.1 prints it: one UDP socket comes as an object, not a list.
const snapshot = `{"errors":{"software":"Access denied"},"os":{"caption":"Microsoft Windows 11 Pro","displayVersion":"25H2","edition":"Professional","build":26200,"ubr":7462,"productType":1},
"machineGuid":"6F1C2E9A-1111-2222-3333-444455556666","uuid":"4C4C4544-0042-3510-8051-B4C04F4D5A31","hostname":"WS-ANNA",
"procs":[{"id":4,"n":"System"},{"id":900,"n":"svchost"},{"id":1200,"n":"lsass"},{"id":3000,"n":"postgres"},{"id":3100,"n":"MsMpEng"}],
"tcp":[{"a":"0.0.0.0","p":135,"pid":900},{"a":"0.0.0.0","p":49664,"pid":1200},{"a":"::","p":5432,"pid":3000},{"a":"127.0.0.1","p":5432,"pid":3000},{"a":"0.0.0.0","p":51000,"pid":3000}],
"udp":{"a":"0.0.0.0","p":5353,"pid":900},
"software":null,"services":"WinDefend"}`

func TestReadWindows(t *testing.T) {
	f := (&host.Fake{}).PS(winSnapshotScript, strings.ReplaceAll(snapshot, "\n", ""))
	w, err := ReadWindows(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if w.Info.PrettyName() != "Windows 11 Pro 25H2 (build 26200.7462)" || w.Info.Kind() != "workstation" || w.Hostname != "WS-ANNA" {
		t.Errorf("info %+v %q", w.Info, w.Info.PrettyName())
	}
	if w.MachineID != "6f1c2e9a-1111-2222-3333-444455556666/4c4c4544-0042-3510-8051-b4c04f4d5a31" {
		t.Errorf("machine id %q", w.MachineID)
	}
	if !w.Processes["msmpeng"] || !w.Services["windefend"] || w.Errors["software"] == "" || len(w.Software) != 0 {
		t.Errorf("processes %v services %v errors %v", w.Processes, w.Services, w.Errors)
	}
	// RPC's dynamic port (lsass, 49664) is left out; postgres' high port is not.
	want := []string{"tcp 0.0.0.0 135 svchost true", "tcp 127.0.0.1 5432 postgres false", "tcp :: 5432 postgres true", "udp 0.0.0.0 5353 svchost true", "tcp 0.0.0.0 51000 postgres true"}
	if len(w.Listening) != len(want) {
		t.Fatalf("listening %+v", w.Listening)
	}
	for _, p := range w.Listening {
		if p.Port == 49664 {
			t.Errorf("RPC dynamic port kept: %+v", p)
		}
	}
}

func TestWinMachineID(t *testing.T) {
	for _, c := range []struct{ guid, uuid, want string }{
		{"ABCDEF12-0000", "", "abcdef12-0000"},
		{"abcdef12-0000", "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF", "abcdef12-0000"},
		{"abcdef12-0000", "00000000-0000-0000-0000-000000000000", "abcdef12-0000"},
		{"abcdef12-0000", "1234", "abcdef12-0000/1234"},
		{"", "1234", ""},
	} {
		if got := winMachineID(c.guid, c.uuid); got != c.want {
			t.Errorf("winMachineID(%q, %q) = %q, want %q", c.guid, c.uuid, got, c.want)
		}
	}
}

func TestWinInfoServer(t *testing.T) {
	w := WinInfo{Caption: "Microsoft Windows Server 2022 Standard", Build: 20348, UBR: 3000, ProductType: 3}
	if w.Kind() != "server" || w.PrettyName() != "Windows Server 2022 Standard (build 20348.3000)" {
		t.Errorf("%s %s", w.Kind(), w.PrettyName())
	}
}
