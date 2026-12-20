package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/access"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func accessAgent(on bool) (*Agent, *host.FakeWriter) {
	f := &host.Fake{Files: map[string]string{}, Commands: map[string]string{
		"ip -V": "", "wg --version": "", "nft --version": "",
		"nft -f /s/access.nft": "", "ip link show dev vigrix0": "5: vigrix0", "wg syncconf vigrix0 /s/access.conf": "",
		"ip address flush dev vigrix0": "", "ip address add 100.80.0.10/32 dev vigrix0": "", "ip link set dev vigrix0 up": "",
		"nft list table inet vigrix_access": "", "ip link del dev vigrix0": "", "nft delete table inet vigrix_access": "",
	}}
	w := &host.FakeWriter{F: f}
	a := &Agent{Config: &config.Config{Access: on, AccessPorts: []int{22}}, Access: access.New(f, w, "/s")}
	return a, w
}

var offer = &protocol.AccessOffer{Address: "100.80.0.10", Peers: []protocol.AccessPeer{}}

func TestAccessOnlyWithTheDevicesConsent(t *testing.T) {
	a, w := accessAgent(false)
	a.accessTurn(context.Background(), offer)
	if len(w.Ran) != 0 {
		t.Fatalf("off on the device, yet: %v", w.Ran)
	}
	s := a.accessStatus(context.Background())
	if s == nil || s.Enabled || s.PublicKey != "" || s.Ports == nil || s.Handshakes == nil {
		t.Fatalf("status when off: %+v", s)
	}

	a, w = accessAgent(true)
	s = a.accessStatus(context.Background())
	if !s.Enabled || !access.ValidKey(s.PublicKey) || len(s.Ports) != 1 || s.Ports[0] != 22 {
		t.Fatalf("status when on: %+v", s)
	}
	a.accessTurn(context.Background(), offer)
	if !strings.Contains(strings.Join(w.Ran, "\n"), "nft -f /s/access.nft") {
		t.Fatalf("on, with an offer, yet nothing: %v", w.Ran)
	}
	if !strings.Contains(w.F.Files["/s/access.nft"], "tcp dport { 22 }") {
		t.Fatalf("the ports are the device's: %s", w.F.Files["/s/access.nft"])
	}
	// Vigrix answers no tunnel: it goes.
	w.Ran = nil
	a.accessTurn(context.Background(), nil)
	if !strings.Contains(strings.Join(w.Ran, "\n"), "ip link del dev vigrix0") {
		t.Fatalf("no offer, yet the tunnel stays: %v", w.Ran)
	}
}

func TestNoTunnelWhereThereIsNone(t *testing.T) {
	a := &Agent{Config: &config.Config{Access: true}}
	if a.accessStatus(context.Background()) != nil {
		t.Fatal("an installation without a tunnel reports one")
	}
	a.accessTurn(context.Background(), offer) // must not panic
}
