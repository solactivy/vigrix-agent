package access

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// machine: a Fake to read and a writer that records every change and applies
// its effect on the Fake ("ip link add" makes "ip link show" answer).
type machine struct {
	f   *host.Fake
	ran []string
	// fail: changes that fail, with this stderr.
	fail map[string]string
}

func (m *machine) WriteFile(path string, data []byte, perm fs.FileMode) error {
	m.ran = append(m.ran, "write "+path)
	if perm != 0o600 {
		panic("access files must be 0600: " + path)
	}
	m.f.Files[path] = string(data)
	return nil
}

func (m *machine) CanWrite(string) bool { return true }

func (m *machine) Remove(path string) error {
	m.ran = append(m.ran, "remove "+path)
	delete(m.f.Files, path)
	return nil
}

func (m *machine) Change(_ context.Context, _ time.Duration, name string, args ...string) ([]byte, error) {
	key := strings.Join(append([]string{name}, args...), " ")
	m.ran = append(m.ran, key)
	if msg, bad := m.fail[key]; bad {
		return nil, &host.ExitError{Code: 1, Stderr: msg}
	}
	c := m.f.Commands
	switch {
	case key == "ip link add dev vigrix0 type wireguard":
		c["ip link show dev vigrix0"] = "5: vigrix0: <POINTOPOINT,NOARP> mtu 1420"
	case key == "ip link del dev vigrix0":
		delete(c, "ip link show dev vigrix0")
		delete(c, "ip -4 -o address show dev vigrix0")
		delete(c, "ip -4 -o route show dev vigrix0")
	case name == "nft" && args[0] == "-f":
		c["nft list table inet vigrix_access"] = "table inet vigrix_access {}"
	case key == "nft delete table inet vigrix_access":
		delete(c, "nft list table inet vigrix_access")
	case strings.HasPrefix(key, "ip address add "):
		c["ip -4 -o address show dev vigrix0"] = "5: vigrix0    inet " + args[2] + " scope global vigrix0\\       valid_lft forever preferred_lft forever"
	}
	return nil, nil
}

const dir = "/var/lib/vigrix"

func newMachine() (*machine, *Tunnel) {
	f := &host.Fake{Files: map[string]string{}, Commands: map[string]string{
		"ip -V": "ip utility, iproute2-6.1.0", "wg --version": "wireguard-tools v1.0.20210914", "nft --version": "nftables v1.0.6",
	}}
	m := &machine{f: f, fail: map[string]string{}}
	return m, New(f, m, dir)
}

func key(t *testing.T) string {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
}

func want(t *testing.T, peers ...string) *Want {
	w := &Want{Address: "100.80.0.10", Ports: []int{22, 443}, Peers: []protocol.AccessPeer{}}
	for i, k := range peers {
		w.Peers = append(w.Peers, protocol.AccessPeer{Name: "Ann (Laptop)", PublicKey: k, Address: "100.80.0." + string(rune('2'+i)) + "1", Endpoint: "relay.vigrix.test:4100" + string(rune('1'+i))})
	}
	return w
}

func TestKeyIsMadeOnceAndKept(t *testing.T) {
	m, tun := newMachine()
	k1, err := tun.PublicKey()
	if err != nil || !ValidKey(k1) {
		t.Fatalf("key %q, %v", k1, err)
	}
	k2, _ := tun.PublicKey()
	if k1 != k2 {
		t.Fatal("a second call made a new key")
	}
	if n := strings.Count(strings.Join(m.ran, "\n"), "write "+dir+"/access.key"); n != 1 {
		t.Fatalf("key written %d times", n)
	}
	m.f.Files[dir+"/access.key"] = "garbage"
	if _, err := tun.PublicKey(); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Fatalf("a damaged key: %v", err)
	}
}

func TestCheckRefusesWhatDoesntBelong(t *testing.T) {
	k := key(t)
	ok := want(t, k)
	if err := Check(ok); err != nil {
		t.Fatalf("a good tunnel refused: %v", err)
	}
	bad := map[string]func(w *Want){
		"own address outside":  func(w *Want) { w.Address = "10.0.0.1" },
		"own address v6":       func(w *Want) { w.Address = "fd00::1" },
		"peer outside":         func(w *Want) { w.Peers[0].Address = "8.8.8.8" },
		"peer is the server":   func(w *Want) { w.Peers[0].Address = w.Address },
		"peer key":             func(w *Want) { w.Peers[0].PublicKey = "x" },
		"endpoint injection":   func(w *Want) { w.Peers[0].Endpoint = "relay:41001\nPostUp = rm -rf /" },
		"endpoint no port":     func(w *Want) { w.Peers[0].Endpoint = "relay" },
		"endpoint port range":  func(w *Want) { w.Peers[0].Endpoint = "relay:99999" },
		"endpoint space":       func(w *Want) { w.Peers[0].Endpoint = "relay x:41001" },
		"duplicate key":        func(w *Want) { w.Peers = append(w.Peers, w.Peers[0]); w.Peers[1].Address = "100.80.0.99" },
		"duplicate address":    func(w *Want) { w.Peers = append(w.Peers, w.Peers[0]); w.Peers[1].PublicKey = key(t) },
		"port 0":               func(w *Want) { w.Ports = []int{0} },
		"key not 32 bytes":     func(w *Want) { w.Peers[0].PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 31)) },
		"key with extra space": func(w *Want) { w.Peers[0].PublicKey += " " },
	}
	for name, spoil := range bad {
		w := want(t, k)
		spoil(w)
		if err := Check(w); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	v6 := want(t, k)
	v6.Peers[0].Endpoint = "[2a01:4f8::1]:41001"
	if err := Check(v6); err != nil {
		t.Errorf("an IPv6 relay refused: %v", err)
	}
}

func TestUpFirewallFirstThenInterface(t *testing.T) {
	m, tun := newMachine()
	a, b := key(t), key(t)
	if err := tun.Apply(context.Background(), want(t, a, b)); err != nil {
		t.Fatal(err)
	}
	var changes []string
	for _, r := range m.ran {
		if !strings.HasPrefix(r, "write ") {
			changes = append(changes, r)
		}
	}
	expect := []string{
		"nft -f " + dir + "/access.nft",
		"ip link add dev vigrix0 type wireguard",
		"wg syncconf vigrix0 " + dir + "/access.conf",
		"ip address flush dev vigrix0",
		"ip address add 100.80.0.10/32 dev vigrix0",
		"ip link set dev vigrix0 up",
		"ip -4 route replace 100.80.0.21/32 dev vigrix0",
		"ip -4 route replace 100.80.0.31/32 dev vigrix0",
	}
	if strings.Join(changes, "\n") != strings.Join(expect, "\n") {
		t.Fatalf("changes:\n%s\nwant:\n%s", strings.Join(changes, "\n"), strings.Join(expect, "\n"))
	}
	conf := m.f.Files[dir+"/access.conf"]
	for _, s := range []string{"[Interface]\nPrivateKey = ", "PublicKey = " + a, "AllowedIPs = 100.80.0.21/32", "Endpoint = relay.vigrix.test:41001", "PersistentKeepalive = 25"} {
		if !strings.Contains(conf, s) {
			t.Errorf("conf misses %q:\n%s", s, conf)
		}
	}
	if strings.Contains(conf, "Ann") {
		t.Error("names never go into the config")
	}
	if !strings.Contains(m.f.Files[dir+"/access.nft"], `tcp dport { 22, 443 } accept`) {
		t.Errorf("rules:\n%s", m.f.Files[dir+"/access.nft"])
	}
	if _, ok := m.f.Files[WantPath(dir)]; !ok {
		t.Error("no record of the tunnel for `access status`")
	}
	if tun.Err() != "" {
		t.Errorf("error after success: %s", tun.Err())
	}
}

func TestNothingRunsWhenInPlace(t *testing.T) {
	m, tun := newMachine()
	w := want(t, key(t))
	if err := tun.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	m.ran = nil
	if err := tun.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if len(m.ran) != 0 {
		t.Fatalf("ran again: %v", m.ran)
	}
	// Someone removed the firewall table: it comes back.
	delete(m.f.Commands, "nft list table inet vigrix_access")
	if err := tun.Apply(context.Background(), w); err != nil {
		t.Fatal(err)
	}
	if len(m.ran) == 0 || m.ran[1] != "nft -f "+dir+"/access.nft" {
		t.Fatalf("the firewall was not put back: %v", m.ran)
	}
}

func TestPeersChangeRoutesFollow(t *testing.T) {
	m, tun := newMachine()
	a, b := key(t), key(t)
	if err := tun.Apply(context.Background(), want(t, a, b)); err != nil {
		t.Fatal(err)
	}
	m.f.Commands["ip -4 -o route show dev vigrix0"] = "100.80.0.21 scope link \n100.80.0.31 scope link \n"
	m.ran = nil
	if err := tun.Apply(context.Background(), want(t, a)); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(m.ran, "\n")
	if !strings.Contains(got, "ip -4 route del 100.80.0.31 dev vigrix0") || strings.Contains(got, "route replace") || strings.Contains(got, "ip link add") {
		t.Fatalf("changes:\n%s", got)
	}
	if strings.Contains(got, "ip address") {
		t.Fatalf("the address was set again:\n%s", got)
	}
}

func TestDownTakesEverythingAway(t *testing.T) {
	m, tun := newMachine()
	if err := tun.Apply(context.Background(), want(t, key(t))); err != nil {
		t.Fatal(err)
	}
	m.ran = nil
	if err := tun.Apply(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(m.ran, "\n")
	for _, s := range []string{"ip link del dev vigrix0", "nft delete table inet vigrix_access", "remove " + dir + "/access.conf", "remove " + WantPath(dir)} {
		if !strings.Contains(got, s) {
			t.Errorf("down misses %q:\n%s", s, got)
		}
	}
	if strings.Contains(got, "access.key") {
		t.Error("off keeps the key (on again: the same tunnel)")
	}
	// Once down, nothing more runs.
	m.ran = nil
	if err := tun.Apply(context.Background(), nil); err != nil || len(m.ran) != 0 {
		t.Fatalf("ran %v, %v", m.ran, err)
	}
}

func TestNeverSetUpRunsNothing(t *testing.T) {
	m, tun := newMachine()
	if err := tun.Apply(context.Background(), nil); err != nil || len(m.ran) != 0 {
		t.Fatalf("ran %v, %v", m.ran, err)
	}
}

func TestForgetTakesTheKey(t *testing.T) {
	m, tun := newMachine()
	if _, err := tun.PublicKey(); err != nil {
		t.Fatal(err)
	}
	if err := tun.Forget(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.f.Files[dir+"/access.key"]; ok {
		t.Fatal("the key outlived the uninstall")
	}
}

func TestMissingToolsAndRefusedTunnelsAreSaid(t *testing.T) {
	m, tun := newMachine()
	delete(m.f.Commands, "wg --version")
	err := tun.Apply(context.Background(), want(t, key(t)))
	if err == nil || !strings.Contains(err.Error(), "wireguard-tools") || !strings.Contains(tun.Err(), "wireguard-tools") {
		t.Fatalf("err %v / %q", err, tun.Err())
	}
	if len(m.ran) != 0 {
		t.Fatalf("changed something without its tools: %v", m.ran)
	}
	m2, tun2 := newMachine()
	bad := want(t, key(t))
	bad.Address = "192.168.1.1"
	if err := tun2.Apply(context.Background(), bad); err == nil || !strings.Contains(tun2.Err(), "refuses") || len(m2.ran) != 0 {
		t.Fatalf("err %v, ran %v", err, m2.ran)
	}
}

func TestNoWireGuardInTheKernel(t *testing.T) {
	m, tun := newMachine()
	m.fail["ip link add dev vigrix0 type wireguard"] = "Error: Unknown device type."
	err := tun.Apply(context.Background(), want(t, key(t)))
	if err == nil || !strings.Contains(err.Error(), "Linux 5.6") || !strings.Contains(err.Error(), "Unknown device type") {
		t.Fatalf("err %v", err)
	}
	// It tries again next time.
	delete(m.fail, "ip link add dev vigrix0 type wireguard")
	if err := tun.Apply(context.Background(), want(t, key(t))); err != nil || tun.Err() != "" {
		t.Fatalf("second try: %v", err)
	}
}

func TestRulesLetOnlyTheChosenPortsIn(t *testing.T) {
	got := Rules("100.80.0.10", []int{22})
	expect := `table inet vigrix_access
delete table inet vigrix_access
table inet vigrix_access {
	chain input {
		type filter hook input priority -10; policy accept;
		iifname "vigrix0" ct state established,related accept
		iifname "vigrix0" ip daddr 100.80.0.10 tcp dport { 22 } accept
		iifname "vigrix0" ip daddr 100.80.0.10 icmp type echo-request accept
		iifname "vigrix0" drop
	}
	chain forward {
		type filter hook forward priority -10; policy accept;
		iifname "vigrix0" drop
		oifname "vigrix0" drop
	}
	chain output {
		type filter hook output priority -10; policy accept;
		oifname "vigrix0" ct state established,related accept
		oifname "vigrix0" drop
	}
}
`
	if got != expect {
		t.Fatalf("rules:\n%s", got)
	}
	if strings.Contains(Rules("100.80.0.10", nil), "tcp dport") {
		t.Fatal("no ports: no port rule")
	}
}

func TestHandshakes(t *testing.T) {
	m, tun := newMachine()
	a, b := key(t), key(t)
	m.f.Commands["wg show vigrix0 latest-handshakes"] = a + "\t1766224800\n" + b + "\t0\nnot-a-key\t1766224800\n"
	hs := tun.Handshakes(context.Background())
	if len(hs) != 1 || hs[0].PublicKey != a || hs[0].At != "2025-12-20T10:00:00Z" {
		t.Fatalf("%+v", hs)
	}
	delete(m.f.Commands, "wg show vigrix0 latest-handshakes")
	if hs := tun.Handshakes(context.Background()); hs == nil || len(hs) != 0 {
		t.Fatalf("no interface: %+v", hs)
	}
}
