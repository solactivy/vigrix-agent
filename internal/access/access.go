// Package access is Vigrix Access on a Linux server (vigrix-backend
// docs/access-plan.md): a WireGuard interface that people reach through the
// Vigrix relay, and a firewall on it that lets through only the TCP ports
// this server's administrator chose.
//
// With internal/fixes, the only package that changes the machine — and only
// when the administrator allowed it HERE (`vigrix-agent access on`). From
// Vigrix it takes public keys, tunnel addresses and relay endpoints, each
// checked before it goes anywhere; never ports, never a command. The private
// key is made here and never leaves the machine.
//
// The kernel's own WireGuard does the work, set up with `ip`, `wg`
// (wireguard-tools) and `nft`. Nothing is made persistent: after a reboot the
// agent's first heartbeat sets the tunnel up again.
package access

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

const (
	// Interface: the tunnel's network interface.
	Interface = "vigrix0"
	// Table: the nftables table that limits what the tunnel reaches.
	Table = "vigrix_access"
	// keepalive: the server keeps its side of each relay port pair open, so the
	// relay knows where it is before anyone connects.
	keepalive = 25
	// MaxPeers: more than this from Vigrix is refused.
	MaxPeers = 500
	timeout  = 20 * time.Second
)

// DefaultPorts: what `access on` allows without --ports: SSH.
var DefaultPorts = []int{22}

// tunnelNet: every tunnel address Vigrix hands out lies in 100.80.0.0/12. A
// peer outside it is refused, so Vigrix can't route the server's other
// traffic into the tunnel.
var tunnelNet = netip.MustParsePrefix("100.80.0.0/12")

// endpointRE: host:port — a name or IPv4 address, or an IPv6 address in brackets.
var endpointRE = regexp.MustCompile(`^(\[[0-9A-Fa-f:.]{2,45}\]|[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?):([0-9]{1,5})$`)

// Want: the tunnel this server should have — from Vigrix (address, peers)
// and from this server's config (ports). nil: none.
type Want struct {
	Address string                `json:"address"`
	Ports   []int                 `json:"ports"`
	Peers   []protocol.AccessPeer `json:"peers"`
}

// Tunnel sets up, keeps and takes down this server's tunnel.
type Tunnel struct {
	h    host.Host
	w    host.Writer
	dir  string
	last string // fingerprint of the Want in place; "" = none, or not known
	err  string // why the last try failed, for the heartbeat
}

// New: a Tunnel over this machine's Host and Writer, keeping its files in dir
// (the agent's state directory, root only).
func New(h host.Host, w host.Writer, dir string) *Tunnel {
	return &Tunnel{h: h, w: w, dir: dir}
}

func (t *Tunnel) keyPath() string   { return filepath.Join(t.dir, "access.key") }
func (t *Tunnel) confPath() string  { return filepath.Join(t.dir, "access.conf") }
func (t *Tunnel) rulesPath() string { return filepath.Join(t.dir, "access.nft") }

// WantPath: the tunnel last set up, for `vigrix-agent access status`.
func WantPath(dir string) string { return filepath.Join(dir, "access.json") }

// Err: why the tunnel could not be set up last time ("" when it could).
func (t *Tunnel) Err() string { return t.err }

// ── the key ─────────────────────────────────────────────────────────────────

// PublicKey: this server's WireGuard public key, making the key pair on first
// use. The private key stays in a 0600 file in the agent's state directory.
func (t *Tunnel) PublicKey() (string, error) {
	k, err := t.privateKey()
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

func (t *Tunnel) privateKey() (*ecdh.PrivateKey, error) {
	b, err := t.h.ReadFile(t.keyPath())
	if err == nil {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("%s is damaged: remove it, and the server gets a new key", t.keyPath())
		}
		return ecdh.X25519().NewPrivateKey(raw)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := t.w.WriteFile(t.keyPath(), []byte(base64.StdEncoding.EncodeToString(k.Bytes())+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("could not keep the tunnel's key: %w", err)
	}
	return k, nil
}

// ── what Vigrix sends, checked ──────────────────────────────────────────────

// Check: whether the Want is one this server sets up. Everything Vigrix sends
// goes into a config file and commands, so each value must be exactly what
// it claims to be.
func Check(w *Want) error {
	self, err := netip.ParseAddr(w.Address)
	if err != nil || !self.Is4() || !tunnelNet.Contains(self) {
		return fmt.Errorf("tunnel address %q is not one of Vigrix's (100.80.0.0/12)", w.Address)
	}
	for _, p := range w.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("port %d is not a TCP port", p)
		}
	}
	if len(w.Peers) > MaxPeers {
		return fmt.Errorf("%d peers: at most %d", len(w.Peers), MaxPeers)
	}
	seen := map[string]bool{}
	for _, p := range w.Peers {
		if !ValidKey(p.PublicKey) {
			return errors.New("a peer's public key is not a WireGuard key")
		}
		a, err := netip.ParseAddr(p.Address)
		if err != nil || !a.Is4() || !tunnelNet.Contains(a) || a == self {
			return fmt.Errorf("peer address %q is not one of Vigrix's (100.80.0.0/12)", p.Address)
		}
		m := endpointRE.FindStringSubmatch(p.Endpoint)
		if m == nil {
			return fmt.Errorf("peer endpoint %q is not host:port", p.Endpoint)
		}
		if port, _ := strconv.Atoi(m[2]); port < 1 || port > 65535 {
			return fmt.Errorf("peer endpoint %q is not host:port", p.Endpoint)
		}
		if seen[p.PublicKey] || seen[p.Address] {
			return errors.New("two peers share a key or an address")
		}
		seen[p.PublicKey], seen[p.Address] = true, true
	}
	return nil
}

// ValidKey: base64 of exactly 32 bytes.
func ValidKey(k string) bool {
	b, err := base64.StdEncoding.DecodeString(k)
	return err == nil && len(b) == 32 && base64.StdEncoding.EncodeToString(b) == k
}

// ── setting it up ───────────────────────────────────────────────────────────

// Apply brings the machine to want; nil takes the tunnel down. Nothing runs
// when it is already in place — but a missing interface or firewall table
// (someone removed it, or a reboot) is put back.
func (t *Tunnel) Apply(ctx context.Context, want *Want) error {
	if want == nil {
		return t.down(ctx)
	}
	if err := Check(want); err != nil {
		t.err = "Vigrix sent a tunnel this server refuses: " + err.Error()
		return errors.New(t.err)
	}
	fp := fingerprint(want)
	if fp == t.last && t.intact(ctx) {
		return nil
	}
	if err := t.up(ctx, want); err != nil {
		t.last, t.err = "", err.Error()
		return err
	}
	t.last, t.err = fp, ""
	if b, err := json.Marshal(want); err == nil {
		if err := t.w.WriteFile(WantPath(t.dir), b, 0o600); err != nil {
			return fmt.Errorf("the tunnel is up, but its record could not be kept: %w", err)
		}
	}
	return nil
}

func fingerprint(w *Want) string {
	b, _ := json.Marshal(w)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Missing: the tools the tunnel needs that this machine lacks.
func Missing(ctx context.Context, h host.Host) []string {
	var miss []string
	for _, c := range [][]string{{"ip", "-V"}, {"wg", "--version"}, {"nft", "--version"}} {
		if _, err := h.Run(ctx, c[0], c[1:]...); errors.Is(err, host.ErrNoTool) {
			miss = append(miss, c[0])
		}
	}
	return miss
}

// Needs: in words, what to install for the missing tools.
func Needs(miss []string) string {
	pkg := map[string]string{"ip": "iproute2", "wg": "wireguard-tools", "nft": "nftables"}
	var p []string
	for _, m := range miss {
		p = append(p, pkg[m])
	}
	return fmt.Sprintf("Vigrix Access needs %s — install it with your package manager (apt install / dnf install %s)", strings.Join(p, ", "), strings.Join(p, " "))
}

func (t *Tunnel) intact(ctx context.Context) bool {
	_, e1 := t.h.Run(ctx, "ip", "link", "show", "dev", Interface)
	_, e2 := t.h.Run(ctx, "nft", "list", "table", "inet", Table)
	return e1 == nil && e2 == nil
}

func (t *Tunnel) change(ctx context.Context, name string, args ...string) error {
	_, err := t.w.Change(ctx, timeout, name, args...)
	var ee *host.ExitError
	if errors.As(err, &ee) && ee.Stderr != "" {
		return fmt.Errorf("%s %s: %s", name, strings.Join(args, " "), ee.Stderr)
	}
	if err != nil {
		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

func (t *Tunnel) up(ctx context.Context, w *Want) error {
	if miss := Missing(ctx, t.h); len(miss) > 0 {
		return errors.New(Needs(miss))
	}
	key, err := t.privateKey()
	if err != nil {
		return err
	}
	// 1. The firewall first: the interface never exists without it.
	if err := t.w.WriteFile(t.rulesPath(), []byte(Rules(w.Address, w.Ports)), 0o600); err != nil {
		return err
	}
	if err := t.change(ctx, "nft", "-f", t.rulesPath()); err != nil {
		return fmt.Errorf("the tunnel's firewall could not be set: %w", err)
	}
	// 2. The interface.
	if _, err := t.h.Run(ctx, "ip", "link", "show", "dev", Interface); err != nil {
		if err := t.change(ctx, "ip", "link", "add", "dev", Interface, "type", "wireguard"); err != nil {
			return fmt.Errorf("this kernel has no WireGuard (it needs Linux 5.6 or later, or wireguard-dkms): %w", err)
		}
	}
	// 3. Its key and peers: wg syncconf changes only what differs, so people
	// already connected stay connected.
	if err := t.w.WriteFile(t.confPath(), []byte(Conf(key, w.Peers)), 0o600); err != nil {
		return err
	}
	if err := t.change(ctx, "wg", "syncconf", Interface, t.confPath()); err != nil {
		return err
	}
	// 4. Its address, then up.
	out, _ := t.h.Run(ctx, "ip", "-4", "-o", "address", "show", "dev", Interface)
	if have := addresses(string(out)); len(have) != 1 || have[0] != w.Address+"/32" {
		if err := t.change(ctx, "ip", "address", "flush", "dev", Interface); err != nil {
			return err
		}
		if err := t.change(ctx, "ip", "address", "add", w.Address+"/32", "dev", Interface); err != nil {
			return err
		}
	}
	if err := t.change(ctx, "ip", "link", "set", "dev", Interface, "up"); err != nil {
		return err
	}
	// 5. One route per peer, nothing more.
	out, _ = t.h.Run(ctx, "ip", "-4", "-o", "route", "show", "dev", Interface)
	have := map[string]bool{}
	for _, r := range routes(string(out)) {
		have[r] = true
	}
	want := map[string]bool{}
	for _, p := range w.Peers {
		want[p.Address] = true
		if !have[p.Address] {
			if err := t.change(ctx, "ip", "-4", "route", "replace", p.Address+"/32", "dev", Interface); err != nil {
				return err
			}
		}
	}
	for r := range have {
		if !want[r] {
			if err := t.change(ctx, "ip", "-4", "route", "del", r, "dev", Interface); err != nil {
				return err
			}
		}
	}
	return nil
}

// down: no tunnel. Only when this agent set one up before (its record is
// there), so a server that never turned Access on runs nothing.
func (t *Tunnel) down(ctx context.Context) error {
	if _, err := t.h.Stat(WantPath(t.dir)); err != nil && t.last == "" {
		return nil
	}
	var errs []error
	if _, err := t.h.Run(ctx, "ip", "link", "show", "dev", Interface); err == nil {
		errs = append(errs, t.change(ctx, "ip", "link", "del", "dev", Interface))
	}
	if _, err := t.h.Run(ctx, "nft", "list", "table", "inet", Table); err == nil {
		errs = append(errs, t.change(ctx, "nft", "delete", "table", "inet", Table))
	}
	for _, p := range []string{t.confPath(), t.rulesPath(), WantPath(t.dir)} {
		errs = append(errs, t.w.Remove(p))
	}
	t.last, t.err = "", ""
	return errors.Join(errs...)
}

// Forget: the tunnel down and its key gone (uninstall).
func (t *Tunnel) Forget(ctx context.Context) error {
	t.last = "forget"
	return errors.Join(t.down(ctx), t.w.Remove(t.keyPath()))
}

// ── the files ───────────────────────────────────────────────────────────────

// Rules: the nftables table. On the tunnel, a new connection may reach only
// the server's own tunnel address, on the chosen TCP ports (and ping). Nothing
// is forwarded to or from the tunnel, and the server can't open connections
// to people's devices. Loaded with `nft -f` in one step: the first two lines
// make sure the table exists, then replace it whole.
func Rules(address string, ports []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s\ndelete table inet %[1]s\ntable inet %[1]s {\n", Table)
	fmt.Fprintf(&b, "\tchain input {\n\t\ttype filter hook input priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %q ct state established,related accept\n", Interface)
	if len(ports) > 0 {
		p := make([]string, len(ports))
		for i, n := range ports {
			p[i] = strconv.Itoa(n)
		}
		fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s tcp dport { %s } accept\n", Interface, address, strings.Join(p, ", "))
	}
	fmt.Fprintf(&b, "\t\tiifname %q ip daddr %s icmp type echo-request accept\n", Interface, address)
	fmt.Fprintf(&b, "\t\tiifname %q drop\n\t}\n", Interface)
	fmt.Fprintf(&b, "\tchain forward {\n\t\ttype filter hook forward priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\tiifname %q drop\n\t\toifname %q drop\n\t}\n", Interface, Interface)
	fmt.Fprintf(&b, "\tchain output {\n\t\ttype filter hook output priority -10; policy accept;\n")
	fmt.Fprintf(&b, "\t\toifname %q ct state established,related accept\n\t\toifname %q drop\n\t}\n}\n", Interface, Interface)
	return b.String()
}

// Conf: the interface's WireGuard config for `wg syncconf` (no addresses:
// those are set with ip). Every value was checked (Check).
func Conf(key *ecdh.PrivateKey, peers []protocol.AccessPeer) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[Interface]\nPrivateKey = %s\n", base64.StdEncoding.EncodeToString(key.Bytes()))
	ps := append([]protocol.AccessPeer(nil), peers...)
	sort.Slice(ps, func(i, j int) bool { return ps[i].PublicKey < ps[j].PublicKey })
	for _, p := range ps {
		fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s\nPersistentKeepalive = %d\n", p.PublicKey, p.Address, p.Endpoint, keepalive)
	}
	return b.String()
}

// addresses: the inet addresses in `ip -4 -o address show` output.
func addresses(out string) []string {
	var a []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			if f[i] == "inet" {
				a = append(a, f[i+1])
			}
		}
	}
	return a
}

// routes: the destinations in `ip -4 -o route show dev` output, without /32.
func routes(out string) []string {
	var r []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 {
			r = append(r, strings.TrimSuffix(f[0], "/32"))
		}
	}
	return r
}

// ── who connected ───────────────────────────────────────────────────────────

// Handshakes: each peer's last WireGuard handshake (never-seen peers left out).
func (t *Tunnel) Handshakes(ctx context.Context) []protocol.AccessHandshake {
	out, err := t.h.Run(ctx, "wg", "show", Interface, "latest-handshakes")
	hs := []protocol.AccessHandshake{}
	if err != nil {
		return hs
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || !ValidKey(f[0]) {
			continue
		}
		if s, err := strconv.ParseInt(f[1], 10, 64); err == nil && s > 0 {
			hs = append(hs, protocol.AccessHandshake{PublicKey: f[0], At: time.Unix(s, 0).UTC().Format(time.RFC3339)})
		}
	}
	return hs
}
