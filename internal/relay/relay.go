// Package relay is the Vigrix Access relay (vigrix-backend docs/access-plan.md):
// it forwards WireGuard packets between a person's device and their server,
// each of which reaches the relay outbound — no open port on the server, and
// it works behind NAT.
//
// The relay holds no keys and can't read what it forwards: WireGuard runs end
// to end. Each route is a pair of UDP ports — the person's device sends to
// the client port, the server to the server port — and the relay passes
// packets from one to the other.
//
// It learns where each side is ONLY from a handshake message whose mac1 is
// right for the other side's public key (BLAKE2s, as WireGuard defines it),
// and forwards only from the address it learned. Someone who finds a port
// can't redirect a tunnel or push packets through it; the worst they can do
// is replay a handshake they saw on the wire, which they could block anyway.
package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Route: one person's device × one server, as the backend lists it (public keys only).
type Route struct {
	ClientPort int    `json:"clientPort"`
	ServerPort int    `json:"serverPort"`
	ClientKey  string `json:"clientKey"`
	ServerKey  string `json:"serverKey"`
}

// WireGuard message types and sizes.
const (
	msgInit     = 1
	msgResponse = 2
	msgCookie   = 3
	msgData     = 4
	initSize    = 148
	respSize    = 92
	cookieSize  = 64
	dataMin     = 32
	maxPacket   = 2048
)

// kind: the message's type when it is a well-formed WireGuard message, else 0.
func kind(p []byte) int {
	if len(p) < 4 || p[1] != 0 || p[2] != 0 || p[3] != 0 {
		return 0
	}
	switch t := int(p[0]); {
	case t == msgInit && len(p) == initSize, t == msgResponse && len(p) == respSize, t == msgCookie && len(p) == cookieSize:
		return t
	case t == msgData && len(p) >= dataMin && (len(p)-dataMin)%16 == 0:
		return t
	}
	return 0
}

// mac1Key: HASH("mac1----" || the receiver's public key), the key of every
// handshake message's mac1 sent to that receiver.
func mac1Key(pub []byte) []byte { return blake2s(32, nil, append([]byte("mac1----"), pub...)) }

// handshakeFor: p is a handshake message whose mac1 says it is meant for the
// holder of the public key behind mk.
func handshakeFor(p []byte, mk []byte) bool {
	t := kind(p)
	if t != msgInit && t != msgResponse {
		return false
	}
	n := len(p)
	return bytes.Equal(blake2s(16, mk, p[:n-32]), p[n-32:n-16])
}

// side: one end of a pair — its socket, the mac1 key of what it RECEIVES
// from (the other side's key: a packet coming in here is meant for there),
// and the address it learned.
type side struct {
	conn  *net.UDPConn
	mk    atomic.Pointer[[]byte]
	learn atomic.Pointer[netip.AddrPort]
}

type pair struct {
	route          Route
	client, server side
	stop           chan struct{}
	packets        atomic.Uint64
}

// Relay: the open pairs, by client port.
type Relay struct {
	// Bind: the local address to listen on ("" = every address).
	Bind  string
	mu    sync.Mutex
	pairs map[int]*pair
}

// Sync opens, keeps and closes pairs to match routes. A route whose ports
// can't be opened is skipped and said; the others go on.
func (r *Relay) Sync(routes []Route) (opened, closed int, errs []error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pairs == nil {
		r.pairs = map[int]*pair{}
	}
	want := map[int]Route{}
	for _, rt := range routes {
		if rt.ClientPort == rt.ServerPort || rt.ClientPort < 1 || rt.ClientPort > 65535 || rt.ServerPort < 1 || rt.ServerPort > 65535 {
			continue
		}
		want[rt.ClientPort] = rt
	}
	for port, p := range r.pairs {
		rt, ok := want[port]
		if !ok || rt.ServerPort != p.route.ServerPort {
			p.close()
			delete(r.pairs, port)
			closed++
			continue
		}
		if rt != p.route {
			// A new key (a fresh config, a reinstalled server): the same ports, checked against it from now.
			if err := p.setKeys(rt); err != nil {
				errs = append(errs, err)
				continue
			}
			p.route = rt
		}
	}
	for port, rt := range want {
		if _, ok := r.pairs[port]; ok {
			continue
		}
		p, err := r.open(rt)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		r.pairs[port] = p
		opened++
	}
	return opened, closed, errs
}

// Len: how many pairs are open.
func (r *Relay) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pairs)
}

// Packets: how many packets were forwarded, in all.
func (r *Relay) Packets() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var n uint64
	for _, p := range r.pairs {
		n += p.packets.Load()
	}
	return n
}

// Close closes every pair.
func (r *Relay) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for port, p := range r.pairs {
		p.close()
		delete(r.pairs, port)
	}
}

func decodeKey(k string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil || len(b) != 32 {
		return nil, errors.New("not a WireGuard public key")
	}
	return b, nil
}

func (p *pair) setKeys(rt Route) error {
	ck, err := decodeKey(rt.ClientKey)
	if err != nil {
		return err
	}
	sk, err := decodeKey(rt.ServerKey)
	if err != nil {
		return err
	}
	// What arrives from the client is meant for the server, and the other way round.
	toServer, toClient := mac1Key(sk), mac1Key(ck)
	p.client.mk.Store(&toServer)
	p.server.mk.Store(&toClient)
	return nil
}

func (r *Relay) listen(port int) (*net.UDPConn, error) {
	addr := &net.UDPAddr{Port: port}
	if r.Bind != "" {
		addr.IP = net.ParseIP(r.Bind)
	}
	return net.ListenUDP("udp", addr)
}

func (r *Relay) open(rt Route) (*pair, error) {
	p := &pair{route: rt, stop: make(chan struct{})}
	if err := p.setKeys(rt); err != nil {
		return nil, err
	}
	var err error
	if p.client.conn, err = r.listen(rt.ClientPort); err != nil {
		return nil, err
	}
	if p.server.conn, err = r.listen(rt.ServerPort); err != nil {
		p.client.conn.Close()
		return nil, err
	}
	go p.forward(&p.client, &p.server)
	go p.forward(&p.server, &p.client)
	return p, nil
}

func (p *pair) close() {
	close(p.stop)
	p.client.conn.Close()
	p.server.conn.Close()
}

// forward: what arrives on from goes out of to, to the address to learned.
func (p *pair) forward(from, to *side) {
	buf := make([]byte, maxPacket)
	for {
		n, src, err := from.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			select {
			case <-p.stop:
				return
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := buf[:n]
		if kind(pkt) == 0 {
			continue
		}
		src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		known := from.learn.Load()
		if known == nil || *known != src {
			// A new address only with a handshake meant for the other side.
			if !handshakeFor(pkt, *from.mk.Load()) {
				continue
			}
			from.learn.Store(&src)
		}
		dst := to.learn.Load()
		if dst == nil {
			continue
		}
		if _, err := to.conn.WriteToUDPAddrPort(pkt, *dst); err == nil {
			p.packets.Add(1)
		}
	}
}

// Fetch: the routes, from the backend.
type Fetch func(ctx context.Context) ([]Route, error)

// Run syncs every interval until ctx ends. When the backend can't be reached
// the pairs stay as they are: people already connected stay connected.
func (r *Relay) Run(ctx context.Context, fetch Fetch, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	stats := time.Now()
	for {
		routes, err := fetch(ctx)
		if err != nil {
			slog.Warn("could not fetch the routes; keeping the ones open", "err", err, "open", r.Len())
		} else {
			opened, closed, errs := r.Sync(routes)
			if opened+closed > 0 {
				slog.Info("routes changed", "opened", opened, "closed", closed, "open", r.Len())
			}
			for _, e := range errs {
				slog.Warn("a route could not be opened", "err", e)
			}
		}
		if time.Since(stats) > 5*time.Minute {
			slog.Info("relaying", "routes", r.Len(), "packets", r.Packets())
			stats = time.Now()
		}
		select {
		case <-ctx.Done():
			r.Close()
			return
		case <-t.C:
		}
	}
}
