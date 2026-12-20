package relay

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"
)

func seq(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

// Expected values from Python's hashlib.blake2s.
func TestBlake2s(t *testing.T) {
	cases := []struct {
		size     int
		key, msg []byte
		want     string
	}{
		{32, nil, []byte("abc"), "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"},
		{32, nil, nil, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"},
		{32, seq(32), nil, "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49"},
		{16, seq(16), seq(200), "b8d300fa7937e4d1e67c8468df4c9a43"},
		{32, nil, seq(64), "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e"},
		{32, nil, seq(65), "1b53ee94aaf34e4b159d48de352c7f0661d0a40edff95a0b1639b4090e974472"},
	}
	for _, c := range cases {
		if got := hex.EncodeToString(blake2s(c.size, c.key, c.msg)); got != c.want {
			t.Errorf("blake2s(%d, key %d bytes, msg %d bytes) = %s, want %s", c.size, len(c.key), len(c.msg), got, c.want)
		}
	}
}

func TestMac1(t *testing.T) {
	pub := make([]byte, 32)
	for i := range pub {
		pub[i] = 7
	}
	msg := make([]byte, initSize)
	msg[0] = msgInit
	for i := 4; i < initSize; i++ {
		msg[i] = byte(((i - 4) * 13) % 256)
	}
	// Python: blake2s(msg[:116], key=blake2s(b"mac1----"+pub).digest(), digest_size=16)
	if got := hex.EncodeToString(blake2s(16, mac1Key(pub), msg[:116])); got != "d290302e0db79d763765beabeaf85088" {
		t.Fatalf("mac1 %s", got)
	}
}

func TestKind(t *testing.T) {
	mk := func(t byte, n int) []byte { b := make([]byte, n); b[0] = t; return b }
	ok := map[int][]byte{msgInit: mk(1, 148), msgResponse: mk(2, 92), msgCookie: mk(3, 64), msgData: mk(4, 32)}
	for want, p := range ok {
		if got := kind(p); got != want {
			t.Errorf("type %d: got %d", want, got)
		}
	}
	if kind(mk(4, 48)) != msgData || kind(mk(4, 33)) != 0 || kind(mk(1, 147)) != 0 || kind(mk(5, 148)) != 0 || kind([]byte{1}) != 0 {
		t.Error("a malformed message passed")
	}
	bad := mk(1, 148)
	bad[2] = 1
	if kind(bad) != 0 {
		t.Error("reserved bytes must be zero")
	}
}

type peer struct {
	pub  []byte
	conn *net.UDPConn
}

func newPeer(t *testing.T) *peer {
	t.Helper()
	pub := make([]byte, 32)
	rand.Read(pub)
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &peer{pub: pub, conn: c}
}

func (p *peer) key() string { return base64.StdEncoding.EncodeToString(p.pub) }

// handshake: an initiation meant for to (its mac1 is right for to's key).
func handshake(to *peer) []byte {
	m := make([]byte, initSize)
	m[0] = msgInit
	rand.Read(m[4:116])
	copy(m[116:132], blake2s(16, mac1Key(to.pub), m[:116]))
	return m
}

// settle: the relay's two sides run on their own; let it take in what was sent.
func settle() { time.Sleep(50 * time.Millisecond) }

func data() []byte {
	m := make([]byte, 48)
	m[0] = msgData
	rand.Read(m[4:])
	return m
}

func (p *peer) send(t *testing.T, port int, pkt []byte) {
	t.Helper()
	if _, err := p.conn.WriteToUDPAddrPort(pkt, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))); err != nil {
		t.Fatal(err)
	}
}

// got: the next packet within a moment, or nil.
func (p *peer) got() []byte {
	p.conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	b := make([]byte, maxPacket)
	n, _, err := p.conn.ReadFromUDPAddrPort(b)
	if err != nil {
		return nil
	}
	return b[:n]
}

func freePorts(t *testing.T, n int) []int {
	var ports []int
	for len(ports) < n {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		ports = append(ports, c.LocalAddr().(*net.UDPAddr).Port)
		c.Close()
	}
	return ports
}

func TestRelayForwardsOnlyBetweenLearnedEnds(t *testing.T) {
	client, server, stranger := newPeer(t), newPeer(t), newPeer(t)
	ports := freePorts(t, 2)
	r := &Relay{Bind: "127.0.0.1"}
	defer r.Close()
	if opened, _, errs := r.Sync([]Route{{ClientPort: ports[0], ServerPort: ports[1], ClientKey: client.key(), ServerKey: server.key()}}); opened != 1 || len(errs) > 0 {
		t.Fatalf("opened %d, %v", opened, errs)
	}

	// The server's keepalive handshake (meant for the client) tells the relay where the server is.
	server.send(t, ports[1], handshake(client))
	settle()
	// The client connects: its handshake reaches the server.
	hs := handshake(server)
	client.send(t, ports[0], hs)
	if got := server.got(); string(got) != string(hs) {
		t.Fatalf("the server got %d bytes", len(got))
	}
	// Data both ways.
	d := data()
	server.send(t, ports[1], d)
	if got := client.got(); string(got) != string(d) {
		t.Fatal("the client got nothing back")
	}
	client.send(t, ports[0], d)
	if server.got() == nil {
		t.Fatal("client data did not reach the server")
	}

	// A stranger: junk, data and a handshake for the wrong key change nothing.
	stranger.send(t, ports[0], []byte("hello"))
	stranger.send(t, ports[0], data())
	stranger.send(t, ports[0], handshake(stranger))
	stranger.send(t, ports[1], handshake(server)) // server side, but meant for the server, not the client
	if server.got() != nil {
		t.Fatal("a stranger's packet reached the server")
	}
	server.send(t, ports[1], data())
	if client.got() == nil {
		t.Fatal("the stranger took the client's place")
	}
	if stranger.got() != nil {
		t.Fatal("the stranger got the server's traffic")
	}
}

func TestRelaySyncClosesAndRekeys(t *testing.T) {
	client, server := newPeer(t), newPeer(t)
	ports := freePorts(t, 2)
	r := &Relay{Bind: "127.0.0.1"}
	defer r.Close()
	rt := Route{ClientPort: ports[0], ServerPort: ports[1], ClientKey: client.key(), ServerKey: server.key()}
	r.Sync([]Route{rt})

	// A fresh config: the client has a new key, the ports stay.
	fresh := newPeer(t)
	rt.ClientKey = fresh.key()
	if opened, closed, errs := r.Sync([]Route{rt}); opened != 0 || closed != 0 || len(errs) > 0 {
		t.Fatalf("rekey reopened: %d %d %v", opened, closed, errs)
	}
	// The server's handshake must now be meant for the NEW key to be learned.
	server.send(t, ports[1], handshake(client))
	hs := handshake(server)
	fresh.send(t, ports[0], hs)
	if server.got() != nil {
		t.Fatal("a handshake for the old key was learned")
	}
	server.send(t, ports[1], handshake(fresh))
	if fresh.got() == nil { // forwarded to the client the relay learned: it has both ends now
		t.Fatal("the server's handshake for the new key did not reach the client")
	}
	fresh.send(t, ports[0], hs)
	if server.got() == nil {
		t.Fatal("the new key's handshake did not get through")
	}

	if _, closed, _ := r.Sync(nil); closed != 1 || r.Len() != 0 {
		t.Fatalf("closed %d, open %d", closed, r.Len())
	}
	// The ports are free again.
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: ports[0]})
	if err != nil {
		t.Fatalf("port still held: %v", err)
	}
	c.Close()
	if _, _, errs := r.Sync([]Route{{ClientPort: ports[0], ServerPort: ports[1], ClientKey: "bad", ServerKey: server.key()}}); len(errs) != 1 {
		t.Fatal("a bad key was opened")
	}
}
