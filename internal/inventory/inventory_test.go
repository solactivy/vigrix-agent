package inventory

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

const procTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   113        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0F02000A:0016 0A02000A:C350 01 00000000:00000000 02:000A7D8A 00000000     0        0 33333 4 0000000000000000 20 4 30 10 -1
`

const procTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44445 1 0000000000000000 100 0 0 10 0
   2: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44446 1 0000000000000000 100 0 0 10 0
`

const procUDP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  10: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 55555 2 0000000000000000 0
  11: 00000000:D431 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 55556 2 0000000000000000 0
`

func TestListening(t *testing.T) {
	h := &host.Fake{
		Files: map[string]string{
			"/proc/net/tcp": procTCP, "/proc/net/tcp6": procTCP6, "/proc/net/udp": procUDP,
			"/proc/100/comm": "sshd\n", "/proc/200/comm": "postgres\n", "/proc/300/comm": "nginx\n",
			"/proc/self/comm": "x\n",
		},
		Links: map[string]string{
			"/proc/100/fd/3": "socket:[12345]", "/proc/100/fd/4": "socket:[44446]",
			"/proc/200/fd/5": "socket:[22222]", "/proc/300/fd/6": "socket:[44444]", "/proc/300/fd/7": "/var/log/nginx/access.log",
		},
	}
	got := Listening(h)
	want := []protocol.ListeningPort{
		{Port: 22, Proto: "tcp", Address: "0.0.0.0", Process: "sshd", Public: true},
		{Port: 22, Proto: "tcp", Address: "::", Process: "sshd", Public: true},
		{Port: 53, Proto: "udp", Address: "0.0.0.0", Public: true},
		{Port: 80, Proto: "tcp", Address: "::", Process: "nginx", Public: true},
		{Port: 5432, Proto: "tcp", Address: "127.0.0.1", Process: "postgres", Public: false},
		{Port: 8080, Proto: "tcp", Address: "127.0.0.1", Public: false},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Listening:\n got %+v\nwant %+v", got, want)
	}
}

func TestOSRelease(t *testing.T) {
	r := ParseOSRelease([]byte("PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\nID_LIKE=debian\n# comment\n"))
	if r != (OSRelease{ID: "ubuntu", IDLike: "debian", VersionID: "24.04", PrettyName: "Ubuntu 24.04.1 LTS"}) {
		t.Fatalf("got %+v", r)
	}
}

func TestMachineAndKind(t *testing.T) {
	h := &host.Fake{Files: map[string]string{"/etc/machine-id": "0123456789abcdef0123456789abcdef\n", "/etc/hostname": "srv-web-01\n"}}
	if id, err := MachineID(h); err != nil || id != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("MachineID = %q, %v", id, err)
	}
	if n := Hostname(h); n != "srv-web-01" {
		t.Fatalf("Hostname = %q", n)
	}
	if _, err := MachineID(&host.Fake{}); err == nil {
		t.Fatal("MachineID without a file should fail")
	}
	if GuessKind(h) != "server" {
		t.Fatal("no graphical target: server")
	}
	h.Links = map[string]string{"/etc/systemd/system/default.target": "/lib/systemd/system/graphical.target"}
	if GuessKind(h) != "workstation" {
		t.Fatal("graphical target: workstation")
	}
}

func TestSoftware(t *testing.T) {
	h := &host.Fake{Commands: map[string]string{
		"dpkg-query -W -f=${Package}\t${Version}\t${db:Status-Abbrev}\n": "zlib1g\t1:1.3\tii \nopenssl\t3.0.13\tii \nold-kernel\t5.15\trc \n",
	}}
	got := Software(context.Background(), h)
	want := []protocol.Software{{Name: "openssl", Version: "3.0.13"}, {Name: "zlib1g", Version: "1:1.3"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	rpm := &host.Fake{Commands: map[string]string{"rpm -qa --qf %{NAME}\t%{VERSION}-%{RELEASE}\n": "bash\t5.1.8-9.el9\ngpg-pubkey\tx-y\n"}}
	if got := Software(context.Background(), rpm); len(got) != 1 || got[0].Name != "bash" {
		t.Fatalf("rpm: %+v", got)
	}
}

// Nothing listening must still be a list: the backend refuses JSON null.
func TestListeningEmptyIsAList(t *testing.T) {
	b, _ := json.Marshal(Listening(&host.Fake{}))
	if string(b) != "[]" {
		t.Fatalf("got %s, want []", b)
	}
}
