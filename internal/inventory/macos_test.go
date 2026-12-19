package inventory

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
)

var bg = context.Background()

func TestReadMac(t *testing.T) {
	h := &host.Fake{Commands: map[string]string{"sw_vers": "ProductName:\t\tmacOS\nProductVersion:\t\t26.3\nBuildVersion:\t\t25D125\n"}}
	m, err := ReadMac(bg, h)
	if err != nil || m.Version != "26.3" || m.Build != "25D125" || m.Major() != "26" || m.PrettyName() != "macOS Tahoe 26.3" {
		t.Fatalf("%+v %v %q", m, err, m.PrettyName())
	}
	for v, want := range map[string]string{"10.15.7": "macOS Catalina 10.15.7", "27.3": "macOS Golden Gate 27.3", "28.0": "macOS 28.0", "": "macOS"} {
		if got := (MacInfo{Version: v}).PrettyName(); got != want {
			t.Errorf("%q: %q, want %q", v, got, want)
		}
	}
	if (MacInfo{Version: "10.15.7"}).Major() != "10.15" {
		t.Error("10.x major")
	}
	if _, err := ReadMac(bg, &host.Fake{Commands: map[string]string{"sw_vers": "ProductName: macOS\n"}}); err == nil {
		t.Error("no version: read")
	}
	if _, err := ReadMac(bg, &host.Fake{}); err == nil {
		t.Error("no sw_vers: read")
	}
}

func TestMacMachineID(t *testing.T) {
	out := `+-o J314sAP  <class IOPlatformExpertDevice, id 0x100000243, registered, matched, active, busy 0 (2 ms), retain 46>
    {
      "IOPlatformSerialNumber" = "C02XXXXXXXXX"
      "IOPlatformUUID" = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"
    }`
	id, err := MacMachineID(bg, &host.Fake{Commands: map[string]string{"ioreg -rd1 -c IOPlatformExpertDevice": out}})
	if err != nil || id != "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9" {
		t.Fatalf("%q %v", id, err)
	}
	if _, err := MacMachineID(bg, &host.Fake{Commands: map[string]string{"ioreg -rd1 -c IOPlatformExpertDevice": "nothing"}}); err == nil {
		t.Error("no UUID: read")
	}
}

func TestMacHostname(t *testing.T) {
	h := &host.Fake{Commands: map[string]string{"scutil --get LocalHostName": "Annas-MacBook-Pro\n"}}
	if n := MacHostname(bg, h); n != "Annas-MacBook-Pro" {
		t.Errorf("%q", n)
	}
}

// Real lsof field output, shortened: rapportd on both families, a database on
// loopback, a connected UDP socket, an unbound one, a UDP client port and
// sshd held by launchd.
const lsofOut = `p1
claunchd
f12
tIPv6
PTCP
n*:22
f13
tIPv4
PTCP
n*:22
p689
crapportd
f10
tIPv4
PTCP
n*:58990
f11
tIPv6
PTCP
n*:58990
p501
cpostgres
f7
tIPv6
PTCP
n[::1]:5432
f8
tIPv4
PTCP
n127.0.0.1:5432
p672
cidentityservicesd
f11
tIPv4
PUDP
n*:*
f12
tIPv4
PUDP
n192.168.1.20:5353->224.0.0.251:5353
p300
cmDNSResponder
f20
tIPv4
PUDP
n*:5353
f21
tIPv6
PUDP
n*:61000
f22
tIPv6
PUDP
n[fe80::1%lo0]:123
p900
cControlCenter
f30
tIPv4
PTCP
n192.168.1.20:7000
`

func TestParseLsof(t *testing.T) {
	got := parseLsof([]byte(lsofOut))
	var s []string
	for _, p := range got {
		s = append(s, fmt.Sprintf("%d/%s %s %s %v", p.Port, p.Proto, p.Address, p.Process, p.Public))
	}
	want := []string{
		"22/tcp 0.0.0.0 launchd true", "22/tcp :: launchd true",
		"123/udp fe80::1%lo0 mDNSResponder false",
		"5353/udp 0.0.0.0 mDNSResponder true",
		"5432/tcp 127.0.0.1 postgres false", "5432/tcp ::1 postgres false",
		"7000/tcp 192.168.1.20 ControlCenter true",
		"58990/tcp 0.0.0.0 rapportd true", "58990/tcp :: rapportd true",
	}
	if strings.Join(s, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(s, "\n"), strings.Join(want, "\n"))
	}
}

func TestMacListening(t *testing.T) {
	cmd := "lsof -nP -w +c 0 -iTCP -sTCP:LISTEN -iUDP -F pctPn"
	// lsof exits 1 when one of the files could not be looked at: its output still counts.
	h := &host.Fake{Commands: map[string]string{cmd: lsofOut}, Fail: map[string]int{cmd: 1}}
	if got := MacListening(bg, h); len(got) != 9 {
		t.Errorf("exit 1 with output: %d ports", len(got))
	}
	if got := MacListening(bg, &host.Fake{}); got == nil || len(got) != 0 {
		t.Errorf("no lsof: %v (must be an empty list, never nil)", got)
	}
}

func TestMacProcesses(t *testing.T) {
	h := &host.Fake{Commands: map[string]string{"ps -axo comm=": "/sbin/launchd\n/usr/libexec/logd\n/Library/CS/falcond\n/Applications/Little Snitch.app/Contents/MacOS/Little Snitch Agent\n\n"}}
	p := MacProcesses(bg, h)
	for _, n := range []string{"launchd", "logd", "falcond", "little snitch agent"} {
		if !p[n] {
			t.Errorf("%q missing: %v", n, p)
		}
	}
}

func info(name, version string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` +
		`<key>CFBundleName</key><string>` + name + `</string>` +
		`<key>CFBundleShortVersionString</key><string>` + version + `</string></dict></plist>`
}

func TestMacSoftware(t *testing.T) {
	h := &host.Fake{
		Files: map[string]string{
			"/Applications/Slack.app/Contents/Info.plist":                        info("Slack", "4.47.69"),
			"/Applications/Utilities/Tool.app/Contents/Info.plist":               info("$(PRODUCT_NAME)", "1.0"),
			"/Applications/Microsoft Teams.app/Contents/Info.plist":              info("Microsoft Teams", "25.1"),
			"/Applications/Broken.app/Contents/Info.plist":                       "garbage",
			"/Library/Application Support/Vendor/Helper.app/Contents/Info.plist": `<plist><dict><key>CFBundleVersion</key><string>7</string></dict></plist>`,
			"/Applications/Binary.app/Contents/Info.plist":                       "bplist00\x00",
		},
		Commands: map[string]string{"plutil -convert xml1 -o - /Applications/Binary.app/Contents/Info.plist": info("Binary", "2.0")},
	}
	var got []string
	for _, s := range MacSoftware(bg, h) {
		got = append(got, s.Name+" "+s.Version)
	}
	want := "Binary 2.0,Helper 7,Microsoft Teams 25.1,Slack 4.47.69,Tool 1.0"
	if strings.Join(got, ",") != want {
		t.Errorf("got %q, want %q", strings.Join(got, ","), want)
	}
}

func TestMacAdmins(t *testing.T) {
	h := &host.Fake{Commands: map[string]string{
		"dscl . -read /Groups/admin GroupMembership": "GroupMembership: root anna it-support\n",
		"dscl . -list /Users UniqueID":               "_amavisd 83\nanna 501\nit-support 502\nnobody -2\nroot 0\ntoor 0\n",
	}}
	admins, uid0, err := MacAdmins(bg, h)
	if err != nil || strings.Join(admins, ",") != "anna,it-support" || strings.Join(uid0, ",") != "toor" {
		t.Fatalf("%v %v %v", admins, uid0, err)
	}
	if _, _, err := MacAdmins(bg, &host.Fake{}); err == nil {
		t.Error("no dscl: read")
	}
}
