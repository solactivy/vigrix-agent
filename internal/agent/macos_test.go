package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// A Mac made of fixtures: macOS 26.3 with an update waiting that macOS has no
// first-offer date for, so the agent's own memory decides how long.
func fakeMac() *host.Fake {
	return &host.Fake{
		Files: map[string]string{
			"/Library/Preferences/com.apple.SoftwareUpdate.plist": `<plist><dict>
				<key>LastSuccessfulDate</key><date>2026-12-19T09:00:00Z</date>
				<key>RecommendedUpdates</key><array><dict>
					<key>Display Name</key><string>macOS Tahoe 26.7.4</string>
					<key>Product Key</key><string>MSU_UPDATE_25G429_patch_26.7.4_minor</string>
				</dict></array></dict></plist>`,
			"/Applications/Slack.app/Contents/Info.plist": `<plist><dict><key>CFBundleName</key><string>Slack</string><key>CFBundleShortVersionString</key><string>4.47</string></dict></plist>`,
		},
		Commands: map[string]string{
			"sw_vers":                              "ProductName:\tmacOS\nProductVersion:\t26.3\nBuildVersion:\t25D125\n",
			"ioreg -rd1 -c IOPlatformExpertDevice": `"IOPlatformUUID" = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9"`,
			"scutil --get LocalHostName":           "Annas-MacBook-Pro\n",
			"ps -axo comm=":                        "/sbin/launchd\n/usr/libexec/rapportd\n",
			"lsof -nP -w +c 0 -iTCP -sTCP:LISTEN -iUDP -F pctPn": "p689\ncrapportd\nf10\ntIPv4\nPTCP\nn*:58990\n",
			"socketfilterfw --getglobalstate":                    "Firewall is enabled. (State = 1)\n",
			"fdesetup status":                                    "FileVault is On.\n",
			"csrutil status":                                     "System Integrity Protection status: enabled.\n",
			"spctl --status":                                     "assessments enabled\n",
			"launchctl print-disabled system":                    "\"com.openssh.sshd\" => disabled\n",
			"dscl . -read /Groups/admin GroupMembership":         "GroupMembership: root anna\n",
			"dscl . -list /Users UniqueID":                       "anna 501\nroot 0\n",
			"xprotect version":                                   "Version: 5380 Installed: 2026-12-18 11:35:23 +0000\n",
		},
		Disks: map[string]host.Space{"/System/Volumes/Data": {Total: 494 << 30, Free: 300 << 30, Avail: 300 << 30}},
	}
}

func TestMacIdentity(t *testing.T) {
	m := Machine{Host: fakeMac(), OS: "darwin"}
	if m.family() != "macos" {
		t.Fatalf("family %q", m.family())
	}
	me, err := identify(context.Background(), m)
	if err != nil || me.machineID != "0a1b2c3d-4e5f-6071-8293-a4b5c6d7e8f9" || me.hostname != "Annas-MacBook-Pro" ||
		me.osName != "macOS Tahoe 26.3" || me.kind != "workstation" {
		t.Fatalf("%+v %v", me, err)
	}
}

func TestMacCollect(t *testing.T) {
	m := Machine{Host: fakeMac(), OS: "darwin"}
	st := &State{}
	t0 := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	rep := Collect(context.Background(), m, "workstation", st, t0)
	status := map[string]string{}
	for _, c := range rep.Checks {
		status[c.ID] = c.Status
		if c.Status == protocol.Skipped {
			t.Errorf("%s skipped: %s", c.ID, c.Detail)
		}
	}
	if len(rep.Checks) != 12 || status["upd"] != protocol.Warn || status["fw"] != protocol.Pass {
		t.Errorf("checks: %v", status)
	}
	if len(rep.Software) != 1 || rep.Software[0].Name != "Slack" || len(rep.Listening) != 1 || rep.Listening[0].Process != "rapportd" {
		t.Errorf("inventory: %+v %+v", rep.Software, rep.Listening)
	}

	// Two weeks later the same update is still waiting: the agent remembers since when.
	rep = Collect(context.Background(), m, "workstation", st, t0.Add(15*24*time.Hour))
	for _, c := range rep.Checks {
		if c.ID == "upd" && (c.Status != protocol.Fail || !strings.Contains(c.Detail, "15 days")) {
			t.Errorf("upd after 15 days: %s %s", c.Status, c.Detail)
		}
	}
	// Installed: the memory forgets it.
	m.Host.(*host.Fake).Files["/Library/Preferences/com.apple.SoftwareUpdate.plist"] = `<plist><dict><key>LastSuccessfulDate</key><date>2027-01-04T09:00:00Z</date></dict></plist>`
	Collect(context.Background(), m, "workstation", st, t0.Add(16*24*time.Hour))
	if len(st.Seen) != 0 {
		t.Errorf("forgotten: %v", st.Seen)
	}
}
