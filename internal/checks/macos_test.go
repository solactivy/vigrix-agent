package checks

import (
	"strings"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func macEnv(h *host.Fake) *Env {
	e := env(h)
	e.Family, e.Kind, e.Mac = "macos", "workstation", inventory.MacInfo{Version: "26.3", Build: "25D125"}
	return e
}

const fw = "socketfilterfw --getglobalstate"

func TestMacFirewall(t *testing.T) {
	on := &host.Fake{Commands: map[string]string{
		fw:                                "Firewall is enabled. (State = 1)\n",
		"socketfilterfw --getstealthmode": "Firewall stealth mode is on\n",
		"socketfilterfw --getblockall":    "Firewall has block all state set to disabled.\n",
	}}
	expect(t, "on", MacFirewall(ctx, macEnv(on)), protocol.Pass, "on (stealth mode on)")
	blockAll := &host.Fake{Commands: map[string]string{fw: "Firewall is blocking all non-essential incoming connections. (State = 2)\n", "socketfilterfw --getblockall": "Firewall has block all state set to enabled.\n"}}
	expect(t, "block all", MacFirewall(ctx, macEnv(blockAll)), protocol.Pass, "all incoming connections blocked")
	off := &host.Fake{Commands: map[string]string{fw: "Firewall is disabled. (State = 0)\n"}}
	expect(t, "off", MacFirewall(ctx, macEnv(off)), protocol.Fail, "firewall is off")
	e := macEnv(off)
	e.Processes = map[string]bool{"little snitch agent": true}
	expect(t, "off, Little Snitch", MacFirewall(ctx, e), protocol.Warn, "Little Snitch is running")
	// Older macOS printed no state number.
	expect(t, "old wording", MacFirewall(ctx, macEnv(&host.Fake{Commands: map[string]string{fw: "Firewall is enabled.\n"}})), protocol.Pass, "is on")
	expect(t, "odd output", MacFirewall(ctx, macEnv(&host.Fake{Commands: map[string]string{fw: "???\n"}})), protocol.Skipped, "doesn't know")
	expect(t, "no tool", MacFirewall(ctx, macEnv(&host.Fake{})), protocol.Skipped, "not on this Mac")
}

func TestMacMalwareProtection(t *testing.T) {
	e := macEnv(&host.Fake{})
	e.Processes = map[string]bool{"falcond": true, "com.crowdstrike.falcon.agent": true, "launchd": true}
	expect(t, "falcon", MacMalwareProtection(ctx, e), protocol.Pass, "CrowdStrike Falcon running")

	fresh := &host.Fake{Commands: map[string]string{"xprotect version": "Version: 5380 Installed: 2026-12-18 11:35:23 +0000\n"}}
	expect(t, "XProtect current", MacMalwareProtection(ctx, macEnv(fresh)), protocol.Pass, "current (version 5380, updated yesterday)")
	stale := &host.Fake{Commands: map[string]string{"xprotect version": "Version: 5290 Installed: 2026-09-01 08:00:00 +0000\n"}}
	expect(t, "XProtect stale", MacMalwareProtection(ctx, macEnv(stale)), protocol.Warn, "109 days ago")

	// macOS 14 and older: no xprotect tool, the bundle's version and date.
	bundle := &host.Fake{
		Files:    map[string]string{xprotectBundle: `<plist><dict><key>CFBundleShortVersionString</key><string>5272</string></dict></plist>`},
		ModTimes: map[string]time.Time{xprotectBundle: now.Add(-3 * 24 * time.Hour)},
	}
	expect(t, "bundle", MacMalwareProtection(ctx, macEnv(bundle)), protocol.Pass, "version 5272, updated 3 days ago")
	expect(t, "nothing readable", MacMalwareProtection(ctx, macEnv(&host.Fake{})), protocol.Skipped, "could not be read")
}

func suPlist(body string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>` + body + `</dict></plist>`
}

const lastCheck = `<key>LastSuccessfulDate</key><date>2026-12-19T09:34:30Z</date>`

// This Mac on 26.3: 26.7.4 waiting, first offered on 14 December; macOS 27
// offered as an upgrade; developer tools waiting.
const waiting = `<key>RecommendedUpdates</key><array>
	<dict><key>Display Name</key><string>Command Line Tools for Xcode 26.5</string><key>Display Version</key><string>26.5</string><key>Identifier</key><string>Command Line Tools for Xcode 26.5</string><key>Product Key</key><string>047-91568</string></dict>
	<dict><key>Display Name</key><string>macOS 27.3</string><key>Display Version</key><string>27.3</string><key>Identifier</key><string>MSU_UPDATE_26C62_patch_27.3_major</string></dict>
	<dict><key>Display Name</key><string>macOS Tahoe 26.7.4</string><key>Display Version</key><string>26.7.4</string><key>Identifier</key><string>MSU_UPDATE_25G429_patch_26.7.4_minor</string></dict>
</array>`

func TestMacUpdates(t *testing.T) {
	read := func(body string) protocol.CheckResult {
		return MacUpdates(ctx, macEnv(&host.Fake{Files: map[string]string{softwareUpdatePlist: suPlist(body)}}))
	}
	expect(t, "up to date", read(lastCheck), protocol.Pass, "up to date.")
	expect(t, "only an upgrade and tools", read(lastCheck+`<key>RecommendedUpdates</key><array>
		<dict><key>Display Name</key><string>macOS 27.3</string><key>Identifier</key><string>MSU_UPDATE_26C62_patch_27.3_major</string></dict>
		<dict><key>Display Name</key><string>Command Line Tools for Xcode 26.5</string></dict></array>`), protocol.Pass, "macOS 27.3 (upgrade), Command Line Tools")

	// Just offered: a warning.
	offered := `<key>FirstOfferDateDictionary</key><dict>
		<key>MSU_UPDATE_25G429_patch_26.7.4_minor</key><date>2026-12-14T19:34:55Z</date>
		<key>MSU_UPDATE_26C62_patch_27.3_major</key><date>2026-09-14T21:53:07Z</date>
		<key>MSU_UPDATE_25C56_patch_26.2_minor</key><date>2025-12-12T10:00:00Z</date>
		<key>MSU_UPDATE_26X1_patch_27.1_minor</key><date>2026-01-05T10:00:00Z</date>
	</dict>`
	expect(t, "just offered", read(lastCheck+waiting+offered), protocol.Warn, "A macOS update is waiting: macOS Tahoe 26.7.4")

	// Behind since an older offer (26.4 on 4 March) that was never installed: the
	// upgrade to 27 and the 26.2 already installed don't count.
	behind := strings.Replace(offered, "</dict>", `<key>MSU_UPDATE_25E246_patch_26.4_minor</key><date>2026-03-04T18:00:00Z</date></dict>`, 1)
	expect(t, "behind for months", read(lastCheck+waiting+behind), protocol.Fail, "missing macOS updates for 289 days (since 4 March 2026): install macOS Tahoe 26.7.4")

	// No first-offer record: the agent's own memory decides.
	e := macEnv(&host.Fake{Files: map[string]string{softwareUpdatePlist: suPlist(lastCheck + waiting)}})
	e.FirstSeen = func(k string) time.Time {
		if k != "upd:MSU_UPDATE_25G429_patch_26.7.4_minor macOS Tahoe 26.7.4" {
			t.Errorf("key %q", k)
		}
		return now.Add(-20 * 24 * time.Hour)
	}
	expect(t, "agent's memory", MacUpdates(ctx, e), protocol.Fail, "for 20 days")
	e.FirstSeen = nil
	expect(t, "no memory (check)", MacUpdates(ctx, e), protocol.Warn, "is waiting")

	// Settings and the last check.
	expect(t, "stale check", read(`<key>LastSuccessfulDate</key><date>2026-11-01T00:00:00Z</date>`), protocol.Warn, "last looked for updates 48 days ago")
	expect(t, "never checked", read(``), protocol.Warn, "not recorded a successful update check")
	expect(t, "auto off", read(lastCheck+`<key>AutomaticCheckEnabled</key><false/><key>CriticalUpdateInstall</key><false/>`), protocol.Warn, "automatic update checks are off; security responses")
	// An MDM's setting wins over the Mac's own.
	managed := &host.Fake{Files: map[string]string{
		softwareUpdatePlist: suPlist(lastCheck + `<key>CriticalUpdateInstall</key><true/>`),
		managedUpdatePlist:  suPlist(`<key>CriticalUpdateInstall</key><false/>`),
	}}
	expect(t, "managed", MacUpdates(ctx, macEnv(managed)), protocol.Warn, "security responses and system files are not installed automatically")
	expect(t, "with waiting and warnings", read(`<key>AutomaticCheckEnabled</key><false/>`+lastCheck+waiting+behind), protocol.Fail, "Also: automatic update checks are off.")
	expect(t, "no file", MacUpdates(ctx, macEnv(&host.Fake{})), protocol.Skipped, "not recorded an update check")
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"26.10", "26.9", true}, {"26.4", "26.3", true}, {"26.3", "26.3", false}, {"26.3.1", "26.3", true}, {"26.2", "26.3", false}, {"27.0", "26.9", true}} {
		if newer(c.a, c.b) != c.want {
			t.Errorf("newer(%s, %s) != %v", c.a, c.b, c.want)
		}
	}
}

func TestMacOSSupported(t *testing.T) {
	check := func(version string, at time.Time) protocol.CheckResult {
		e := macEnv(&host.Fake{})
		e.Mac.Version, e.Now = version, at
		return MacOSSupported(ctx, e)
	}
	expect(t, "27", check("27.3", now), protocol.Pass, "macOS Golden Gate 27.3 still gets security updates")
	expect(t, "15", check("15.7.2", now), protocol.Pass, "Sequoia")
	expect(t, "14 ended", check("14.8.9", now), protocol.Fail, "ended around September 2026")
	expect(t, "10.15 ended", check("10.15.7", now), protocol.Fail, "Catalina")
	expect(t, "15 ending soon", check("15.8", time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)), protocol.Warn, "around September 2027")
	expect(t, "calendar out of date", check("15.8", time.Date(2027, 10, 1, 0, 0, 0, 0, time.UTC)), protocol.Skipped, "update the agent")
	expect(t, "unknown", check("28.0", now), protocol.Skipped, "not in the agent's support calendar")
	expect(t, "no version", check("", now), protocol.Skipped, "support calendar")
}

const disabled = "\n\tdisabled services = {\n\t\t\"com.apple.screensharing\" => disabled\n\t\t\"com.openssh.sshd\" => disabled\n\t}\n"

func TestMacSSH(t *testing.T) {
	pd := "launchctl print-disabled system"
	expect(t, "off", MacSSH(ctx, macEnv(&host.Fake{Commands: map[string]string{pd: disabled}})), protocol.Pass, "Remote Login (SSH) is off")
	on := &host.Fake{
		Files: map[string]string{"/etc/ssh/sshd_config": "Include /etc/ssh/sshd_config.d/*\n"},
		Commands: map[string]string{
			pd:        strings.Replace(disabled, `"com.openssh.sshd" => disabled`, `"com.openssh.sshd" => enabled`, 1),
			"sshd -T": "passwordauthentication yes\nkbdinteractiveauthentication no\nusepam yes\npermitrootlogin prohibit-password\n",
		},
	}
	expect(t, "on with passwords", MacSSH(ctx, macEnv(on)), protocol.Fail, "Remote Login is on. SSH: password login is on")
	on.Commands["sshd -T"] = "passwordauthentication no\nkbdinteractiveauthentication no\nusepam yes\npermitrootlogin no\n"
	expect(t, "on, keys only", MacSSH(ctx, macEnv(on)), protocol.Pass, "Remote Login is on. SSH: keys only")
	// Older macOS: "=> false" means not disabled.
	old := &host.Fake{Files: on.Files, Commands: map[string]string{pd: `"com.openssh.sshd" => false`, "sshd -T": on.Commands["sshd -T"]}}
	expect(t, "old wording", MacSSH(ctx, macEnv(old)), protocol.Pass, "Remote Login is on")
	// launchctl unreadable, but launchd listens on 22.
	e := macEnv(&host.Fake{Files: on.Files, Commands: map[string]string{"sshd -T": on.Commands["sshd -T"]}})
	e.Listening = []protocol.ListeningPort{{Port: 22, Proto: "tcp", Address: "::", Process: "launchd", Public: true}}
	expect(t, "port 22", MacSSH(ctx, e), protocol.Pass, "Remote Login is on")
	expect(t, "nothing readable", MacSSH(ctx, macEnv(&host.Fake{})), protocol.Skipped, "launchctl")
}

func TestMacScreenSharing(t *testing.T) {
	pd := "launchctl print-disabled system"
	expect(t, "off", MacScreenSharing(ctx, macEnv(&host.Fake{Commands: map[string]string{pd: disabled}})), protocol.Pass, "are off")
	on := &host.Fake{Commands: map[string]string{pd: strings.Replace(disabled, `"com.apple.screensharing" => disabled`, `"com.apple.screensharing" => enabled`, 1)}}
	expect(t, "on, workstation", MacScreenSharing(ctx, macEnv(on)), protocol.Warn, "Screen Sharing is on: anyone on the same network")
	e := macEnv(on)
	e.Kind = "server"
	expect(t, "on, server", MacScreenSharing(ctx, e), protocol.Fail, "port 5900")
	e = macEnv(&host.Fake{Commands: map[string]string{pd: disabled}})
	e.Processes = map[string]bool{"ardagent": true}
	e.Listening = []protocol.ListeningPort{{Port: 5900, Proto: "tcp", Address: "0.0.0.0", Process: "launchd", Public: true}}
	expect(t, "Remote Management", MacScreenSharing(ctx, e), protocol.Warn, "Remote Management is on")
}

func TestMacAdmins(t *testing.T) {
	h := func(members, users string) *host.Fake {
		return &host.Fake{Commands: map[string]string{
			"dscl . -read /Groups/admin GroupMembership": "GroupMembership: " + members + "\n",
			"dscl . -list /Users UniqueID":               users,
		}}
	}
	expect(t, "one", MacAdmins(ctx, macEnv(h("root anna", "anna 501\nroot 0\n"))), protocol.Pass, "Administrators: anna.")
	expect(t, "many", MacAdmins(ctx, macEnv(h("root a b c d e", "root 0\n"))), protocol.Warn, "5 accounts are administrators")
	expect(t, "second root", MacAdmins(ctx, macEnv(h("root anna", "root 0\ntoor 0\n"))), protocol.Fail, "toor")
	expect(t, "only root", MacAdmins(ctx, macEnv(h("root", "root 0\n"))), protocol.Pass, "No account")
	expect(t, "no dscl", MacAdmins(ctx, macEnv(&host.Fake{})), protocol.Skipped, "dscl")
}

func TestMacFileVault(t *testing.T) {
	fv := func(out string) *Env { return macEnv(&host.Fake{Commands: map[string]string{"fdesetup status": out}}) }
	expect(t, "on", MacFileVault(ctx, fv("FileVault is On.\n")), protocol.Pass, "encrypted")
	expect(t, "off", MacFileVault(ctx, fv("FileVault is Off.\n")), protocol.Fail, "can read its disk")
	e := fv("FileVault is Off.\n")
	e.Kind = "server"
	expect(t, "off, server", MacFileVault(ctx, e), protocol.Warn, "On a server that is common")
	expect(t, "encrypting", MacFileVault(ctx, fv("FileVault is On.\nEncryption in progress: Percent completed = 45.31\n")), protocol.Warn, "45.31 % done")
	expect(t, "decrypting", MacFileVault(ctx, fv("FileVault is On.\nDecryption in progress: Percent completed = 12.0\n")), protocol.Fail, "being turned off")
	expect(t, "next restart", MacFileVault(ctx, fv("FileVault is Off, but will be enabled after the next restart.\n")), protocol.Warn, "next restart")
	expect(t, "odd", MacFileVault(ctx, fv("hm\n")), protocol.Skipped, "doesn't know")
}

func TestMacSIPAndGatekeeper(t *testing.T) {
	run := func(cmd, out string) *Env { return macEnv(&host.Fake{Commands: map[string]string{cmd: out}}) }
	expect(t, "SIP on", MacSIP(ctx, run("csrutil status", "System Integrity Protection status: enabled.\n")), protocol.Pass, "is on")
	expect(t, "SIP off", MacSIP(ctx, run("csrutil status", "System Integrity Protection status: disabled.\n")), protocol.Fail, "is off")
	expect(t, "SIP custom", MacSIP(ctx, run("csrutil status", "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tKext Signing: disabled\n")), protocol.Warn, "partly off")
	expect(t, "Gatekeeper on", MacGatekeeper(ctx, run("spctl --status", "assessments enabled\n")), protocol.Pass, "is on")
	// spctl exits non-zero when off; what it printed still counts.
	off := &host.Fake{Commands: map[string]string{"spctl --status": "assessments disabled\n"}, Fail: map[string]int{"spctl --status": 1}}
	expect(t, "Gatekeeper off", MacGatekeeper(ctx, macEnv(off)), protocol.Fail, "is off")
	failedSilently := &host.Fake{Commands: map[string]string{"spctl --status": ""}, Fail: map[string]int{"spctl --status": 1}}
	expect(t, "spctl failed", MacGatekeeper(ctx, macEnv(failedSilently)), protocol.Skipped, "did not answer")
}

func TestMacPorts(t *testing.T) {
	e := macEnv(&host.Fake{})
	e.ExpectedPorts = map[string]bool{}
	e.Listening = []protocol.ListeningPort{
		{Port: 5000, Proto: "tcp", Address: "0.0.0.0", Process: "ControlCenter", Public: true},
		{Port: 5353, Proto: "udp", Address: "0.0.0.0", Process: "mDNSResponder", Public: true},
		{Port: 5900, Proto: "tcp", Address: "0.0.0.0", Process: "launchd", Public: true},
		{Port: 58990, Proto: "tcp", Address: "::", Process: "node", Public: true},
	}
	expect(t, "macOS's own", Ports(ctx, e), protocol.Pass, "Listening beyond this device")
	e.Listening = append(e.Listening, protocol.ListeningPort{Port: 8080, Proto: "tcp", Address: "0.0.0.0", Process: "python3", Public: true})
	expect(t, "new", Ports(ctx, e), protocol.Warn, "8080/tcp (python3)")
	e.Listening = append(e.Listening, protocol.ListeningPort{Port: 5432, Proto: "tcp", Address: "0.0.0.0", Process: "postgres", Public: true})
	expect(t, "risky", Ports(ctx, e), protocol.Fail, "PostgreSQL 5432/tcp")
}

// Every Mac check runs from fixtures in RunAll, and the checks the backend's
// catalogue doesn't know yet carry their own group and title.
func TestMacRunAll(t *testing.T) {
	e := macEnv(&host.Fake{Commands: map[string]string{"csrutil status": "System Integrity Protection status: enabled.\n"}})
	got := RunAll(ctx, e)
	var ids []string
	for _, r := range got {
		ids = append(ids, r.ID)
		if g, ok := ownChecks[r.ID]; ok && (r.Group != g[0] || r.Title != g[1]) {
			t.Errorf("%s: group %q title %q", r.ID, r.Group, r.Title)
		}
		if _, own := ownChecks[r.ID]; !own && (r.Group != "" || r.Title != "") {
			t.Errorf("%s: a catalogue check carries its own title", r.ID)
		}
	}
	if strings.Join(ids, ",") != "fw,edr,upd,os,ssh,ports,admins,disk,diskspace,sip,gatekeeper,screenshare" {
		t.Errorf("checks: %v", ids)
	}
}
