package checks

import (
	"strings"
	"testing"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

func winEnv(f *host.Fake, kind string) *Env {
	return &Env{Host: f, Family: "windows", Kind: kind, Processes: map[string]bool{}, Services: map[string]bool{}, Now: now,
		Win: inventory.WinInfo{Caption: "Microsoft Windows 11 Pro", DisplayVersion: "25H2", Edition: "Professional", Build: 26200, UBR: 7462, ProductType: 1}}
}

func ps1(script, out string) *host.Fake { return (&host.Fake{}).PS(script, out) }

const profilesOn = `[{"name":"Domain","enabled":"True","inbound":"Block"},{"name":"Private","enabled":"True","inbound":"NotConfigured"},{"name":"Public","enabled":"True","inbound":"Block"}]`

func TestWinFirewall(t *testing.T) {
	ws := "workstation"
	expect(t, "all on", WinFirewall(ctx, winEnv(ps1(winFirewallScript, `{"profiles":`+profilesOn+`,"products":[]}`), ws)), protocol.Pass, "every network type")
	off := `{"profiles":[{"name":"Domain","enabled":"True","inbound":"Block"},{"name":"Public","enabled":"False","inbound":"Block"},{"name":"Private","enabled":"True","inbound":"Allow"}],"products":null}`
	r := WinFirewall(ctx, winEnv(ps1(winFirewallScript, off), ws))
	expect(t, "public off", r, protocol.Fail, "off for Public networks")
	expect(t, "private allow", r, protocol.Fail, "every incoming connection in on Private")
	// ESET's firewall on, Windows Firewall off: someone filters.
	third := `{"profiles":[{"name":"Domain","enabled":"False","inbound":"Block"}],"products":{"name":"ESET Firewall","state":266240}}`
	expect(t, "third-party", WinFirewall(ctx, winEnv(ps1(winFirewallScript, third), ws)), protocol.Pass, "ESET Firewall is on")
	expect(t, "no PowerShell", WinFirewall(ctx, winEnv(&host.Fake{}, ws)), protocol.Skipped, "PowerShell is not available")
	expect(t, "error", WinFirewall(ctx, winEnv(ps1(winFirewallScript, `{"__error":"Access is denied."}`), ws)), protocol.Skipped, "Access is denied")
}

func TestWinMalwareProtection(t *testing.T) {
	ws := "workstation"
	fresh := `{"defender":{"av":true,"rtp":true,"mode":"Normal","signatures":"2026-12-19T06:00:00.0000000Z"},"defenderError":"","products":[{"name":"Windows Defender","state":397568}]}`
	expect(t, "defender", WinMalwareProtection(ctx, winEnv(ps1(winDefenderScript, fresh), ws)), protocol.Pass, "Microsoft Defender running")
	old := strings.Replace(fresh, "2026-12-19", "2026-12-10", 1)
	expect(t, "stale", WinMalwareProtection(ctx, winEnv(ps1(winDefenderScript, old), ws)), protocol.Warn, "9 days old")
	broken := strings.Replace(fresh, "2026-12-19", "2026-11-01", 1)
	expect(t, "broken", WinMalwareProtection(ctx, winEnv(ps1(winDefenderScript, broken), ws)), protocol.Fail, "not arriving")
	rtpOff := `{"defender":{"av":true,"rtp":false,"mode":"Normal","signatures":""},"defenderError":"","products":[]}`
	expect(t, "rtp off", WinMalwareProtection(ctx, winEnv(ps1(winDefenderScript, rtpOff), ws)), protocol.Fail, "real-time protection is off")
	// Defender passive, another product on: fine.
	passive := `{"defender":{"av":true,"rtp":false,"mode":"Passive Mode","signatures":""},"defenderError":"","products":[{"name":"Windows Defender","state":393472},{"name":"Sophos Intercept X","state":266240}]}`
	expect(t, "sophos", WinMalwareProtection(ctx, winEnv(ps1(winDefenderScript, passive), ws)), protocol.Pass, "Sophos Intercept X running")
	// A server: no Security Center, Defender removed, CrowdStrike's service running.
	e := winEnv(ps1(winDefenderScript, `{"defender":null,"defenderError":"Invalid class","products":[]}`), "server")
	expect(t, "nothing", WinMalwareProtection(ctx, e), protocol.Fail, "Invalid class")
	e.Services["csfalconservice"] = true
	expect(t, "falcon", WinMalwareProtection(ctx, e), protocol.Pass, "CrowdStrike Falcon running")
	outdated := `{"defender":null,"defenderError":"","products":{"name":"Avast Antivirus","state":397584}}`
	expect(t, "outdated", WinMalwareProtection(ctx, winEnv(ps1(winDefenderScript, outdated), ws)), protocol.Warn, "out-of-date signatures")
}

func TestWinSecurityUpdates(t *testing.T) {
	ws := "workstation"
	cu := `{"title":"2026-12 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5070001)","severity":"Critical","kb":"5070001","categories":["0FA1201D-4330-4FA8-8AE9-B877473B6441"]}`
	def := `{"title":"Security Intelligence Update for Microsoft Defender Antivirus - KB2267602","severity":"","kb":["2267602"],"categories":["E0789628-CE08-4437-BE74-2495B842F43B","8C3FCC84-7410-4A95-8B89-A166A0190486"]}`
	drv := `{"title":"Intel - Display - 31.0.101.5000","severity":"","kb":[],"categories":["EBFC1FC5-71A4-4F7B-9ACA-3B9A503104A0"]}`
	j := `{"lastSearch":"2026-12-18T20:00:00.0000000Z","lastInstall":"2026-11-12T20:00:00Z","reboot":false,"pending":[` + cu + `,` + def + `,` + drv + `]}`
	expect(t, "missing", WinSecurityUpdates(ctx, winEnv(ps1(winUpdateScript, j), ws)), protocol.Fail, "1 security update(s) not installed: KB5070001 (Critical)")
	ok := `{"lastSearch":"2026-12-18T20:00:00Z","lastInstall":"","reboot":false,"pending":` + def + `}`
	expect(t, "only definitions", WinSecurityUpdates(ctx, winEnv(ps1(winUpdateScript, ok), ws)), protocol.Pass, "last checked 2026-12-18")
	reboot := strings.Replace(ok, `"reboot":false`, `"reboot":true`, 1)
	expect(t, "reboot", WinSecurityUpdates(ctx, winEnv(ps1(winUpdateScript, reboot), ws)), protocol.Warn, "restart")
	stale := `{"lastSearch":"2026-11-01T08:00:00Z","lastInstall":"","reboot":false,"pending":[]}`
	expect(t, "stale", WinSecurityUpdates(ctx, winEnv(ps1(winUpdateScript, stale), ws)), protocol.Warn, "not checked for updates since 2026-11-01")
	never := `{"lastSearch":"","lastInstall":"","reboot":false,"pending":null}`
	expect(t, "never", WinSecurityUpdates(ctx, winEnv(ps1(winUpdateScript, never), ws)), protocol.Warn, "no successful search")
}

func TestWinOSSupported(t *testing.T) {
	cases := []struct {
		name    string
		w       inventory.WinInfo
		status  string
		contain string
	}{
		{"11 25H2 Pro", inventory.WinInfo{Caption: "Microsoft Windows 11 Pro", Edition: "Professional", Build: 26200, ProductType: 1}, protocol.Pass, "until 2027-10-12"},
		{"11 24H2 Pro ended", inventory.WinInfo{Caption: "Microsoft Windows 11 Pro", Edition: "Professional", Build: 26100, ProductType: 1}, protocol.Fail, "ended 2026-10-13"},
		{"11 24H2 Enterprise", inventory.WinInfo{Caption: "Microsoft Windows 11 Enterprise", Edition: "Enterprise", Build: 26100, ProductType: 1}, protocol.Pass, "until 2027-10-12"},
		{"11 24H2 Pro Education is Pro", inventory.WinInfo{Edition: "ProfessionalEducation", Build: 26100, ProductType: 1}, protocol.Fail, "ended 2026-10-13"},
		{"LTSC 2024", inventory.WinInfo{Edition: "EnterpriseS", Build: 26100, ProductType: 1}, protocol.Pass, "until 2029-10-09"},
		{"IoT LTSC 2021", inventory.WinInfo{Edition: "IoTEnterpriseS", Build: 19044, ProductType: 1}, protocol.Pass, "until 2032-01-13"},
		{"LTSC 2021 soon", inventory.WinInfo{Edition: "EnterpriseS", Build: 19044, ProductType: 1}, protocol.Warn, "ends 2027-01-12"},
		{"10 22H2", inventory.WinInfo{Caption: "Microsoft Windows 10 Pro", Edition: "Professional", Build: 19045, ProductType: 1}, protocol.Fail, "consumer Extended Security Updates"},
		{"10 1909", inventory.WinInfo{Edition: "Professional", Build: 18363, ProductType: 1}, protocol.Fail, "no more security updates"},
		{"newer 11", inventory.WinInfo{Edition: "Professional", Build: 29000, ProductType: 1}, protocol.Pass, "newer than"},
		{"Server 2022", inventory.WinInfo{Caption: "Microsoft Windows Server 2022 Standard", Build: 20348, ProductType: 3}, protocol.Pass, "until 2031-10-14"},
		{"Server 2016 DC soon", inventory.WinInfo{Build: 14393, ProductType: 2}, protocol.Warn, "ends 2027-01-12"},
		{"Server 2012 R2", inventory.WinInfo{Build: 9600, ProductType: 3}, protocol.Fail, "ended 2023-10-10"},
		{"Server 2008 R2", inventory.WinInfo{Build: 7601, ProductType: 3}, protocol.Fail, "years ago"},
		{"Server SAC unknown", inventory.WinInfo{Build: 25398, ProductType: 3}, protocol.Skipped, "calendar"},
		{"unread", inventory.WinInfo{}, protocol.Skipped, "could not be read"},
	}
	for _, c := range cases {
		e := winEnv(&host.Fake{}, "workstation")
		e.Win = c.w
		expect(t, c.name, WinOSSupported(ctx, e), c.status, c.contain)
	}
	// Windows 10 22H2 with a commercial ESU licence, year 2: covered until 2027-10-12.
	e := winEnv(ps1(winESUScript, `{"names":["Windows(R), Client-ESU-Year1 add-on for Windows 10","Windows(R), Client-ESU-Year2 add-on for Windows 10"]}`), "workstation")
	e.Win = inventory.WinInfo{Edition: "Enterprise", Build: 19045, ProductType: 1}
	expect(t, "ESU year 2", WinOSSupported(ctx, e), protocol.Pass, "year 2) cover it until 2027-10-12")
	e = winEnv(ps1(winESUScript, `{"names":"Windows(R), Client-ESU-Year1 add-on for Windows 10"}`), "workstation")
	e.Win = inventory.WinInfo{Edition: "Enterprise", Build: 19045, ProductType: 1}
	expect(t, "ESU year 1 over", WinOSSupported(ctx, e), protocol.Fail, "ended 2025-10-14")
}

func TestWinRemoteDesktop(t *testing.T) {
	srv := "server"
	listening := []protocol.ListeningPort{{Port: 3389, Proto: "tcp", Address: "0.0.0.0", Public: true}}
	run := func(j string) protocol.CheckResult {
		e := winEnv(ps1(winRDPScript, j), srv)
		e.Listening = listening
		return WinRemoteDesktop(ctx, e)
	}
	expect(t, "off", run(`{"deny":1,"polDeny":-1,"nla":1,"polNla":-1,"port":3389}`), protocol.Pass, "off")
	expect(t, "policy off", run(`{"deny":0,"polDeny":1,"nla":1,"polNla":-1,"port":3389}`), protocol.Pass, "off")
	anyRule := `{"deny":0,"polDeny":-1,"nla":1,"polNla":-1,"port":3389,"profiles":` + profilesOn + `,"products":[],"rules":{"name":"Remote Desktop - User Mode (TCP-In)","profile":"Any","remote":"Any"}}`
	expect(t, "from anywhere", run(anyRule), protocol.Fail, `any address reach it (rule "Remote Desktop - User Mode (TCP-In)")`)
	limited := `{"deny":0,"polDeny":-1,"nla":1,"polNla":-1,"port":3389,"profiles":` + profilesOn + `,"products":[],"rules":[{"name":"RDP from VPN","profile":"Domain","remote":["10.8.0.0/255.255.0.0"]}]}`
	expect(t, "limited", run(limited), protocol.Pass, "reachable only from 10.8.0.0/255.255.0.0")
	noNLA := strings.Replace(limited, `"nla":1`, `"nla":0`, 1)
	expect(t, "no NLA", run(noNLA), protocol.Fail, "without Network Level Authentication")
	fwOff := `{"deny":0,"polDeny":-1,"nla":1,"polNla":-1,"port":3390,"profiles":[{"name":"Public","enabled":"False","inbound":"Block"}],"products":[],"rules":[]}`
	e := winEnv(ps1(winRDPScript, fwOff), srv)
	e.Listening = []protocol.ListeningPort{{Port: 3390, Proto: "tcp", Address: "::", Public: true}}
	expect(t, "firewall off", WinRemoteDesktop(ctx, e), protocol.Fail, "does not block it on Public networks")
	expect(t, "not listening", run(strings.Replace(fwOff, "3390", "3391", 1)), protocol.Pass, "nothing listens on its port (3391)")
	closed := `{"deny":0,"polDeny":-1,"nla":1,"polNla":-1,"port":3389,"profiles":` + profilesOn + `,"products":[],"rules":[]}`
	expect(t, "no rule", run(closed), protocol.Pass, "no firewall rule")
}

func TestWinSMB1(t *testing.T) {
	ws := "workstation"
	expect(t, "off", WinSMB1(ctx, winEnv(ps1(winSMB1Script, `{"server":0,"client":99,"serverError":""}`), ws)), protocol.Pass, "off")
	expect(t, "disabled client", WinSMB1(ctx, winEnv(ps1(winSMB1Script, `{"server":0,"client":4,"serverError":""}`), ws)), protocol.Pass, "off")
	expect(t, "server on", WinSMB1(ctx, winEnv(ps1(winSMB1Script, `{"server":1,"client":2,"serverError":""}`), ws)), protocol.Fail, "file server accepts SMBv1; the SMBv1 client")
	expect(t, "server unknown, client gone", WinSMB1(ctx, winEnv(ps1(winSMB1Script, `{"server":-1,"client":99,"serverError":"x"}`), ws)), protocol.Pass, "off")
	expect(t, "unknown", WinSMB1(ctx, winEnv(ps1(winSMB1Script, `{"server":-1,"client":-1,"serverError":"x"}`), ws)), protocol.Skipped, "could not be read")
}

func TestWinAdmins(t *testing.T) {
	ws := "workstation"
	two := `{"source":"Get-LocalGroupMember","members":[{"name":"WS-ANNA\\Administrator","sid":"S-1-5-21-1-2-3-500","kind":"User"},{"name":"AzureAD\\Anna","sid":"S-1-12-1-9-9","kind":"User"}]}`
	expect(t, "two", WinAdmins(ctx, winEnv(ps1(winAdminsScript, two), ws)), protocol.Pass, `Administrators: WS-ANNA\Administrator, AzureAD\Anna`)
	everyone := `{"source":"ADSI","members":[{"name":"Everyone","sid":"S-1-1-0","kind":"Group"}]}`
	expect(t, "everyone", WinAdmins(ctx, winEnv(ps1(winAdminsScript, everyone), ws)), protocol.Fail, "Everyone is in the Administrators group")
	domainUsers := `{"source":"Get-LocalGroupMember","members":{"name":"CORP\\Domain Users","sid":"S-1-5-21-7-8-9-513","kind":"Group"}}`
	expect(t, "domain users", WinAdmins(ctx, winEnv(ps1(winAdminsScript, domainUsers), ws)), protocol.Fail, `CORP\Domain Users is in`)
	var m []string
	for i := range 6 {
		m = append(m, `{"name":"u`+string(rune('a'+i))+`","sid":"S-1-5-21-1-2-3-100`+string(rune('0'+i))+`","kind":"User"}`)
	}
	expect(t, "many", WinAdmins(ctx, winEnv(ps1(winAdminsScript, `{"members":[`+strings.Join(m, ",")+`]}`), ws)), protocol.Warn, "6 members")
	e := winEnv(&host.Fake{}, "server")
	e.Win.ProductType = 2
	expect(t, "domain controller", WinAdmins(ctx, e), protocol.Skipped, "domain controller")
}

func TestWinDiskEncryption(t *testing.T) {
	on := `{"system":"C:","volumes":[{"drive":"C:","protection":1,"type":0},{"drive":"D:","protection":1,"type":1},{"drive":"E:","protection":0,"type":2}]}`
	expect(t, "on", WinDiskEncryption(ctx, winEnv(ps1(winDiskScript, on), "workstation")), protocol.Pass, "encrypted with BitLocker")
	data := `{"system":"C:","volumes":[{"drive":"C:","protection":1,"type":0},{"drive":"D:","protection":0,"type":1}]}`
	expect(t, "data drive", WinDiskEncryption(ctx, winEnv(ps1(winDiskScript, data), "workstation")), protocol.Warn, "D: not")
	off := `{"system":"C:","volumes":{"drive":"C:","protection":0,"type":-1}}`
	expect(t, "off ws", WinDiskEncryption(ctx, winEnv(ps1(winDiskScript, off), "workstation")), protocol.Fail, "not protected by BitLocker")
	expect(t, "off server", WinDiskEncryption(ctx, winEnv(ps1(winDiskScript, off), "server")), protocol.Warn, "virtual servers")
	home := `{"__error":"Invalid namespace "}`
	expect(t, "home", WinDiskEncryption(ctx, winEnv(ps1(winDiskScript, home), "workstation")), protocol.Skipped, "not available on this Windows edition")
}

func TestWinSecureBoot(t *testing.T) {
	expect(t, "on", WinSecureBoot(ctx, winEnv(ps1(winBootScript, `{"uefi":true,"on":true,"error":""}`), "workstation")), protocol.Pass, "on")
	expect(t, "off ws", WinSecureBoot(ctx, winEnv(ps1(winBootScript, `{"uefi":true,"on":false,"error":""}`), "workstation")), protocol.Fail, "off")
	expect(t, "off server", WinSecureBoot(ctx, winEnv(ps1(winBootScript, `{"uefi":true,"on":false,"error":""}`), "server")), protocol.Warn, "off")
	bios := `{"uefi":true,"on":false,"error":"Cmdlet not supported on this platform: 0xC0000002"}`
	expect(t, "bios ws", WinSecureBoot(ctx, winEnv(ps1(winBootScript, bios), "workstation")), protocol.Warn, "legacy BIOS")
	expect(t, "bios server", WinSecureBoot(ctx, winEnv(ps1(winBootScript, bios), "server")), protocol.Skipped, "without UEFI")
}

func TestWinScreenLock(t *testing.T) {
	ws := "workstation"
	expect(t, "server", WinScreenLock(ctx, winEnv(&host.Fake{}, "server")), protocol.Skipped, "workstations only")
	expect(t, "policy", WinScreenLock(ctx, winEnv(ps1(winLockScript, `{"inactivity":300,"users":[]}`), ws)), protocol.Pass, "5 minute(s) without input")
	good := `{"user":"AzureAD\\Anna","active":"1","secure":"1","timeout":"600","exe":"C:\\Windows\\system32\\scrnsave.scr","pActive":"","pSecure":"","pTimeout":"","pExe":""}`
	expect(t, "screen saver", WinScreenLock(ctx, winEnv(ps1(winLockScript, `{"inactivity":-1,"users":`+good+`}`), ws)), protocol.Pass, `10 minute(s) for AzureAD\Anna`)
	// Windows' default: ScreenSaveActive=1 but no screen saver chosen.
	none := `{"user":"WS\\Bob","active":"1","secure":"0","timeout":"900","exe":"","pActive":"","pSecure":"","pTimeout":"","pExe":""}`
	expect(t, "default", WinScreenLock(ctx, winEnv(ps1(winLockScript, `{"inactivity":-1,"users":[`+good+`,`+none+`]}`), ws)), protocol.Warn, `for WS\Bob`)
	// A policy screen saver overrides the user's.
	pol := `{"user":"WS\\Bob","active":"1","secure":"0","timeout":"900","exe":"","pActive":"1","pSecure":"1","pTimeout":"300","pExe":"scrnsave.scr"}`
	expect(t, "policy screen saver", WinScreenLock(ctx, winEnv(ps1(winLockScript, `{"inactivity":-1,"users":`+pol+`}`), ws)), protocol.Pass, "5 minute(s)")
	expect(t, "nobody", WinScreenLock(ctx, winEnv(ps1(winLockScript, `{"inactivity":1800,"users":null}`), ws)), protocol.Skipped, "Nobody is signed in")
}

func TestWinPortsAndSSH(t *testing.T) {
	e := winEnv(&host.Fake{}, "workstation")
	e.Listening = []protocol.ListeningPort{
		{Port: 135, Proto: "tcp", Address: "0.0.0.0", Process: "svchost", Public: true},
		{Port: 445, Proto: "tcp", Address: "0.0.0.0", Process: "System", Public: true},
		{Port: 3389, Proto: "tcp", Address: "0.0.0.0", Process: "svchost", Public: true},
		{Port: 51000, Proto: "tcp", Address: "0.0.0.0", Process: "app", Public: true},
	}
	e.ExpectedPorts = map[string]bool{"tcp/135": true, "tcp/445": true, "tcp/3389": true}
	expect(t, "windows' own ports", Ports(ctx, e), protocol.Pass, "Listening beyond this device")
	e.Listening = append(e.Listening, protocol.ListeningPort{Port: 5432, Proto: "tcp", Address: "::", Process: "postgres", Public: true})
	expect(t, "postgres", Ports(ctx, e), protocol.Fail, "PostgreSQL 5432/tcp (postgres)")

	expect(t, "no sshd", SSH(ctx, winEnv(&host.Fake{}, "server")), protocol.Skipped, "No SSH server")
	cfg := `C:\ProgramData\ssh\sshd_config`
	f := &host.Fake{Files: map[string]string{cfg: "PasswordAuthentication no\nMatch Group administrators\n  AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys\n"}}
	e = winEnv(f, "server")
	e.Services["sshd"] = true
	expect(t, "sshd keys only", SSH(ctx, e), protocol.Pass, "SSH: keys only (sshd_config)")
	f.Files[cfg] = "#PasswordAuthentication yes\n"
	expect(t, "sshd default", SSH(ctx, e), protocol.Fail, "password login is on")
}

func TestWindowsRunAll(t *testing.T) {
	e := winEnv(&host.Fake{}, "workstation")
	res := RunAll(ctx, e)
	if len(res) != len(Windows()) {
		t.Fatalf("got %d results", len(res))
	}
	ids := map[string]bool{}
	for _, r := range res {
		ids[r.ID] = true
		if r.Status == "" || r.Detail == "" {
			t.Errorf("bad result %+v", r)
		}
	}
	for _, id := range []string{"rdp", "smb1", "lock"} {
		if !ids[id] {
			t.Errorf("missing %s", id)
		}
	}
	for name, s := range WindowsScripts() {
		if len(host.PowerShellArgs(s)[4]) > 30000 {
			t.Errorf("%s: script too long for the Windows command line", name)
		}
		for _, r := range s {
			if r > 127 {
				t.Errorf("%s: non-ASCII character %q (Windows PowerShell reads scripts in the console's code page)", name, r)
				break
			}
		}
	}
}
