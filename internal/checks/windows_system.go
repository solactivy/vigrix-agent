package checks

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// ── Remote Desktop ──────────────────────────────────────────────────────────

// Is Remote Desktop allowed (setting or Group Policy), does it require
// Network Level Authentication, and which inbound firewall rules let its port
// in, from which addresses. -1 = not set.
const winRDPScript = `
function val($o, $n) { if ($o -and $null -ne $o.$n) { [int]$o.$n } else { -1 } }
$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
$tcp = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue
$pol = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue
$r = [ordered]@{ deny = (val $ts 'fDenyTSConnections'); polDeny = (val $pol 'fDenyTSConnections'); nla = (val $tcp 'UserAuthentication')
  polNla = (val $pol 'UserAuthentication'); port = (val $tcp 'PortNumber'); profiles = @(); products = @(); rules = @() }
$on = ($r.polDeny -eq 0) -or ($r.polDeny -eq -1 -and $r.deny -eq 0)
if ($on) {
` + winProfilesPart + `
  $r.profiles = $profiles
  $r.products = $fwProducts
  $port = [string]$r.port
  if ($r.port -lt 1) { $port = '3389' }
  $filters = @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore | Where-Object { $_.Protocol -eq 'TCP' -and @($_.LocalPort) -contains $port })
  $r.rules = @(foreach ($f in $filters) {
    $rule = $f | Get-NetFirewallRule
    if ([string]$rule.Enabled -eq 'True' -and [string]$rule.Direction -eq 'Inbound' -and [string]$rule.Action -eq 'Allow') {
      $a = $rule | Get-NetFirewallAddressFilter
      [ordered]@{ name = [string]$rule.DisplayName; profile = [string]$rule.Profile; remote = @(foreach ($x in @($a.RemoteAddress)) { [string]$x }) }
    }
  })
}
$r
`

type winFWRule struct {
	Name    string            `json:"name"`
	Profile string            `json:"profile"`
	Remote  host.List[string] `json:"remote"`
}

func (r winFWRule) fromAnywhere() bool {
	for _, a := range r.Remote {
		if strings.EqualFold(a, "Any") || strings.EqualFold(a, "Internet") || a == "*" || a == "0.0.0.0/0" {
			return true
		}
	}
	return len(r.Remote) == 0
}

// WinRemoteDesktop: Remote Desktop off; or on, requiring Network Level
// Authentication, and let in by the firewall only from chosen addresses.
func WinRemoteDesktop(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		Deny     int                   `json:"deny"`
		PolDeny  int                   `json:"polDeny"`
		NLA      int                   `json:"nla"`
		PolNLA   int                   `json:"polNla"`
		Port     int                   `json:"port"`
		Profiles host.List[winProfile] `json:"profiles"`
		Products host.List[winProduct] `json:"products"`
		Rules    host.List[winFWRule]  `json:"rules"`
	}
	if r, ok := ps(ctx, e, winRDPScript, &j); !ok {
		return r
	}
	deny := j.Deny
	if j.PolDeny != -1 {
		deny = j.PolDeny
	}
	switch deny {
	case -1:
		return result(protocol.Skipped, "The Remote Desktop setting could not be read.")
	case 1:
		return result(protocol.Pass, "Remote Desktop is off.")
	}
	port := j.Port
	if port < 1 {
		port = 3389
	}
	if len(e.Listening) > 0 && !listensOn(e, "tcp", port) {
		return result(protocol.Pass, "Remote Desktop is allowed in the settings, but nothing listens on its port (%d).", port)
	}
	nla := j.NLA
	if j.PolNLA != -1 {
		nla = j.PolNLA
	}
	noNLA := ""
	if nla == 0 {
		noNLA = ", and it does not require Network Level Authentication"
	}
	off, allow := openProfiles(j.Profiles)
	unfiltered := append(off, allow...)
	var anywhere, limited []string
	for _, r := range j.Rules {
		if r.fromAnywhere() {
			anywhere = append(anywhere, fmt.Sprintf("%q", r.Name))
		} else {
			limited = append(limited, strings.Join(r.Remote, ", "))
		}
	}
	switch {
	case len(unfiltered) > 0:
		if on := productsOn(j.Products); len(on) > 0 {
			return result(protocol.Warn, "Remote Desktop is on (port %d)%s. Windows Firewall does not filter it on %s networks; %s does, and the agent can't read its rules.", port, noNLA, strings.Join(unfiltered, ", "), strings.Join(on, ", "))
		}
		return result(protocol.Fail, "Remote Desktop is on (port %d) and Windows Firewall does not block it on %s networks%s.", port, strings.Join(unfiltered, ", "), noNLA)
	case len(anywhere) > 0:
		return result(protocol.Fail, "Remote Desktop is on (port %d) and the firewall lets any address reach it (rule %s)%s.", port, list(anywhere, 3), noNLA)
	case nla == 0:
		return result(protocol.Fail, "Remote Desktop is on without Network Level Authentication (port %d).", port)
	case len(limited) > 0:
		return result(protocol.Pass, "Remote Desktop is on, reachable only from %s; Network Level Authentication is required.", list(limited, 3))
	}
	return result(protocol.Pass, "Remote Desktop is on, but no firewall rule lets anyone reach it.")
}

func listensOn(e *Env, proto string, port int) bool {
	for _, p := range e.Listening {
		if p.Proto == proto && p.Port == port {
			return true
		}
	}
	return false
}

// ── SMBv1 ───────────────────────────────────────────────────────────────────

// server: the file server's SMBv1 switch (1 on, 0 off, -1 unknown).
// client: the SMBv1 client driver's start type (4 disabled, 99 not installed).
const winSMB1Script = `
$r = [ordered]@{ server = -1; client = -1; serverError = '' }
try { $r.server = [int][bool](Get-SmbServerConfiguration).EnableSMB1Protocol } catch { $r.serverError = [string]$_.Exception.Message }
$c = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mrxsmb10' -ErrorAction SilentlyContinue
if ($c) { if ($null -ne $c.Start) { $r.client = [int]$c.Start } } else { $r.client = 99 }
$r
`

// WinSMB1: the SMBv1 protocol switched off in the file server and its client
// driver removed or disabled.
func WinSMB1(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		Server int `json:"server"`
		Client int `json:"client"`
	}
	if r, ok := ps(ctx, e, winSMB1Script, &j); !ok {
		return r
	}
	var on []string
	if j.Server == 1 {
		on = append(on, "the file server accepts SMBv1")
	}
	clientOn := j.Client >= 0 && j.Client != 4 && j.Client != 99
	if clientOn {
		on = append(on, "the SMBv1 client driver is installed")
	}
	switch {
	case len(on) > 0:
		return result(protocol.Fail, "SMBv1 is on: %s.", strings.Join(on, "; "))
	case j.Server == -1 && j.Client == -1:
		return result(protocol.Skipped, "The SMBv1 settings could not be read.")
	}
	return result(protocol.Pass, "SMBv1 is off.")
}

// ── local administrators ────────────────────────────────────────────────────

// WinAdminsScript: members of the local Administrators group (by its SID: the name is
// translated). Get-LocalGroupMember fails on some machines (members whose
// account no longer resolves); the old ADSI interface still answers there.
const WinAdminsScript = `
$sid = 'S-1-5-32-544'
$r = [ordered]@{ source = 'Get-LocalGroupMember'; members = @() }
try {
  $r.members = @(Get-LocalGroupMember -SID $sid | ForEach-Object { [ordered]@{ name = [string]$_.Name; sid = [string]$_.SID; kind = [string]$_.ObjectClass } })
} catch {
  $r.source = 'ADSI'
  $group = (New-Object System.Security.Principal.SecurityIdentifier $sid).Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
  $g = [ADSI]('WinNT://./' + $group + ',group')
  $r.members = @(foreach ($m in @($g.Invoke('Members'))) {
    $path = [string]$m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null)
    $cls = [string]$m.GetType().InvokeMember('Class', 'GetProperty', $null, $m, $null)
    $s = ''
    try { $bin = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null); $s = (New-Object System.Security.Principal.SecurityIdentifier($bin, 0)).Value } catch { }
    [ordered]@{ name = (($path -replace '^WinNT://', '') -replace '/', '\'); sid = $s; kind = $cls }
  })
}
$r
`

// Groups that make everyone an administrator.
var winBroadSIDs = map[string]string{
	"S-1-1-0": "Everyone", "S-1-5-11": "Authenticated Users", "S-1-5-32-545": "Users", "S-1-5-4": "Interactive users",
}

const winMaxAdmins = 4

// WinAdmins: few members in the local Administrators group, and no group
// that stands for everyone.
func WinAdmins(ctx context.Context, e *Env) protocol.CheckResult {
	if e.Win.ProductType == 2 {
		return result(protocol.Skipped, "This is a domain controller: its Administrators group is the domain's — check it in Active Directory.")
	}
	var j struct {
		Members host.List[struct {
			Name string `json:"name"`
			SID  string `json:"sid"`
			Kind string `json:"kind"`
		}] `json:"members"`
	}
	if r, ok := ps(ctx, e, WinAdminsScript, &j); !ok {
		return r
	}
	var names, broad []string
	for _, m := range j.Members {
		name := m.Name
		if name == "" {
			name = m.SID
		}
		names = append(names, name)
		if label, ok := winBroadSIDs[m.SID]; ok {
			broad = append(broad, label)
		} else if strings.HasPrefix(m.SID, "S-1-5-21-") && (strings.HasSuffix(m.SID, "-513") || strings.HasSuffix(m.SID, "-515")) {
			broad = append(broad, name)
		}
	}
	switch {
	case len(broad) > 0:
		return result(protocol.Fail, "%s is in the Administrators group, so every one of its accounts is an administrator here.", strings.Join(broad, ", "))
	case len(names) == 0:
		return result(protocol.Skipped, "The Administrators group could not be read.")
	case len(names) > winMaxAdmins:
		return result(protocol.Warn, "%d members in Administrators: %s.", len(names), list(names, 8))
	}
	return result(protocol.Pass, "Administrators: %s.", strings.Join(names, ", "))
}

// ── BitLocker ───────────────────────────────────────────────────────────────

// Every volume BitLocker knows, with its protection: 1 on, 0 off or
// suspended, 2 unknown (locked). type: 0 system, 1 fixed data, 2 removable,
// -1 not reported.
const winDiskScript = `
$r = [ordered]@{ system = [string]$env:SystemDrive; volumes = @() }
$r.volumes = @(Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume | ForEach-Object {
  $t = -1; if ($null -ne $_.VolumeType) { $t = [int]$_.VolumeType }
  [ordered]@{ drive = [string]$_.DriveLetter; protection = [int]$_.ProtectionStatus; type = $t } })
$r
`

// WinDiskEncryption: the system drive protected by BitLocker (or Device
// Encryption, which is BitLocker too); other fixed drives as well.
func WinDiskEncryption(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		System  string `json:"system"`
		Volumes host.List[struct {
			Drive      string `json:"drive"`
			Protection int    `json:"protection"`
			Type       int    `json:"type"`
		}] `json:"volumes"`
	}
	err := host.PowerShell(ctx, e.Host, winDiskScript, &j)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "namespace") {
			return result(protocol.Skipped, "BitLocker is not available on this Windows edition, so the agent can't tell whether the disk is encrypted another way.")
		}
		return result(protocol.Skipped, "%s", whyNot(err))
	}
	sys := strings.ToUpper(strings.TrimSpace(j.System))
	if sys == "" {
		sys = "C:"
	}
	found, sysOn := false, false
	var data []string
	for _, v := range j.Volumes {
		d := strings.ToUpper(v.Drive)
		switch {
		case d == sys:
			found, sysOn = true, v.Protection == 1
		case v.Type == 1 && d != "" && v.Protection != 1:
			data = append(data, d)
		}
	}
	switch {
	case !found:
		return result(protocol.Skipped, "BitLocker does not report the system drive (%s).", sys)
	case !sysOn && e.Kind == "workstation":
		return result(protocol.Fail, "The system drive (%s) is not protected by BitLocker (off or suspended).", sys)
	case !sysOn:
		return result(protocol.Warn, "The system drive (%s) is not protected by BitLocker — usual for virtual servers; it matters if a disk or snapshot leaves your hands.", sys)
	case len(data) > 0:
		return result(protocol.Warn, "The system drive (%s) is encrypted with BitLocker; %s not.", sys, strings.Join(data, ", "))
	}
	return result(protocol.Pass, "The system drive (%s) is encrypted with BitLocker.", sys)
}

// ── Secure Boot ─────────────────────────────────────────────────────────────

const winBootScript = `
$r = [ordered]@{ uefi = $true; on = $false; error = '' }
try { $r.on = [bool](Confirm-SecureBootUEFI) }
catch [System.PlatformNotSupportedException] { $r.uefi = $false }
catch { $r.error = [string]$_.Exception.Message }
$r
`

// WinSecureBoot: as on Linux — off fails on a workstation and warns on a
// server; legacy BIOS warns on a workstation and doesn't apply to servers.
func WinSecureBoot(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		UEFI  bool   `json:"uefi"`
		On    bool   `json:"on"`
		Error string `json:"error"`
	}
	if r, ok := ps(ctx, e, winBootScript, &j); !ok {
		return r
	}
	if strings.Contains(strings.ToLower(j.Error), "not supported on this platform") {
		j.UEFI, j.Error = false, ""
	}
	switch {
	case j.Error != "":
		return result(protocol.Skipped, "The Secure Boot setting could not be read: %s", clip(j.Error, 200))
	case !j.UEFI && e.Kind == "workstation":
		return result(protocol.Warn, "The device boots in legacy BIOS mode, so Secure Boot is not possible.")
	case !j.UEFI:
		return result(protocol.Skipped, "The machine boots without UEFI (usual for older virtual servers), so Secure Boot doesn't apply.")
	case j.On:
		return result(protocol.Pass, "Secure Boot is on.")
	case e.Kind == "workstation":
		return result(protocol.Fail, "Secure Boot is off.")
	}
	return result(protocol.Warn, "Secure Boot is off.")
}

// ── screen lock ─────────────────────────────────────────────────────────────

// The machine-wide lock policy (InactivityTimeoutSecs), and each signed-in
// user's screen saver settings — their own and those set by policy.
const winLockScript = `
$r = [ordered]@{ inactivity = -1; users = @() }
$p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
if ($p -and $null -ne $p.InactivityTimeoutSecs) { $r.inactivity = [int]$p.InactivityTimeoutSecs }
$r.users = @(Get-ChildItem 'Registry::HKEY_USERS' | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[0-9-]+$' } | ForEach-Object {
  $sid = $_.PSChildName
  $d = Get-ItemProperty ('Registry::HKEY_USERS\' + $sid + '\Control Panel\Desktop') -ErrorAction SilentlyContinue
  $g = Get-ItemProperty ('Registry::HKEY_USERS\' + $sid + '\Software\Policies\Microsoft\Windows\Control Panel\Desktop') -ErrorAction SilentlyContinue
  $name = $sid
  try { $name = (New-Object System.Security.Principal.SecurityIdentifier $sid).Translate([System.Security.Principal.NTAccount]).Value } catch { }
  [ordered]@{ user = [string]$name; active = [string]$d.ScreenSaveActive; secure = [string]$d.ScreenSaverIsSecure; timeout = [string]$d.ScreenSaveTimeOut; exe = [string]$d.'SCRNSAVE.EXE'
    pActive = [string]$g.ScreenSaveActive; pSecure = [string]$g.ScreenSaverIsSecure; pTimeout = [string]$g.ScreenSaveTimeOut; pExe = [string]$g.'SCRNSAVE.EXE' }
})
$r
`

const lockWithin = 600 // seconds: the catalogue's "within 10 minutes"

type winLockUser struct {
	User     string `json:"user"`
	Active   string `json:"active"`
	Secure   string `json:"secure"`
	Timeout  string `json:"timeout"`
	Exe      string `json:"exe"`
	PActive  string `json:"pActive"`
	PSecure  string `json:"pSecure"`
	PTimeout string `json:"pTimeout"`
	PExe     string `json:"pExe"`
}

// locks: this user's screen saver starts within 10 minutes and asks for the
// password. A policy value wins over the user's own.
func (u winLockUser) locks() (bool, int) {
	pick := func(policy, own string) string {
		if policy != "" {
			return policy
		}
		return own
	}
	secs, err := strconv.Atoi(strings.TrimSpace(pick(u.PTimeout, u.Timeout)))
	ok := err == nil && secs > 0 && secs <= lockWithin &&
		pick(u.PActive, u.Active) == "1" && pick(u.PSecure, u.Secure) == "1" && pick(u.PExe, u.Exe) != ""
	return ok, secs
}

// WinScreenLock: Windows locks by itself within 10 minutes — by the
// machine's policy, or by every signed-in user's password-protected screen
// saver. Workstations only. Not found is a warning, not a failure: Windows
// may still lock when the device goes to sleep, which the agent can't see.
func WinScreenLock(ctx context.Context, e *Env) protocol.CheckResult {
	if e.Kind != "workstation" {
		return result(protocol.Skipped, "The screen lock is checked on workstations only.")
	}
	var j struct {
		Inactivity int                    `json:"inactivity"`
		Users      host.List[winLockUser] `json:"users"`
	}
	if r, ok := ps(ctx, e, winLockScript, &j); !ok {
		return r
	}
	if j.Inactivity > 0 && j.Inactivity <= lockWithin {
		return result(protocol.Pass, "Windows locks after %d minute(s) without input (policy).", (j.Inactivity+59)/60)
	}
	if len(j.Users) == 0 {
		return result(protocol.Skipped, "Nobody is signed in, and no machine-wide lock policy is set; the screen saver lock is set per user.")
	}
	var ok, not []string
	longest := 0
	for _, u := range j.Users {
		if locks, secs := u.locks(); locks {
			ok = append(ok, u.User)
			longest = max(longest, secs)
		} else {
			not = append(not, u.User)
		}
	}
	if len(not) == 0 {
		return result(protocol.Pass, "The screen locks within %d minute(s) for %s.", (longest+59)/60, list(ok, 4))
	}
	return result(protocol.Warn, "No lock within 10 minutes is set for %s (neither a lock policy nor a password-protected screen saver). Windows may still lock when the device sleeps.", list(not, 4))
}
