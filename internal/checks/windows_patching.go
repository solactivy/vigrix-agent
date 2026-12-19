package checks

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// ── antivirus / endpoint protection ─────────────────────────────────────────

const winDefenderScript = `
$r = [ordered]@{ defender = $null; defenderError = ''; products = @() }
try {
  $s = Get-MpComputerStatus
  $r.defender = [ordered]@{ av = [bool]$s.AntivirusEnabled; rtp = [bool]$s.RealTimeProtectionEnabled; mode = [string]$s.AMRunningMode; signatures = (iso $s.AntivirusSignatureLastUpdated) }
} catch { $r.defenderError = [string]$_.Exception.Message }
try { $r.products = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [ordered]@{ name = [string]$_.displayName; state = [int64]$_.productState } }) } catch { }
$r
`

// Endpoint protection by its Windows service (lower-case service name).
// Servers have no Security Center, so this is how products show up there.
var winProtectors = map[string]string{
	"csfalconservice": "CrowdStrike Falcon", "sentinelagent": "SentinelOne", "sense": "Microsoft Defender for Endpoint",
	"sedservice": "Sophos", "savservice": "Sophos", "sophos endpoint defense service": "Sophos", "ekrn": "ESET",
	"cylancesvc": "Cylance", "cbdefense": "Carbon Black", "cyserver": "Palo Alto Cortex XDR", "ds_agent": "Trend Micro Deep Security",
	"tmccsf": "Trend Micro Apex One", "epsecurityservice": "Bitdefender", "vsserv": "Bitdefender", "wrsvc": "Webroot",
	"elasticendpoint": "Elastic Defend", "wazuhsvc": "Wazuh", "avp": "Kaspersky", "kavfs": "Kaspersky", "mfemms": "Trellix (McAfee)",
	"sepmasterservice": "Symantec Endpoint Protection", "cybereasonactiveprobe": "Cybereason", "xagt": "Trellix HX", "huntressagent": "Huntress",
	"hmpalertsvc": "Sophos HitmanPro.Alert", "avast antivirus": "Avast", "avgsvc": "AVG", "gdatawdsrv": "G DATA", "f-secure hoster": "WithSecure",
}

// Defender: the signatures it fails on, and the age it warns at.
const (
	defenderStale  = 3 * 24 * time.Hour
	defenderBroken = 14 * 24 * time.Hour
)

func isDefender(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "windows defender") || strings.Contains(n, "microsoft defender")
}

// WinMalwareProtection: Microsoft Defender on with fresh signatures, or
// another antivirus or endpoint protection running.
func WinMalwareProtection(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		Defender *struct {
			AV         bool   `json:"av"`
			RTP        bool   `json:"rtp"`
			Mode       string `json:"mode"`
			Signatures string `json:"signatures"`
		} `json:"defender"`
		DefenderError string                `json:"defenderError"`
		Products      host.List[winProduct] `json:"products"`
	}
	if r, ok := ps(ctx, e, winDefenderScript, &j); !ok {
		return r
	}
	found := map[string]bool{}
	var outdated []string
	for _, p := range j.Products {
		if isDefender(p.Name) || !p.on() {
			continue
		}
		found[p.Name] = true
		if p.outdated() {
			outdated = append(outdated, p.Name)
		}
	}
	for svc, name := range winProtectors {
		if e.Services[svc] {
			found[name] = true
		}
	}
	d := j.Defender
	if d != nil && d.AV && d.RTP && !strings.Contains(strings.ToLower(d.Mode), "passive") {
		if t, err := time.Parse(time.RFC3339, d.Signatures); err == nil {
			age := e.Now.Sub(t)
			days := int(age.Hours() / 24)
			switch {
			case age > defenderBroken && len(found) == 0:
				return result(protocol.Fail, "Microsoft Defender is on, but its signatures are %d days old — its updates are not arriving.", days)
			case age > defenderStale && len(found) == 0:
				return result(protocol.Warn, "Microsoft Defender is on, but its signatures are %d days old.", days)
			}
		}
		found["Microsoft Defender"] = true
	}
	if len(found) == 0 {
		switch {
		case d != nil && !d.RTP:
			return result(protocol.Fail, "Microsoft Defender's real-time protection is off, and no other antivirus or endpoint protection is running.")
		case d != nil:
			return result(protocol.Fail, "Microsoft Defender is not protecting this device (%s), and no other antivirus or endpoint protection is running.", strings.TrimSpace("mode: "+d.Mode))
		case j.DefenderError != "":
			return result(protocol.Fail, "No antivirus or endpoint protection is running (Microsoft Defender: %s).", clip(j.DefenderError, 200))
		}
		return result(protocol.Fail, "No antivirus or endpoint protection is running.")
	}
	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	sort.Strings(names)
	if len(outdated) > 0 && len(outdated) == len(found) {
		return result(protocol.Warn, "%s reports out-of-date signatures.", strings.Join(outdated, ", "))
	}
	return result(protocol.Pass, "%s running.", strings.Join(names, ", "))
}

// ── security updates ────────────────────────────────────────────────────────

// Windows Update's own answer from its last search (Online = $false: the
// agent reads what Windows already knows and never starts a download or a
// search against Microsoft's servers).
const winUpdateScript = `
$r = [ordered]@{ lastSearch = ''; lastInstall = ''; reboot = $false; pending = @() }
$au = New-Object -ComObject Microsoft.Update.AutoUpdate
$r.lastSearch = iso $au.Results.LastSearchSuccessDate
$r.lastInstall = iso $au.Results.LastInstallationSuccessDate
$r.reboot = [bool](Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$searcher.Online = $false
$found = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
$r.pending = @(foreach ($u in $found.Updates) {
  [ordered]@{ title = [string]$u.Title; severity = [string]$u.MsrcSeverity
    kb = @(foreach ($k in $u.KBArticleIDs) { [string]$k }); categories = @(foreach ($c in $u.Categories) { [string]$c.CategoryID }) }
})
$r
`

// Windows Update category ids (the names are translated; the ids are not).
const (
	wuSecurityUpdates   = "0fa1201d-4330-4fa8-8ae9-b877473b6441"
	wuDefinitionUpdates = "e0789628-ce08-4437-be74-2495b842f43b"
)

const updatesSearchStale = 14 * 24 * time.Hour

type winUpdate struct {
	Title      string            `json:"title"`
	Severity   string            `json:"severity"`
	KB         host.List[string] `json:"kb"`
	Categories host.List[string] `json:"categories"`
}

func (u winUpdate) security() bool {
	sec := false
	for _, c := range u.Categories {
		switch strings.ToLower(c) {
		case wuDefinitionUpdates:
			return false
		case wuSecurityUpdates:
			sec = true
		}
	}
	return sec || u.Severity != ""
}

func (u winUpdate) String() string {
	s := clip(u.Title, 90)
	if len(u.KB) > 0 {
		s = "KB" + u.KB[0]
	}
	if u.Severity != "" {
		s += " (" + u.Severity + ")"
	}
	return s
}

// WinSecurityUpdates: security updates Windows Update knows of but has not
// installed; a restart it is waiting for; or no search for two weeks.
func WinSecurityUpdates(ctx context.Context, e *Env) protocol.CheckResult {
	var j struct {
		LastSearch  string               `json:"lastSearch"`
		LastInstall string               `json:"lastInstall"`
		Reboot      bool                 `json:"reboot"`
		Pending     host.List[winUpdate] `json:"pending"`
	}
	if r, ok := ps(ctx, e, winUpdateScript, &j); !ok {
		return r
	}
	var sec []string
	for _, u := range j.Pending {
		if u.security() {
			sec = append(sec, u.String())
		}
	}
	searched, err := time.Parse(time.RFC3339, j.LastSearch)
	checked := "never"
	if err == nil {
		checked = searched.Format("2006-01-02")
	}
	switch {
	case len(sec) > 0:
		return result(protocol.Fail, "%d security update(s) not installed: %s (Windows last checked %s).", len(sec), list(sec, 4), checked)
	case j.Reboot:
		return result(protocol.Warn, "Updates are installed but wait for a restart to take effect.")
	case err != nil:
		return result(protocol.Warn, "Windows Update has no successful search on record, so the agent can't tell whether updates are missing.")
	case e.Now.Sub(searched) > updatesSearchStale:
		return result(protocol.Warn, "Windows has not checked for updates since %s — updates published since then are not counted.", checked)
	}
	return result(protocol.Pass, "No security updates waiting (Windows last checked %s).", checked)
}

// ── operating system support ────────────────────────────────────────────────

// The last day of security updates, from Microsoft's lifecycle pages
// (checked 2026-12-19; keep current with each agent release). By build;
// business = Enterprise and Education, which get a longer life.
type winLife struct {
	name, consumer, business string
}

var win11Life = map[int]winLife{
	22000: {"Windows 11 21H2", "2023-10-10", "2024-10-08"},
	22621: {"Windows 11 22H2", "2024-10-08", "2025-10-14"},
	22631: {"Windows 11 23H2", "2025-11-11", "2026-11-10"},
	26100: {"Windows 11 24H2", "2026-10-13", "2027-10-12"},
	26200: {"Windows 11 25H2", "2027-10-12", "2028-10-10"},
	26300: {"Windows 11 26H2", "2028-10-10", "2029-10-09"},
	28000: {"Windows 11 26H1", "2028-03-14", "2029-03-13"},
}

// LTSC / LTSB (EditionID ending in S): business = the IoT Enterprise edition.
var ltscLife = map[int]winLife{
	10240: {"Windows 10 Enterprise LTSB 2015", "2025-10-14", "2025-10-14"},
	14393: {"Windows 10 Enterprise LTSB 2016", "2026-10-13", "2026-10-13"},
	17763: {"Windows 10 Enterprise LTSC 2019", "2029-01-09", "2029-01-09"},
	19044: {"Windows 10 Enterprise LTSC 2021", "2027-01-12", "2032-01-13"},
	26100: {"Windows 11 Enterprise LTSC 2024", "2029-10-09", "2034-10-10"},
}

var serverLife = map[int]winLife{
	9200:  {"Windows Server 2012", "2023-10-10", ""},
	9600:  {"Windows Server 2012 R2", "2023-10-10", ""},
	14393: {"Windows Server 2016", "2027-01-12", ""},
	17763: {"Windows Server 2019", "2029-01-09", ""},
	20348: {"Windows Server 2022", "2031-10-14", ""},
	26100: {"Windows Server 2025", "2034-11-14", ""},
}

// Extended Security Updates: paid years past the end, by the product's build
// (Windows 10 22H2, LTSC 2021, LTSB 2016, Server 2012/2016), year → last day.
var esuYears = map[string]map[int]string{
	"win10":      {1: "2026-10-13", 2: "2027-10-12", 3: "2028-10-10"},
	"ltsc2021":   {1: "2028-01-11", 2: "2029-01-09", 3: "2030-01-08"},
	"ltsb2016":   {1: "2027-10-12", 2: "2028-10-10", 3: "2029-10-09"},
	"server2016": {1: "2028-01-11", 2: "2029-01-09", 3: "2030-01-08"},
	"server2012": {1: "2024-10-08", 2: "2025-10-14", 3: "2026-10-13"},
}

const win10ConsumerESU = "2027-10-12"

// Active ESU licences (their names carry the year: "…ESU-Year2…").
const winESUScript = `
[ordered]@{ names = @(Get-CimInstance SoftwareLicensingProduct -Filter "Name LIKE '%ESU%' AND LicenseStatus = 1" | ForEach-Object { [string]$_.Name }) }
`

var esuYear = regexp.MustCompile(`(?i)year\s*([1-9])`)

// WinOSSupported: does Microsoft still publish security updates for this
// Windows version and edition?
func WinOSSupported(ctx context.Context, e *Env) protocol.CheckResult {
	w := e.Win
	if w.Build == 0 {
		return result(protocol.Skipped, "The Windows version could not be read.")
	}
	ed := strings.ToLower(w.Edition)
	// LTSC / LTSB editions: EnterpriseS, EnterpriseSN, IoTEnterpriseS, IoTEnterpriseSK.
	ltsc := strings.HasPrefix(ed, "enterprises") || strings.HasPrefix(ed, "iotenterprises")
	business := strings.HasPrefix(ed, "enterprise") || strings.HasPrefix(ed, "education") || strings.HasPrefix(ed, "iotenterprise")
	iot := strings.HasPrefix(ed, "iot")
	name := w.PrettyName()

	var life winLife
	var ok bool
	esu := ""
	switch {
	case w.Server():
		life, ok = serverLife[w.Build]
		switch w.Build {
		case 14393:
			esu = "server2016"
		case 9200, 9600:
			esu = "server2012"
		}
		if !ok && w.Build > 26100 {
			return result(protocol.Pass, "%s: newer than the agent's support calendar.", name)
		}
		if !ok && w.Build < 9200 {
			return result(protocol.Fail, "%s: security support ended years ago.", name)
		}
	case ltsc:
		life, ok = ltscLife[w.Build]
		switch w.Build {
		case 19044:
			if !iot {
				esu = "ltsc2021"
			}
		case 14393:
			esu = "ltsb2016"
		}
		business = iot
	case w.Build >= 22000:
		life, ok = win11Life[w.Build]
		if !ok && w.Build > 28000 {
			return result(protocol.Pass, "%s: newer than the agent's support calendar.", name)
		}
	case w.Build == 19045:
		life, ok = winLife{"Windows 10 22H2", "2025-10-14", "2025-10-14"}, true
		esu = "win10"
	case w.Build < 19045:
		return result(protocol.Fail, "%s: this Windows version gets no more security updates (Windows 10 versions before 22H2, 8.1 and older).", name)
	}
	if !ok {
		return result(protocol.Skipped, "%s is not in the agent's support calendar yet.", name)
	}
	end := life.consumer
	if business && life.business != "" {
		end = life.business
	}
	endsAt, _ := time.Parse("2006-01-02", end)
	switch {
	case e.Now.After(endsAt):
		if esu != "" {
			if r, covered := winESU(ctx, e, name, end, esu); covered {
				return r
			}
		}
		msg := fmt.Sprintf("%s: security support ended %s.", name, end)
		if esu == "win10" && !w.Server() {
			msg += " Home devices enrolled in consumer Extended Security Updates get fixes until " + win10ConsumerESU + " — the agent can't see that enrolment."
		}
		return result(protocol.Fail, "%s", msg)
	case endsAt.Sub(e.Now) < supportEndingSoon:
		return result(protocol.Warn, "%s: security support ends %s — plan the upgrade now.", name, end)
	}
	return result(protocol.Pass, "%s: supported until %s.", name, end)
}

// winESU: is the device covered by an Extended Security Updates licence today?
func winESU(ctx context.Context, e *Env, name, end, product string) (protocol.CheckResult, bool) {
	var j struct {
		Names host.List[string] `json:"names"`
	}
	if host.PowerShell(ctx, e.Host, winESUScript, &j) != nil || len(j.Names) == 0 {
		return protocol.CheckResult{}, false
	}
	year := 0
	for _, n := range j.Names {
		if m := esuYear.FindStringSubmatch(n); m != nil {
			y, _ := strconv.Atoi(m[1])
			year = max(year, y)
		}
	}
	until, ok := esuYears[product][year]
	if !ok {
		return result(protocol.Warn, "%s: standard support ended %s. An Extended Security Updates licence is active, but the agent can't tell which years it covers.", name, end), true
	}
	t, _ := time.Parse("2006-01-02", until)
	switch {
	case e.Now.After(t):
		return protocol.CheckResult{}, false
	case t.Sub(e.Now) < supportEndingSoon:
		return result(protocol.Warn, "%s: Extended Security Updates (year %d) end %s.", name, year, until), true
	}
	return result(protocol.Pass, "%s: standard support ended %s; Extended Security Updates (year %d) cover it until %s.", name, end, year, until), true
}
