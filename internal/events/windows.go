package events

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/checks"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// maxWinEvents: the most failed sign-ins read in one look; the rest wait for the next.
const maxWinEvents = 5000

// WindowsScript reads, in ONE PowerShell run (one start a minute is enough):
//   - the Security log's newest record id
//   - after record `last`: failed sign-ins (4625) from a remote address,
//     summed per address and logon type, and Remote Desktop sign-ins (4624,
//     logon type 10)
//   - the local Administrators group (checks.WinAdminsScript)
//   - Microsoft Defender's detections after record `defender` of its
//     Operational log: 1116 found, 1117 acted, 1118 / 1119 could not act
//
// last = 0 and defender = -1 only ask where the logs end (Defender's log may
// be empty: 0 then reads from its first record). The agent runs as SYSTEM,
// which may read both logs.
func WindowsScript(last, defender int64) string {
	return fmt.Sprintf(`
$last = [long]%d
$dlast = [long]%d
$adm = try { & {
%s
} } catch { [ordered]@{ __error = [string]$_.Exception.Message } }
$newest = [long]0
try { $n = Get-WinEvent -LogName Security -MaxEvents 1 -ErrorAction Stop; $newest = [long]$n.RecordId } catch { }
$failed = [ordered]@{}
$logins = @()
$more = $false
function q($xp) {
  try { @(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents %d -Oldest -ErrorAction Stop) }
  catch { if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { @() } else { throw } }
}
function eventData($e) {
  $d = @{}
  foreach ($p in ([xml]$e.ToXml()).Event.EventData.Data) { $d[[string]$p.Name] = [string]$p.'#text' }
  $d
}
if ($last -gt 0 -and $newest -gt $last) {
  $ev = @(q "*[System[EventID=4625 and EventRecordID > $last and EventRecordID <= $newest]]")
  if ($ev.Count -ge %d) { $more = $true; $newest = [long]$ev[-1].RecordId }
  foreach ($e in $ev) {
    $d = eventData $e
    $ip = $d['IpAddress']
    if (-not $ip -or $ip -eq '-' -or $ip -eq '127.0.0.1' -or $ip -eq '::1') { continue }
    $k = $ip + '|' + $d['LogonType']
    if (-not $failed.Contains($k)) { $failed[$k] = [ordered]@{ source = $ip; logonType = [string]$d['LogonType']; n = 0; first = (iso $e.TimeCreated); last = ''; users = @() } }
    $f = $failed[$k]
    $f['n'] = $f['n'] + 1
    $f['last'] = (iso $e.TimeCreated)
    $u = $d['TargetUserName']
    if ($u -and $f['users'].Count -lt 10 -and $f['users'] -notcontains $u) { $f['users'] = @($f['users']) + $u }
  }
  foreach ($e in @(q "*[System[EventID=4624 and EventRecordID > $last and EventRecordID <= $newest]] and *[EventData[Data[@Name='LogonType']='10']]")) {
    $d = eventData $e
    $logins += [ordered]@{ at = (iso $e.TimeCreated); user = ($d['TargetDomainName'] + '\' + $d['TargetUserName']); source = $d['IpAddress'] }
  }
}
$dlog = 'Microsoft-Windows-Windows Defender/Operational'
$dok = $false
$dnewest = [long]0
$dets = @()
try { $n = @(Get-WinEvent -LogName $dlog -MaxEvents 1 -ErrorAction Stop); $dok = $true; if ($n.Count -gt 0) { $dnewest = [long]$n[0].RecordId } }
catch { if ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $dok = $true } }
if ($dok -and $dlast -ge 0 -and $dnewest -gt $dlast) {
  $dev = @()
  try { $dev = @(Get-WinEvent -LogName $dlog -FilterXPath "*[System[(EventID=1116 or EventID=1117 or EventID=1118 or EventID=1119) and EventRecordID > $dlast and EventRecordID <= $dnewest]]" -MaxEvents %d -Oldest -ErrorAction Stop) }
  catch { if (-not ([string]$_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*')) { throw } }
  if ($dev.Count -ge %d) { $dnewest = [long]$dev[-1].RecordId }
  foreach ($e in $dev) {
    $d = eventData $e
    $dets += [ordered]@{ id = [int]$e.Id; at = (iso $e.TimeCreated); detection = $d['Detection ID']; threat = $d['Threat Name']; severity = $d['Severity Name']
      path = $d['Path']; action = $d['Action Name']; user = $d['Detection User']; product = $d['Product Name'] }
  }
}
[ordered]@{ newest = $newest; more = $more; failed = @($failed.Values); logins = $logins; admins = $adm; dok = $dok; dnewest = $dnewest; detections = $dets }
`, last, defender, checks.WinAdminsScript, maxWinEvents, maxWinEvents, maxDefenderEvents, maxDefenderEvents)
}

// maxDefenderEvents: the most Defender records read in one look; the rest wait for the next.
const maxDefenderEvents = 500

type winResult struct {
	Newest int64 `json:"newest"`
	More   bool  `json:"more"`
	Failed host.List[struct {
		Source    string            `json:"source"`
		LogonType string            `json:"logonType"`
		N         int               `json:"n"`
		First     string            `json:"first"`
		Last      string            `json:"last"`
		Users     host.List[string] `json:"users"`
	}] `json:"failed"`
	Logins host.List[struct {
		At     string `json:"at"`
		User   string `json:"user"`
		Source string `json:"source"`
	}] `json:"logins"`
	DOK        bool                      `json:"dok"`
	DNewest    int64                     `json:"dnewest"`
	Detections host.List[defenderRecord] `json:"detections"`
	Admins     struct {
		Error   *string `json:"__error"`
		Members host.List[struct {
			Name string `json:"name"`
			SID  string `json:"sid"`
		}] `json:"members"`
	} `json:"admins"`
}

// windows: the sign-ins since the last record read, and the Administrators group.
func windows(ctx context.Context, e Env, st *State) ([]protocol.Event, []string, error) {
	var r winResult
	defender := st.Defender
	if !st.DefenderLearned {
		defender = -1
	}
	if err := host.PowerShell(ctx, e.Host, WindowsScript(st.WinRecord, defender), &r); err != nil {
		return nil, nil, err
	}
	var out []protocol.Event
	if st.WinRecord > 0 {
		for _, f := range r.Failed {
			service := "network" // logon type 3: network sign-in — Remote Desktop with NLA, file sharing
			if f.LogonType == "10" {
				service = "rdp"
			}
			ev := protocol.Event{Type: protocol.LoginFailed, At: f.First, Last: f.Last, Count: f.N, Service: service, Source: f.Source}
			for _, u := range f.Users {
				if u != "" && len(ev.Users) < 10 {
					ev.Users = append(ev.Users, u)
				}
			}
			if ev.At == "" {
				ev.At = stamp(e.Now)
			}
			out = append(out, ev)
		}
		for _, l := range r.Logins {
			at := l.At
			if at == "" {
				at = stamp(e.Now)
			}
			src := l.Source
			if src == "-" {
				src = ""
			}
			out = append(out, protocol.Event{Type: protocol.Login, At: at, Service: "rdp", User: strings.TrimPrefix(l.User, `\`), Source: src})
		}
	}
	if r.Newest > 0 {
		st.WinRecord = r.Newest
	} else {
		slog.Warn("could not read the Security event log: sign-ins are not watched")
	}
	if r.More {
		slog.Info("many failed sign-ins: the rest are read on the next look")
	}
	switch {
	case !r.DOK:
		// No Defender log (another antivirus, Server Core without Defender): nothing to follow.
	case st.DefenderLearned && r.DNewest < st.Defender:
		st.Defender = r.DNewest // the log was cleared: go on from its new end
	default:
		if st.DefenderLearned {
			out = append(out, defenderEvents(r.Detections, e.Now)...)
		}
		st.Defender, st.DefenderLearned = r.DNewest, true
	}
	if r.Admins.Error != nil {
		return out, nil, fmt.Errorf("Administrators: %s", *r.Admins.Error)
	}
	set := map[string]bool{}
	for _, m := range r.Admins.Members {
		if m.Name != "" {
			set["Administrators\t"+m.Name] = true
		}
	}
	return out, sorted(set), nil
}

// defenderRecord: one record of Defender's Operational log, as the script reads it.
type defenderRecord struct {
	ID        int    `json:"id"` // 1116 found, 1117 acted, 1118 / 1119 could not act
	At        string `json:"at"`
	Detection string `json:"detection"`
	Threat    string `json:"threat"`
	Severity  string `json:"severity"`
	Path      string `json:"path"`
	Action    string `json:"action"`
	User      string `json:"user"`
	Product   string `json:"product"`
}

// defenderEvents: one event per detection (Defender's Detection ID), with the
// last word on it in this look: could not act > acted > only found.
func defenderEvents(recs []defenderRecord, now time.Time) []protocol.Event {
	var out []protocol.Event
	idx := map[string]int{}
	rank := map[string]int{}
	for _, r := range recs {
		key := r.Detection
		if key == "" {
			key = r.Threat + "|" + r.Path
		}
		path, files := defenderPath(r.Path)
		ev := protocol.Event{
			Type: protocol.Malware, At: r.At, Product: "Microsoft Defender", Threat: clip(r.Threat, 200), Path: clip(path, 400),
			Detection: clip(r.Detection, 64), Severity: clip(r.Severity, 40), User: clip(strings.TrimPrefix(r.User, `\`), 100), Count: files,
		}
		if strings.TrimSpace(r.Product) != "" {
			ev.Product = clip(strings.TrimSpace(r.Product), 60)
		}
		if ev.At == "" {
			ev.At = stamp(now)
		}
		var rk int
		switch r.ID {
		case 1118, 1119:
			ev.Action, rk = protocol.ActionFailed, 3
		case 1117:
			ev.Action, rk = defenderAction(r.Action), 2
		default:
			ev.Action, rk = protocol.ActionDetected, 1
		}
		i, seen := idx[key]
		if !seen {
			idx[key], rank[key] = len(out), rk
			out = append(out, ev)
			continue
		}
		if rk >= rank[key] {
			ev.At = out[i].At // when it was found
			out[i], rank[key] = ev, rk
		}
	}
	return out
}

// defenderAction: Defender's "Action Name" in our words.
func defenderAction(a string) string {
	switch strings.ToLower(strings.TrimSpace(a)) {
	case "quarantine":
		return protocol.ActionQuarantined
	case "remove":
		return protocol.ActionRemoved
	case "clean":
		return protocol.ActionCleaned
	case "block":
		return protocol.ActionBlocked
	case "allow":
		return protocol.ActionAllowed
	}
	return protocol.ActionDetected
}

// defenderPath: "file:_C:\x\a.exe; containerfile:_C:\x\b.zip; process:_pid:4012,ProcessStart:…"
// → the first file, and how many resources were named.
func defenderPath(p string) (string, int) {
	var first string
	n := 0
	for _, part := range strings.Split(p, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n++
		if first != "" {
			continue
		}
		if kind, rest, ok := strings.Cut(part, ":_"); ok && (kind == "file" || kind == "containerfile") {
			first = rest
		} else if !strings.HasPrefix(part, "process:") && !strings.HasPrefix(part, "behavior:") {
			first = part
		}
	}
	if n == 0 {
		n = 1
	}
	return first, n
}
