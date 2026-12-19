package events

import (
	"context"
	"fmt"
	"log/slog"
	"strings"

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
//
// last = 0 only asks where the log ends. The agent runs as SYSTEM, which may
// read the Security log.
func WindowsScript(last int64) string {
	return fmt.Sprintf(`
$last = [long]%d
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
[ordered]@{ newest = $newest; more = $more; failed = @($failed.Values); logins = $logins; admins = $adm }
`, last, checks.WinAdminsScript, maxWinEvents, maxWinEvents)
}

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
	Admins struct {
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
	if err := host.PowerShell(ctx, e.Host, WindowsScript(st.WinRecord), &r); err != nil {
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
