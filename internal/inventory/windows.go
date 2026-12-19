package inventory

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// WinInfo: which Windows this is.
type WinInfo struct {
	Caption        string `json:"caption"`        // Microsoft Windows 11 Pro
	DisplayVersion string `json:"displayVersion"` // 25H2 (older: ReleaseId 1809)
	Edition        string `json:"edition"`        // Professional, Enterprise, EnterpriseS (LTSC), ServerStandard …
	Build          int    `json:"build"`          // 26200
	UBR            int    `json:"ubr"`            // the monthly update's number: 26200.7462
	ProductType    int    `json:"productType"`    // 1 workstation, 2 domain controller, 3 server
}

func (w WinInfo) PrettyName() string {
	s := strings.TrimSpace(strings.TrimPrefix(w.Caption, "Microsoft "))
	if s == "" {
		s = "Windows"
	}
	if w.DisplayVersion != "" {
		s += " " + w.DisplayVersion
	}
	if w.Build > 0 {
		s += fmt.Sprintf(" (build %d.%d)", w.Build, w.UBR)
	}
	return s
}

// Server: Windows Server, including domain controllers.
func (w WinInfo) Server() bool { return w.ProductType == 2 || w.ProductType == 3 }

func (w WinInfo) Kind() string {
	if w.Server() {
		return "server"
	}
	return "workstation"
}

// WinSnapshot: everything one look at a Windows machine collects.
type WinSnapshot struct {
	Info      WinInfo
	MachineID string
	Hostname  string
	Listening []protocol.ListeningPort
	Software  []protocol.Software
	Processes map[string]bool // lower case, without .exe
	Services  map[string]bool // running services, lower case
	// Errors: parts that could not be read, by part.
	Errors map[string]string
}

// One PowerShell run for the inventory. Each part fails on its own.
const winSnapshotScript = `
$r = [ordered]@{ errors = @{} }
function part($name, [scriptblock]$sb) { try { & $sb } catch { $r.errors[$name] = [string]$_.Exception.Message; $null } }
$r.os = part 'os' {
  $os = Get-CimInstance Win32_OperatingSystem
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $dv = [string]$cv.DisplayVersion
  if (-not $dv) { $dv = [string]$cv.ReleaseId }
  [ordered]@{ caption = [string]$os.Caption; displayVersion = $dv; edition = [string]$cv.EditionID
    build = [int]$os.BuildNumber; ubr = [int]$cv.UBR; productType = [int]$os.ProductType }
}
$r.machineGuid = part 'machineGuid' { [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography').MachineGuid }
$r.uuid = part 'uuid' { [string](Get-CimInstance Win32_ComputerSystemProduct).UUID }
$r.hostname = part 'hostname' { [string][System.Net.Dns]::GetHostName() }
$r.procs = part 'processes' { @(Get-Process | ForEach-Object { [ordered]@{ id = [int]$_.Id; n = [string]$_.ProcessName } }) }
$r.tcp = part 'tcp' { @(Get-NetTCPConnection -State Listen | ForEach-Object { [ordered]@{ a = [string]$_.LocalAddress; p = [int]$_.LocalPort; pid = [int]$_.OwningProcess } }) }
$r.udp = part 'udp' { @(Get-NetUDPEndpoint | Where-Object { $_.LocalPort -lt 49152 } | ForEach-Object { [ordered]@{ a = [string]$_.LocalAddress; p = [int]$_.LocalPort; pid = [int]$_.OwningProcess } }) }
$r.software = part 'software' {
  $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
  @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
    ForEach-Object { [ordered]@{ n = [string]$_.DisplayName; v = [string]$_.DisplayVersion } })
}
$r.services = part 'services' { @(Get-Service | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { [string]$_.Name }) }
$r
`

// WindowsScript: the inventory's PowerShell script, for tests that parse it.
func WindowsScript() string { return winSnapshotScript }

type winSocket struct {
	Addr string `json:"a"`
	Port int    `json:"p"`
	PID  int    `json:"pid"`
}

type winProc struct {
	ID   int    `json:"id"`
	Name string `json:"n"`
}

type winSoftware struct {
	Name    string `json:"n"`
	Version string `json:"v"`
}

type winSnapshotJSON struct {
	Errors      map[string]string      `json:"errors"`
	OS          *WinInfo               `json:"os"`
	MachineGUID string                 `json:"machineGuid"`
	UUID        string                 `json:"uuid"`
	Hostname    string                 `json:"hostname"`
	Procs       host.List[winProc]     `json:"procs"`
	TCP         host.List[winSocket]   `json:"tcp"`
	UDP         host.List[winSocket]   `json:"udp"`
	Software    host.List[winSoftware] `json:"software"`
	Services    host.List[string]      `json:"services"`
}

// ReadWindows takes a snapshot of this Windows machine. An error means the
// machine could not be identified at all; missing parts are in Errors.
func ReadWindows(ctx context.Context, h host.Host) (WinSnapshot, error) {
	var j winSnapshotJSON
	if err := host.PowerShell(ctx, h, winSnapshotScript, &j); err != nil {
		return WinSnapshot{}, err
	}
	s := WinSnapshot{Errors: j.Errors, Hostname: j.Hostname, Processes: map[string]bool{}, Services: map[string]bool{}}
	if s.Errors == nil {
		s.Errors = map[string]string{}
	}
	if j.OS != nil {
		s.Info = *j.OS
	}
	s.MachineID = winMachineID(j.MachineGUID, j.UUID)
	names := map[int]string{}
	for _, p := range j.Procs {
		names[p.ID] = p.Name
		s.Processes[strings.ToLower(p.Name)] = true
	}
	for _, n := range j.Services {
		s.Services[strings.ToLower(n)] = true
	}
	s.Listening = winListening(j.TCP, j.UDP, names)
	seen := map[string]bool{}
	for _, p := range j.Software {
		name := strings.TrimSpace(p.Name)
		if name == "" || seen[name+"\x00"+p.Version] {
			continue
		}
		seen[name+"\x00"+p.Version] = true
		s.Software = append(s.Software, protocol.Software{Name: name, Version: strings.TrimSpace(p.Version)})
	}
	sort.Slice(s.Software, func(a, b int) bool { return s.Software[a].Name < s.Software[b].Name })
	if len(s.Software) > protocol.MaxSoftware {
		s.Software = s.Software[:protocol.MaxSoftware]
	}
	return s, nil
}

// winMachineID: Windows' own install id, plus the firmware's UUID when it has
// a real one — a cloned VM keeps the first but gets a new second, so a clone
// is not mistaken for a reinstall of the original.
func winMachineID(guid, uuid string) string {
	guid = strings.ToLower(strings.TrimSpace(guid))
	if len(guid) < 8 {
		return ""
	}
	u := strings.ToLower(strings.TrimSpace(uuid))
	if strings.Trim(u, "0-") == "" || strings.Trim(u, "f-") == "" {
		return guid
	}
	return guid + "/" + u
}

// RPC's dynamic endpoints: Windows opens these in 49152–65535 at every boot,
// on new port numbers each time. Not services anyone chose to run.
var rpcHosts = map[string]bool{"lsass": true, "wininit": true, "services": true, "spoolsv": true, "svchost": true}

const winDynamicPorts = 49152

func winListening(tcp, udp []winSocket, names map[int]string) []protocol.ListeningPort {
	out := []protocol.ListeningPort{}
	seen := map[string]bool{}
	add := func(proto string, s winSocket) {
		ip := net.ParseIP(strings.SplitN(s.Addr, "%", 2)[0])
		if ip == nil || s.Port <= 0 || s.Port > 65535 {
			return
		}
		name := names[s.PID]
		if s.Port >= winDynamicPorts && (proto == "udp" || rpcHosts[strings.ToLower(name)]) {
			return
		}
		key := proto + " " + ip.String() + " " + strconv.Itoa(s.Port)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, protocol.ListeningPort{Port: s.Port, Proto: proto, Address: ip.String(), Process: name, Public: !ip.IsLoopback()})
	}
	for _, s := range tcp {
		add("tcp", s)
	}
	for _, s := range udp {
		add("udp", s)
	}
	sortPorts(out)
	if len(out) > protocol.MaxListening {
		out = out[:protocol.MaxListening]
	}
	return out
}
