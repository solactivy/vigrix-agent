package checks

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// The device's disks, memory and when it last started: read ONCE per report
// (Env.system), for the disk-space check and for the System tab in Vigrix
// (ReadSystem). Read-only, like every check:
//
//   - Linux: /proc/1/mountinfo + statfs, /proc/meminfo, /proc/stat's btime
//   - macOS: statfs on the startup disk, sysctl hw.memsize / vm.swapusage /
//     kern.boottime, vm_stat
//   - Windows: one PowerShell run (winSystemScript): Win32_LogicalDisk,
//     Win32_OperatingSystem, Win32_PageFileUsage

// systemRead: what one report read.
type systemRead struct {
	vols []volume
	why  string // the disks could not be read: why (the disk check is skipped)
	mem  *protocol.Memory
	boot time.Time
}

// system: read the first time a report asks, then the same answer.
func (e *Env) system(ctx context.Context) *systemRead {
	if e.sys != nil {
		return e.sys
	}
	r := &systemRead{}
	switch e.Family {
	case "windows":
		readWindowsSystem(ctx, e, r)
	case "macos":
		r.vols, r.why = macVolumes(e)
		r.mem = macMemory(ctx, e.Host)
		r.boot = macBoot(ctx, e.Host)
	default:
		r.vols, r.why = linuxVolumes(e)
		r.mem = linuxMemory(e.Host)
		r.boot = linuxBoot(e.Host)
	}
	e.sys = r
	return r
}

// ReadSystem: the device's disks, memory and uptime for the check report.
// Nothing here is judged: that is the disk-space check's job.
func ReadSystem(ctx context.Context, e *Env) *protocol.SystemInfo {
	r := e.system(ctx)
	out := &protocol.SystemInfo{Disks: []protocol.Disk{}, Memory: r.mem}
	for _, v := range r.vols {
		if len(out.Disks) == protocol.MaxDisks {
			break
		}
		out.Disks = append(out.Disks, protocol.Disk{Mount: v.name, Total: v.space.Total, Avail: v.space.Avail, Used: v.space.Total - v.space.Free})
	}
	if !r.boot.IsZero() {
		out.BootedAt = r.boot.UTC().Format(time.RFC3339)
	}
	return out
}

// ── Linux ───────────────────────────────────────────────────────────────────

// linuxMemory: /proc/meminfo (kB). MemAvailable is the kernel's own estimate
// of what programs can still get without swapping (Linux 3.14+).
func linuxMemory(h host.Host) *protocol.Memory {
	b, err := h.ReadFile("/proc/meminfo")
	if err != nil {
		return nil
	}
	kb := map[string]uint64{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) >= 1 {
			if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
				kb[k] = n * 1024
			}
		}
	}
	avail, ok := kb["MemAvailable"]
	if kb["MemTotal"] == 0 || !ok {
		return nil
	}
	m := &protocol.Memory{Total: kb["MemTotal"], Available: avail, SwapTotal: kb["SwapTotal"]}
	if kb["SwapTotal"] >= kb["SwapFree"] {
		m.SwapUsed = kb["SwapTotal"] - kb["SwapFree"]
	}
	return m
}

// linuxBoot: "btime <unix seconds>" in /proc/stat (the host's, also from the container).
func linuxBoot(h host.Host) time.Time {
	b, err := h.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "btime" {
			if n, err := strconv.ParseInt(f[1], 10, 64); err == nil && n > 0 {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// ── macOS ───────────────────────────────────────────────────────────────────

var (
	reVMPage  = regexp.MustCompile(`page size of (\d+) bytes`)
	reVMCount = regexp.MustCompile(`^Pages (free|inactive|speculative):\s+(\d+)\.`)
	reBoot    = regexp.MustCompile(`sec = (\d+)`)
	reSwap    = regexp.MustCompile(`total = ([\d.]+)M\s+used = ([\d.]+)M`)
)

// macMemory: hw.memsize, and as available what is free, inactive or
// speculative (vm_stat) — what Activity Monitor doesn't count as used.
func macMemory(ctx context.Context, h host.Host) *protocol.Memory {
	out, err := h.Run(ctx, "sysctl", "-n", "hw.memsize")
	total, perr := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil || perr != nil || total == 0 {
		return nil
	}
	m := &protocol.Memory{Total: total}
	if vm, err := h.Run(ctx, "vm_stat"); err == nil {
		page := uint64(4096)
		if p := reVMPage.FindStringSubmatch(string(vm)); p != nil {
			page, _ = strconv.ParseUint(p[1], 10, 64)
		}
		var pages uint64
		for _, l := range strings.Split(string(vm), "\n") {
			if c := reVMCount.FindStringSubmatch(strings.TrimSpace(l)); c != nil {
				n, _ := strconv.ParseUint(c[2], 10, 64)
				pages += n
			}
		}
		m.Available = min(pages*page, total)
	} else {
		return nil
	}
	if sw, err := h.Run(ctx, "sysctl", "-n", "vm.swapusage"); err == nil {
		if s := reSwap.FindStringSubmatch(string(sw)); s != nil {
			t, _ := strconv.ParseFloat(s[1], 64)
			u, _ := strconv.ParseFloat(s[2], 64)
			m.SwapTotal, m.SwapUsed = uint64(t*(1<<20)), uint64(u*(1<<20))
		}
	}
	return m
}

// macBoot: "{ sec = 1734567890, usec = 123456 } Sat Dec 19 …".
func macBoot(ctx context.Context, h host.Host) time.Time {
	out, err := h.Run(ctx, "sysctl", "-n", "kern.boottime")
	if err != nil {
		return time.Time{}
	}
	if s := reBoot.FindStringSubmatch(string(out)); s != nil {
		if n, err := strconv.ParseInt(s[1], 10, 64); err == nil && n > 0 {
			return time.Unix(n, 0)
		}
	}
	return time.Time{}
}

// ── Windows ─────────────────────────────────────────────────────────────────

// Local fixed disks (DriveType 3: not removable, network or optical drives),
// physical memory (KB), the page files (MB), when Windows last started.
// Numbers as strings: 5.1 prints UInt64 as JSON numbers that may round.
const winSystemScript = `
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$pf = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction SilentlyContinue)
[ordered]@{
  disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    [ordered]@{ drive = [string]$_.DeviceID; size = [string]$_.Size; free = [string]$_.FreeSpace } })
  memTotalKB = [string]$os.TotalVisibleMemorySize
  memFreeKB = [string]$os.FreePhysicalMemory
  pageTotalMB = [string](($pf | Measure-Object -Property AllocatedBaseSize -Sum).Sum)
  pageUsedMB = [string](($pf | Measure-Object -Property CurrentUsage -Sum).Sum)
  boot = (iso $os.LastBootUpTime)
}
`

func readWindowsSystem(ctx context.Context, e *Env, r *systemRead) {
	var j struct {
		Disks host.List[struct {
			Drive string `json:"drive"`
			Size  string `json:"size"`
			Free  string `json:"free"`
		}] `json:"disks"`
		MemTotalKB  string `json:"memTotalKB"`
		MemFreeKB   string `json:"memFreeKB"`
		PageTotalMB string `json:"pageTotalMB"`
		PageUsedMB  string `json:"pageUsedMB"`
		Boot        string `json:"boot"`
	}
	if res, ok := ps(ctx, e, winSystemScript, &j); !ok {
		r.why = res.Detail
		return
	}
	num := func(s string) uint64 { n, _ := strconv.ParseUint(strings.TrimSpace(s), 10, 64); return n }
	for _, d := range j.Disks {
		total, free := num(d.Size), num(d.Free)
		if total < spaceMinSize || d.Drive == "" || free > total {
			continue
		}
		// Windows has no reserve for administrators: free is what anyone may use.
		r.vols = append(r.vols, volume{name: d.Drive, space: host.Space{Total: total, Free: free, Avail: free}})
	}
	if t := num(j.MemTotalKB) * 1024; t > 0 {
		r.mem = &protocol.Memory{Total: t, Available: min(num(j.MemFreeKB)*1024, t), SwapTotal: num(j.PageTotalMB) << 20, SwapUsed: num(j.PageUsedMB) << 20}
	}
	if t, err := time.Parse(time.RFC3339Nano, j.Boot); err == nil {
		r.boot = t
	}
}
