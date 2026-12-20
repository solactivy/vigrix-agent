// Package agent is the running agent: enrollment, then a heartbeat every
// minute and a full check report every 15 minutes, until it is stopped or
// Vigrix no longer knows the device.
package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"time"

	"github.com/solactivy/vigrix-agent/internal/access"
	"github.com/solactivy/vigrix-agent/internal/checks"
	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/events"
	"github.com/solactivy/vigrix-agent/internal/fixes"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/inventory"
	"github.com/solactivy/vigrix-agent/internal/protocol"
	"github.com/solactivy/vigrix-agent/internal/update"
	"github.com/solactivy/vigrix-agent/internal/version"
)

// Machine is the machine the agent looks at, and how.
type Machine struct {
	Host      host.Host
	Container bool
	// OS: linux (default), windows or darwin (runtime.GOOS) — which
	// inventory and checks apply.
	OS string
}

func (m Machine) windows() bool { return m.OS == "windows" }
func (m Machine) mac() bool     { return m.OS == "darwin" }

// family: the OS as the backend names it (linux | windows | macos).
func (m Machine) family() string {
	switch {
	case m.windows():
		return "windows"
	case m.mac():
		return "macos"
	}
	return "linux"
}

// Family: the OS as the backend names it (linux | windows | macos).
func (m Machine) Family() string { return m.family() }

// identity: who the machine is, for enrollment and heartbeats.
type identity struct {
	machineID, hostname, osName, kind string
}

func identify(ctx context.Context, m Machine) (identity, error) {
	if m.windows() {
		w, err := inventory.ReadWindows(ctx, m.Host)
		if err != nil {
			return identity{}, fmt.Errorf("could not read this Windows machine: %w", err)
		}
		if w.MachineID == "" {
			return identity{}, fmt.Errorf("Windows reported no machine id (MachineGuid): %s", w.Errors["machineGuid"])
		}
		return identity{w.MachineID, w.Hostname, w.Info.PrettyName(), w.Info.Kind()}, nil
	}
	if m.mac() {
		mac, err := inventory.ReadMac(ctx, m.Host)
		if err != nil {
			return identity{}, fmt.Errorf("could not read this Mac: %w", err)
		}
		id, err := inventory.MacMachineID(ctx, m.Host)
		if err != nil {
			return identity{}, err
		}
		// A Mac is a workstation unless the install command says --kind server.
		return identity{id, inventory.MacHostname(ctx, m.Host), mac.PrettyName(), "workstation"}, nil
	}
	id, err := inventory.MachineID(m.Host)
	if err != nil {
		return identity{}, err
	}
	return identity{id, inventory.Hostname(m.Host), inventory.ReadOSRelease(m.Host).PrettyName, inventory.GuessKind(m.Host)}, nil
}

// GuessKind: server or workstation, as the machine itself says (Windows:
// its product type; Linux: whether it boots into a desktop; a Mac: workstation).
func GuessKind(ctx context.Context, m Machine) string {
	if me, err := identify(ctx, m); err == nil && me.kind != "" {
		return me.kind
	}
	return "server"
}

// Enroll registers this machine with Vigrix using the install command's
// token, and writes the config with the device's secret.
func Enroll(ctx context.Context, m Machine, server, token, kind, configPath string) (*config.Config, error) {
	me, err := identify(ctx, m)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		kind = me.kind
	}
	res, err := client.New(server, "").Enroll(ctx, protocol.EnrollRequest{
		Token: token, MachineID: me.machineID, Hostname: me.hostname, OS: m.family(), OSName: me.osName,
		Arch: inventory.Arch(), Kind: kind, Version: version.Version,
	})
	if err != nil {
		return nil, err
	}
	c := &config.Config{Server: server, DeviceID: res.DeviceID, Secret: res.Secret, Kind: kind, Remote: res.Config}
	if err := config.Save(configPath, c); err != nil {
		return nil, fmt.Errorf("enrolled as %s, but the config could not be written: %w", res.DeviceID, err)
	}
	return c, nil
}

// Collect builds a full report: every check, what listens, what is installed.
func Collect(ctx context.Context, m Machine, kind string, st *State, now time.Time) protocol.ChecksRequest {
	env := &checks.Env{Host: m.Host, Family: m.family(), Kind: kind, Container: m.Container, Now: now}
	var software []protocol.Software
	if m.windows() {
		w, err := inventory.ReadWindows(ctx, m.Host)
		if err != nil {
			slog.Warn("could not read the Windows inventory", "err", err)
		}
		for part, msg := range w.Errors {
			slog.Warn("part of the Windows inventory is missing", "part", part, "err", msg)
		}
		env.Win, env.Listening, env.Processes, env.Services, software = w.Info, w.Listening, w.Processes, w.Services, w.Software
		if env.Listening == nil {
			env.Listening = []protocol.ListeningPort{}
		}
	} else if m.mac() {
		mac, err := inventory.ReadMac(ctx, m.Host)
		if err != nil {
			slog.Warn("could not read the macOS version", "err", err)
		}
		env.Mac = mac
		env.Listening = inventory.MacListening(ctx, m.Host)
		env.Processes = inventory.MacProcesses(ctx, m.Host)
		software = inventory.MacSoftware(ctx, m.Host)
	} else {
		env.OS = inventory.ReadOSRelease(m.Host)
		env.Listening = inventory.Listening(m.Host)
		env.Processes = inventory.Processes(m.Host)
		software = inventory.Software(ctx, m.Host)
		env.Containers, env.DockerSkip = inventory.DockerContainers(ctx, m.Host, m.Container)
	}
	var done func()
	if st != nil {
		env.ExpectedPorts = st.observe(env.Listening, now)
		env.FirstSeen, done = st.firstSeen(now)
	}
	system := checks.ReadSystem(ctx, env) // first: the disk-space check uses the same reading
	results := checks.RunAll(ctx, env)
	if done != nil {
		done()
	}
	rep := protocol.ChecksRequest{Checks: results, Software: software, Listening: env.Listening, System: system}
	if env.DockerSkip == "" && env.Family == "linux" {
		cs := env.Containers
		if cs == nil {
			cs = []protocol.Container{} // Docker runs nothing: say so, so Vigrix marks what stopped
		}
		rep.Containers = &cs
	}
	return rep
}

// Agent is one enrolled device at work.
type Agent struct {
	Machine    Machine
	Config     *config.Config
	ConfigPath string
	StatePath  string
	// Updater: how this installation updates itself (nil: it doesn't say).
	Updater *Updater
	// Fixes: how this installation applies approved fixes (fix.go); nil: it never does (the Docker image).
	Fixes *fixes.Kit
	// Access: this installation's Vigrix Access tunnel (access.go); nil: it
	// never has one (not Linux, or the Docker image).
	Access *access.Tunnel

	osName string
	// sandboxSaid: the "fixes allowed, but sandboxed" warning was logged.
	sandboxSaid bool
}

// heartbeatRequest: "still here", and what Vigrix needs to know about updates, fixes and Access.
func (a *Agent) heartbeatRequest(ctx context.Context, st *State) protocol.HeartbeatRequest {
	return protocol.HeartbeatRequest{Version: version.Version, OSName: a.osName, Update: a.updateStatus(st), Fixes: a.fixesStatus(), Access: a.accessStatus(ctx)}
}

// ErrUpdated: a newer version is in place (or staged for the next start): the
// agent exits so that its service manager starts the new one.
var ErrUpdated = errors.New("updated: restarting into the new version")

// retryUpdateAfter: a version that failed to install is tried again after this.
const retryUpdateAfter = 6 * time.Hour

// Updater is how this installation updates itself (cmd/vigrix-agent sets it
// per OS and installation).
type Updater struct {
	Supported bool
	// Reason: why it can't, in words for the device's page in Vigrix.
	Reason string
	// Install puts a checked release in place (macOS, Windows) or stages it
	// for the next start (Linux, update.Stage).
	Install func(r *update.Release) error
	// ResultPath: where Linux's apply-update leaves its result ("" elsewhere).
	ResultPath string
	// Fetch: update.Fetch (tests swap it).
	Fetch func(ctx context.Context, version, current string) (*update.Release, error)
}

// updateStatus: what the heartbeat tells Vigrix about updating.
func (a *Agent) updateStatus(st *State) *protocol.UpdateStatus {
	if a.Updater == nil {
		return nil
	}
	s := &protocol.UpdateStatus{Supported: a.Updater.Supported, Reason: a.Updater.Reason}
	if t := st.Update; t != nil && t.Error != "" {
		s.FailedVersion, s.Error = t.Version, clipText(t.Error, 300)
	}
	return s
}

// afterUpdate, at start: did the last update take? A Linux update was applied
// by apply-update before this start, which left its result.
func (a *Agent) afterUpdate(st *State) {
	if a.Updater != nil && a.Updater.ResultPath != "" {
		if r := update.TakeResult(a.Updater.ResultPath); r != nil && r.Error != "" && st.Update != nil && st.Update.Version == r.Version {
			st.Update.Error = "the new version could not be installed: " + r.Error
		}
	}
	t := st.Update
	if t == nil {
		return
	}
	switch {
	case !update.Newer(t.Version, version.Version):
		slog.Info("updated", "version", version.Version)
		st.Update = nil
	case t.Error == "":
		t.Error = fmt.Sprintf("after the restart the agent still runs %s", version.Version)
	}
	if err := st.save(a.StatePath); err != nil {
		slog.Warn("could not store the update's outcome", "err", err)
	}
}

// maybeUpdate: Vigrix offers a newer version. Install it if this installation
// can and it hasn't just failed; ErrUpdated means: exit, the new one starts.
func (a *Agent) maybeUpdate(ctx context.Context, st *State, offer *protocol.UpdateOffer, now time.Time) error {
	u := a.Updater
	if offer == nil || u == nil || !u.Supported || !update.Newer(offer.Version, version.Version) {
		return nil
	}
	if t := st.Update; t != nil && t.Version == offer.Version && now.Sub(t.At) < retryUpdateAfter {
		return nil
	}
	st.Update = &UpdateTry{Version: offer.Version, At: now}
	slog.Info("updating", "from", version.Version, "to", offer.Version)
	fetch := u.Fetch
	if fetch == nil {
		fetch = update.Fetch
	}
	r, err := fetch(ctx, offer.Version, version.Version)
	if err == nil {
		err = u.Install(r)
	}
	if err != nil {
		st.Update.Error = err.Error()
		slog.Warn("update failed, trying again in 6 hours", "version", offer.Version, "err", err)
	}
	if serr := st.save(a.StatePath); serr != nil {
		slog.Warn("could not store the update", "err", serr)
	}
	if err != nil {
		return nil
	}
	slog.Info("update in place, restarting", "version", offer.Version)
	return ErrUpdated
}

func clipText(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// StatePathFor: the state file. A config in /etc/vigrix keeps its state in
// /var/lib/vigrix (systemd lets the agent write only there); any other config
// keeps it alongside.
func StatePathFor(configPath string) string {
	if filepath.Dir(configPath) == filepath.Dir(config.DefaultPath) {
		return filepath.Join(config.DefaultStateDir, "state.json")
	}
	return filepath.Join(filepath.Dir(configPath), "state.json")
}

// startJitter: the most the first contact waits after a start.
var startJitter = 10 * time.Second

func clamp(v, lo, hi, def int) time.Duration {
	if v == 0 {
		v = def
	}
	return time.Duration(min(max(v, lo), hi))
}

// Run until ctx ends (nil) or Vigrix no longer knows the device (client.ErrUnknownDevice).
// Network failures are logged and retried; they never stop the agent.
func (a *Agent) Run(ctx context.Context) error {
	cl := client.New(a.Config.Server, a.Config.Secret)
	st := loadState(a.StatePath)
	a.afterUpdate(st)
	a.osName = inventory.ReadOSRelease(a.Machine.Host).PrettyName
	if a.Machine.windows() || a.Machine.mac() {
		if me, err := identify(ctx, a.Machine); err == nil {
			a.osName = me.osName
		}
	}

	// A fleet restarting together should not arrive in the same second.
	if !sleep(ctx, time.Duration(rand.Int64N(int64(startJitter)+1))) {
		return nil
	}
	slog.Info("agent running", "version", version.Version, "device", a.Config.DeviceID, "server", a.Config.Server, "fixes", a.Config.Fixes && a.Fixes != nil, "access", a.Config.Access && a.Access != nil)
	// A fix it was working on when it stopped: undo or confirm, and report (fix.go).
	if st.Fix != nil {
		if err := a.fixTurn(ctx, cl, st, nil); err != nil {
			return err
		}
	}

	nextHeartbeat := time.Now()
	nextReport := time.Now()
	nextEvents := time.Now()
	for {
		now := time.Now()
		if !now.Before(nextHeartbeat) {
			a.refreshConsent()
			res, err := cl.Heartbeat(ctx, a.heartbeatRequest(ctx, st))
			if errors.Is(err, client.ErrUnknownDevice) {
				return err
			}
			if err != nil {
				slog.Warn("heartbeat failed, retrying", "err", err)
			} else {
				if res.Config != a.Config.Remote {
					a.Config.Remote = res.Config
					// Only the intervals: `vigrix-agent fixes` may have changed the consent meanwhile.
					if _, err := config.Update(a.ConfigPath, func(c *config.Config) { c.Remote = res.Config }); err != nil {
						slog.Warn("could not store the new settings", "err", err)
					}
				}
				a.accessTurn(ctx, res.Access)
				// A fix first: an update restarts the agent.
				if err := a.fixTurn(ctx, cl, st, res.Fixes); err != nil {
					return err
				}
				if err := a.maybeUpdate(ctx, st, res.Update, now); err != nil {
					return err
				}
			}
			nextHeartbeat = now.Add(clamp(a.Config.Remote.HeartbeatSeconds, 30, 600, 60) * time.Second)
		}
		if !now.Before(nextReport) {
			interval := clamp(a.Config.Remote.ChecksEveryMinutes, 5, 1440, 15) * time.Minute
			rep := Collect(ctx, a.Machine, a.Config.Kind, st, now)
			if err := st.save(a.StatePath); err != nil {
				slog.Warn("could not store the port baseline", "err", err)
			}
			res, err := cl.Report(ctx, rep)
			switch {
			case errors.Is(err, client.ErrUnknownDevice):
				return err
			case err != nil:
				slog.Warn("check report failed, retrying in 2 minutes", "err", err)
				nextReport = now.Add(min(2*time.Minute, interval))
			default:
				slog.Info("checks reported", "checks", len(rep.Checks), "opened", res.Opened, "reopened", res.Reopened, "fixed", res.Fixed, "risk", res.Risk)
				nextReport = now.Add(interval)
			}
		}
		if !now.Before(nextEvents) {
			if err := a.sendEvents(ctx, cl, st, now); errors.Is(err, client.ErrUnknownDevice) {
				return err
			}
			nextEvents = now.Add(clamp(a.Config.Remote.EventsEverySeconds, 30, 600, 60) * time.Second)
		}
		wait := time.Until(nextHeartbeat)
		for _, t := range []time.Time{nextReport, nextEvents} {
			if r := time.Until(t); r < wait {
				wait = r
			}
		}
		if !sleep(ctx, wait) {
			return nil
		}
	}
}

// sendEvents: one look at the machine (events.Collect), then everything
// undelivered goes to Vigrix. What the backend could not take waits in the
// state file for the next minute.
func (a *Agent) sendEvents(ctx context.Context, cl *client.Client, st *State, now time.Time) error {
	st.queue(events.Collect(ctx, events.Env{Host: a.Machine.Host, Family: a.Machine.family(), Now: now}, &st.Events))
	var err error
	if len(st.Pending) > 0 {
		var res protocol.EventsResponse
		res, err = cl.Events(ctx, protocol.EventsRequest{Events: st.Pending})
		switch {
		case errors.Is(err, client.ErrUnknownDevice):
			return err
		case refused(err):
			// The backend will never take this batch (a bug on one side): sending it again would block every later one.
			slog.Warn("Vigrix refused the events, dropping them", "events", len(st.Pending), "err", err)
			st.Pending = nil
		case err != nil:
			slog.Warn("events not delivered, kept for the next try", "events", len(st.Pending), "err", err)
		default:
			if res.Alerts > 0 {
				slog.Info("events reported", "events", len(st.Pending), "alerts", res.Alerts)
			}
			st.Pending = nil
		}
	}
	if serr := st.save(a.StatePath); serr != nil {
		slog.Warn("could not store where the event sources stopped", "err", serr)
	}
	return err
}

// refused: a 4xx answer that a retry won't change (not 408 or 429).
func refused(err error) bool {
	var e *client.APIError
	return errors.As(err, &e) && e.Status >= 400 && e.Status < 500 && e.Status != 408 && e.Status != 429
}

func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
