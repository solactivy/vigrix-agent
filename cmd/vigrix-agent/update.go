package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"

	"github.com/solactivy/vigrix-agent/internal/agent"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/update"
	"github.com/solactivy/vigrix-agent/internal/version"
)

// exitUpdated: the agent put a newer version in place (or staged it) and
// stops, so that its service manager starts it: systemd (Restart=on-failure)
// and launchd (KeepAlive on a failed exit) restart a non-zero exit, Windows'
// service recovery a service that ends without saying "stopped".
const exitUpdated = 75

// Where install.sh puts the agent.
const (
	linuxBinary = "/usr/local/bin/vigrix-agent"
	macBinary   = "/Library/Vigrix/bin/vigrix-agent"
)

func executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return exe, nil
}

// updater: whether and how this installation updates itself, and if not, why
// (shown next to the device's automatic-update switch in Vigrix).
func updater(container bool) *agent.Updater {
	no := func(why string) *agent.Updater { return &agent.Updater{Reason: why} }
	if container {
		return no("The Docker image is updated by pulling the new image and recreating the container, not by the agent.")
	}
	exe, err := executable()
	if err != nil {
		return no("The agent could not tell where it is installed.")
	}
	switch runtime.GOOS {
	case "linux":
		if exe != linuxBinary {
			return no("This agent was not installed by install.sh (" + linuxBinary + ").")
		}
		// Set by the systemd unit from agent 0.3.0 on, which also runs apply-update before each start.
		if os.Getenv("VIGRIX_SELF_UPDATE") != "1" {
			return no("Installed before agent 0.3.0: run the install command from Vigrix once more to allow automatic updates.")
		}
		stage := filepath.Join(config.DefaultStateDir, "update")
		return &agent.Updater{
			Supported:  true,
			ResultPath: update.ResultPath(config.DefaultStateDir),
			Install:    func(r *update.Release) error { return update.Stage(r, stage, version.Version) },
		}
	case "darwin":
		if exe != macBinary || !runningAsService() {
			return no("Only the agent launchd runs from " + macBinary + " updates itself.")
		}
	case "windows":
		if !runningAsService() {
			return no("Only the agent running as the vigrix-agent service updates itself.")
		}
		update.CleanOld(exe)
	default:
		return no("Not on this OS.")
	}
	return &agent.Updater{Supported: true, Install: func(r *update.Release) error { return update.Install(r, exe, version.Version) }}
}

// cmdApplyUpdate: the systemd unit's ExecStartPre (as root, outside the
// sandbox). Puts a release the agent staged in place, after checking it again
// with THIS binary's key and version. Never stops the agent from starting:
// a refused update is logged and left for the agent to report.
func cmdApplyUpdate() error {
	if runtime.GOOS != "linux" {
		return errors.New("apply-update is for Linux's systemd unit")
	}
	exe, err := executable()
	if err != nil {
		slog.Error("apply-update: could not tell where the agent is installed", "err", err)
		return nil
	}
	v, err := update.Apply(filepath.Join(config.DefaultStateDir, "update"), exe, version.Version, update.ResultPath(config.DefaultStateDir))
	switch {
	case err != nil:
		slog.Error("the staged update was refused; the agent starts as it was", "err", err)
	case v != "":
		slog.Info("agent updated", "from", version.Version, "to", v)
	}
	// Outside the sandbox at every start: the sandbox follows the device's
	// consent to fixes (an agent that had fixes on before 0.6.0 has no drop-in
	// yet). systemd sees it from the next start; meanwhile the agent says
	// fixes can't run.
	if c, err := config.Load(config.DefaultPath); err == nil {
		if changed, err := syncSandbox(c.Fixes); err != nil {
			slog.Warn("could not change the service's sandbox for fixes", "err", err)
		} else if changed {
			if err := reloadUnit(context.Background(), false); err != nil {
				slog.Warn("could not reload systemd", "err", err)
			}
		}
	}
	return nil
}
