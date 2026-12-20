//go:build windows

package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"

	"github.com/solactivy/vigrix-agent/internal/agent"
	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/config"
)

// serviceName as install.ps1 registers it.
const serviceName = "vigrix-agent"

func isAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

func runningAsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

// asService runs the agent under the service manager until Windows stops
// it. A service has no console: the log goes to agent.log next to the config
// (SYSTEM and Administrators only), kept under 2 × 5 MB.
func asService(run func(context.Context) error) error {
	if w, err := openLog(filepath.Join(config.DefaultStateDir, "agent.log")); err == nil {
		slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})))
	}
	s := &service{run: run}
	if err := svc.Run(serviceName, s); err != nil {
		return err
	}
	return s.err
}

type service struct {
	run func(context.Context) error
	err error
}

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			// The agent stopped by itself: Vigrix no longer knows the device
			// (3), or it could not start (1). Both are reported to the
			// service manager as a service-specific error.
			s.err = err
			switch {
			case errors.Is(err, agent.ErrUpdated):
				// Ending without telling the service manager "stopped" counts as a
				// failure: its recovery (install.ps1: restart after 60 s) starts the new version.
				slog.Info("exiting to start the new version")
				os.Exit(exitUpdated)
			case errors.Is(err, client.ErrUnknownDevice):
				slog.Error(err.Error())
				return true, exitRemoved
			case err != nil:
				slog.Error(err.Error())
				return true, exitFailed
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: 15000}
				cancel()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
				}
				return false, 0
			}
		}
	}
}
