//go:build darwin

package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
)

// serviceLabel: the launchd job install.sh loads (packaging/vigrix-agent.plist).
const serviceLabel = "vigrix-agent"

// macLog: the agent's log when launchd runs it (root only).
const macLog = "/Library/Logs/Vigrix/agent.log"

func isAdmin() bool { return os.Geteuid() == 0 }

// runningAsService: launchd started the agent from its plist (launchd sets
// XPC_SERVICE_NAME to the job's label).
func runningAsService() bool { return os.Getenv("XPC_SERVICE_NAME") == serviceLabel }

// asService: under launchd the log goes to its own file, kept under 2 × 5 MB
// (launchd keeps the plist's output file open, so macOS's log rotation can't
// rotate it). launchd stops the agent with SIGTERM; it then exits 0 and
// launchd leaves it stopped.
func asService(run func(context.Context) error) error {
	if w, err := openLog(macLog); err == nil {
		slog.SetDefault(slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})))
	} else {
		slog.Warn("could not open the log file, logging to launchd's output file", "err", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx)
}
