//go:build !windows && !darwin

package main

import (
	"context"
	"os"
)

func isAdmin() bool { return os.Geteuid() == 0 }

// On Linux systemd collects what the agent writes: no service mode.
func runningAsService() bool { return false }

func asService(run func(context.Context) error) error { return run(context.Background()) }
