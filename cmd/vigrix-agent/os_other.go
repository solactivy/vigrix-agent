//go:build !windows

package main

import (
	"context"
	"os"
)

func isAdmin() bool { return os.Geteuid() == 0 }

func runningAsService() bool { return false }

func asService(run func(context.Context) error) error { return run(context.Background()) }
