// vigrix-relay: the Vigrix Access relay (internal/relay; vigrix-backend
// docs/access-plan.md). Vigrix-owned infrastructure, run with host networking:
//
//	VIGRIX_SERVER=https://vigrix.example.com  RELAY_SECRET=…  RELAY_PORTS=41000-41999  vigrix-relay
//
// Every RELAY_EVERY seconds (default 10) it asks the backend for the routes
// (GET /api/relay/v1/routes, Bearer RELAY_SECRET — the backend's
// ACCESS_RELAY_SECRET) and opens their UDP port pairs. Only ports inside
// RELAY_PORTS are opened; RELAY_BIND picks the address to listen on.
// RELAY_ALLOW_HTTP=true lets VIGRIX_SERVER be plain http (the backend on the
// same private network only).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"syscall"
	"time"

	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/relay"
	"github.com/solactivy/vigrix-agent/internal/version"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if len(os.Args) > 1 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Println(version.Version)
		return
	}
	if err := run(); err != nil {
		slog.Error("vigrix-relay stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	server, err := config.CheckServer(os.Getenv("VIGRIX_SERVER"), os.Getenv("RELAY_ALLOW_HTTP") == "true")
	if err != nil {
		return fmt.Errorf("VIGRIX_SERVER: %w", err)
	}
	secret := os.Getenv("RELAY_SECRET")
	if len(secret) < 32 {
		return errors.New("RELAY_SECRET must be set (32 characters or more), the same as the backend's ACCESS_RELAY_SECRET")
	}
	lo, hi, err := portRange(os.Getenv("RELAY_PORTS"))
	if err != nil {
		return err
	}
	every := 10 * time.Second
	if s, err := strconv.Atoi(os.Getenv("RELAY_EVERY")); err == nil && s >= 2 {
		every = time.Duration(s) * time.Second
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cl := &http.Client{Timeout: 10 * time.Second}
	fetch := func(ctx context.Context) ([]relay.Route, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server+"/api/relay/v1/routes", nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+secret)
		req.Header.Set("User-Agent", "vigrix-relay/"+version.Version)
		res, err := cl.Do(req)
		if err != nil {
			return nil, err
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("the backend answered %s", res.Status)
		}
		var body struct {
			Routes []relay.Route `json:"routes"`
		}
		if err := json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&body); err != nil {
			return nil, err
		}
		in := body.Routes[:0]
		for _, r := range body.Routes {
			if r.ClientPort >= lo && r.ClientPort <= hi && r.ServerPort >= lo && r.ServerPort <= hi {
				in = append(in, r)
			} else {
				slog.Warn("a route outside RELAY_PORTS was skipped", "clientPort", r.ClientPort, "serverPort", r.ServerPort)
			}
		}
		return in, nil
	}
	slog.Info("vigrix-relay running", "version", version.Version, "server", server, "ports", fmt.Sprintf("%d-%d", lo, hi))
	r := &relay.Relay{Bind: os.Getenv("RELAY_BIND")}
	r.Run(ctx, fetch, every)
	return nil
}

var rangeRE = regexp.MustCompile(`^\s*(\d{1,5})\s*-\s*(\d{1,5})\s*$`)

func portRange(s string) (int, int, error) {
	m := rangeRE.FindStringSubmatch(s)
	if m == nil {
		return 0, 0, errors.New("RELAY_PORTS must be a range like 41000-41999 (the backend's ACCESS_RELAY_PORTS)")
	}
	lo, _ := strconv.Atoi(m[1])
	hi, _ := strconv.Atoi(m[2])
	if lo < 1024 || hi > 65535 || hi <= lo {
		return 0, 0, errors.New("RELAY_PORTS must lie within 1024-65535, low before high")
	}
	return lo, hi, nil
}
