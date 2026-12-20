// vigrix-agent: the Vigrix agent for Linux, Windows and macOS servers and workstations.
//
//	vigrix-agent enroll --server https://vigrix.example.com [--kind server|workstation]   (token in $VIGRIX_TOKEN or --token)
//	vigrix-agent run [--container]
//	vigrix-agent check [--container]    print what the agent would report, send nothing
//	vigrix-agent fixes on [--only a,b] | off | status   allow approved fixes on this device (or not)
//	vigrix-agent access on [--ports 22,443] | off | status   allow Vigrix Access to this server (Linux; or not)
//	vigrix-agent uninstall              tell Vigrix and forget the device's secret
//	vigrix-agent apply-update           Linux, the systemd unit's ExecStartPre: install a staged, signed update
//	vigrix-agent version
//
// Exit codes: 0 done, 1 failed, 2 wrong usage, 3 Vigrix no longer knows this
// device (systemd does not restart the agent on 3; as a Windows service it
// stops with service-specific error 3 and is not restarted either), 75 a
// newer version is in place: the service manager starts it. On a Mac,
// `run` exits 0 instead: launchd can only be told to restart on a non-zero
// exit, and a removed device must stay stopped.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/solactivy/vigrix-agent/internal/agent"
	"github.com/solactivy/vigrix-agent/internal/client"
	"github.com/solactivy/vigrix-agent/internal/config"
	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/version"
)

const (
	exitFailed  = 1
	exitUsage   = 2
	exitRemoved = 3
	hostRoot    = "/host"
)

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))
	if len(os.Args) < 2 {
		usage()
		os.Exit(exitUsage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch os.Args[1] {
	case "enroll":
		err = cmdEnroll(ctx, os.Args[2:])
	case "run":
		err = runService(ctx, os.Args[2:])
	case "check":
		err = cmdCheck(ctx, os.Args[2:])
	case "fixes":
		err = cmdFixes(ctx, os.Args[2:])
	case "access":
		err = cmdAccess(ctx, os.Args[2:])
	case "uninstall":
		err = cmdUninstall(ctx, os.Args[2:])
	case "apply-update":
		err = cmdApplyUpdate()
	case "version", "--version", "-v":
		fmt.Println(version.Version)
	case "help", "--help", "-h":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(exitUsage)
	}
	switch {
	case err == nil:
	case errors.Is(err, client.ErrUnknownDevice):
		slog.Error(err.Error())
		if runtime.GOOS == "darwin" && os.Args[1] == "run" {
			slog.Error("stopping for good: install the agent again with a new command from Vigrix")
			os.Exit(0)
		}
		os.Exit(exitRemoved)
	case errors.Is(err, agent.ErrUpdated):
		slog.Info("exiting to start the new version")
		os.Exit(exitUpdated)
	case errors.Is(err, errUsage):
		os.Exit(exitUsage)
	default:
		slog.Error(err.Error())
		os.Exit(exitFailed)
	}
}

var errUsage = errors.New("usage")

func usage() {
	fmt.Fprint(os.Stderr, `Vigrix agent `+version.Version+` — read-only security checks for this machine (Linux, Windows, macOS);
fixes only when you allow them here (vigrix-agent fixes on) and a person approved them in Vigrix.

  vigrix-agent enroll --server URL [--kind server|workstation]   token from $VIGRIX_TOKEN or --token
  vigrix-agent run [--container]
  vigrix-agent check [--container]   print what would be reported; sends nothing
  vigrix-agent fixes on|off|status   allow fixes a person approved in Vigrix on this device (off by default)
  vigrix-agent access on [--ports 22,443] | off | status
                                     Linux servers: let people you give access in Vigrix reach these ports
                                     through a WireGuard tunnel (off by default)
  vigrix-agent apply-update          (Linux, run by systemd) install a staged, signed update
  vigrix-agent uninstall
  vigrix-agent version

The install command from Vigrix (Agents → Add a device) runs enroll and sets up the service.
On Windows, run these from PowerShell as administrator; on Linux and macOS with sudo.
`)
}

func machine(container bool) agent.Machine {
	if container {
		return agent.Machine{Host: host.Real{Root: hostRoot}, Container: true, OS: "linux"}
	}
	return agent.Machine{Host: host.Real{}, OS: runtime.GOOS}
}

// needAdmin: the agent runs on Linux and macOS as root and on Windows
// elevated (as SYSTEM, as the service does, or from an administrator's PowerShell).
func needAdmin(container bool) error {
	switch runtime.GOOS {
	case "darwin":
		if container {
			return errors.New("--container is for the Linux Docker image")
		}
		if os.Geteuid() != 0 {
			return errors.New("run as root (sudo): the checks read system settings only root can see")
		}
	case "linux":
		if os.Geteuid() != 0 {
			return errors.New("run as root (sudo): the checks read system settings only root can see")
		}
	case "windows":
		if container {
			return errors.New("--container is for the Linux Docker image")
		}
		if !isAdmin() {
			return errors.New("run as administrator: the checks read system settings only administrators can see")
		}
	default:
		return fmt.Errorf("the Vigrix agent runs on Linux, Windows and macOS (this is %s)", runtime.GOOS)
	}
	return nil
}

func cmdEnroll(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
	server := fs.String("server", os.Getenv("VIGRIX_SERVER"), "Vigrix address, e.g. https://vigrix.example.com")
	token := fs.String("token", "", "enrollment token (prefer $VIGRIX_TOKEN: arguments are visible to other users)")
	kind := fs.String("kind", "", "server or workstation (default: guessed)")
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	force := fs.Bool("force", false, "enroll again although this device is enrolled")
	allowHTTP := fs.Bool("allow-http", false, "allow plain HTTP to localhost (development)")
	container := fs.Bool("container", false, "read the host mounted at /host")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := needAdmin(*container); err != nil {
		return err
	}
	if *token == "" {
		*token = os.Getenv("VIGRIX_TOKEN")
	}
	if *token == "" {
		return errors.New("no enrollment token: set VIGRIX_TOKEN or pass --token (copy the install command from Vigrix)")
	}
	if *kind != "" && *kind != "server" && *kind != "workstation" {
		return fmt.Errorf("--kind must be server or workstation")
	}
	srv, err := config.CheckServer(*server, *allowHTTP)
	if err != nil {
		return err
	}
	if _, err := config.Load(*cfgPath); err == nil && !*force {
		return fmt.Errorf("this device is already enrolled (%s) — use --force to enroll it again", *cfgPath)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	c, err := agent.Enroll(ctx, machine(*container), srv, *token, *kind, *cfgPath)
	if err != nil {
		return err
	}
	slog.Info("enrolled", "device", c.DeviceID, "kind", c.Kind, "server", c.Server)
	return nil
}

func cmdRun(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	container := fs.Bool("container", false, "read the host mounted at /host; enroll from $VIGRIX_TOKEN / $VIGRIX_SERVER on first start")
	cfgPath := fs.String("config", "", "config file (default /etc/vigrix/agent.json, in the container /var/lib/vigrix/agent.json)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if err := needAdmin(*container); err != nil {
		return err
	}
	if *cfgPath == "" {
		*cfgPath = config.DefaultPath
		if *container {
			*cfgPath = config.ContainerPath
		}
	}
	m := machine(*container)
	c, err := config.Load(*cfgPath)
	if errors.Is(err, config.ErrNotEnrolled) && *container && os.Getenv("VIGRIX_TOKEN") != "" {
		// The Docker image enrolls itself on first start; its volume keeps the secret.
		srv, cerr := config.CheckServer(os.Getenv("VIGRIX_SERVER"), false)
		if cerr != nil {
			return cerr
		}
		c, err = agent.Enroll(ctx, m, srv, os.Getenv("VIGRIX_TOKEN"), "server", *cfgPath)
		if err == nil {
			slog.Info("enrolled", "device", c.DeviceID, "server", c.Server)
		}
	}
	if err != nil {
		return err
	}
	a := &agent.Agent{Machine: m, Config: c, ConfigPath: *cfgPath, StatePath: agent.StatePathFor(*cfgPath), Updater: updater(*container), Fixes: fixKit(m),
		Access: accessTunnel(m, *cfgPath)}
	return a.Run(ctx)
}

// runService: under the Windows service manager or launchd, run the agent as
// the service (logging to a file); anywhere else, just run.
func runService(ctx context.Context, args []string) error {
	if !runningAsService() {
		return cmdRun(ctx, args)
	}
	return asService(func(ctx context.Context) error { return cmdRun(ctx, args) })
}

func cmdCheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	container := fs.Bool("container", false, "read the host mounted at /host")
	kind := fs.String("kind", "", "server or workstation (default: from the config, else guessed)")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	m := machine(*container)
	k := *kind
	if c, err := config.Load(config.DefaultPath); err == nil && k == "" {
		k = c.Kind
	}
	if k == "" {
		k = agent.GuessKind(ctx, m)
	}
	if !isAdmin() {
		slog.Warn("not root / administrator: some checks will be skipped or incomplete")
	}
	// No state: show the machine as a first look would see it, and change nothing.
	rep := agent.Collect(ctx, m, k, nil, time.Now())
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}

func cmdUninstall(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	cfgPath := fs.String("config", config.DefaultPath, "config file")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	c, err := config.Load(*cfgPath)
	if errors.Is(err, config.ErrNotEnrolled) {
		return nil
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// No tunnel outlives the agent, and its key goes with it.
	if t := accessTunnel(machine(false), *cfgPath); t != nil {
		if err := t.Forget(ctx); err != nil {
			slog.Warn("could not take the Vigrix Access tunnel down", "err", err)
		}
	}
	if err := client.New(c.Server, c.Secret).Unenroll(ctx); err != nil && !errors.Is(err, client.ErrUnknownDevice) {
		// Still forget the secret: the device stays in Vigrix until removed there.
		slog.Warn("could not tell Vigrix — remove the device there by hand", "err", err)
	}
	for _, p := range []string{*cfgPath, agent.StatePathFor(*cfgPath)} {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	slog.Info("uninstalled", "device", c.DeviceID)
	return nil
}
