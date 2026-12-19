package checks

import (
	"context"
	"strings"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// Where sshd keeps its config: Linux, and Windows' built-in OpenSSH server.
type sshdPaths struct{ config, dir, bin string }

var (
	linuxSSHD   = sshdPaths{"/etc/ssh/sshd_config", "/etc/ssh/", "sshd"}
	windowsSSHD = sshdPaths{`C:\ProgramData\ssh\sshd_config`, `C:\ProgramData\ssh\`, "sshd.exe"}
)

// SSH: password login off and no direct root login with a password.
// Reads the effective settings (sshd -T); without it, the config files.
func SSH(ctx context.Context, e *Env) protocol.CheckResult {
	paths, windows := linuxSSHD, e.Family == "windows"
	if windows {
		paths = windowsSSHD
	}
	_, cfgErr := e.Host.Stat(paths.config)
	if cfgErr != nil && !e.Processes["sshd"] && !e.Services["sshd"] {
		return result(protocol.Skipped, "No SSH server on this device.")
	}
	var s map[string]string
	source := "effective settings (sshd -T)"
	if out, err := e.Host.Run(ctx, paths.bin, "-T"); err == nil {
		s = parseSSHDT(string(out))
	} else {
		s = readSSHDConfig(e.Host, paths.config, paths.dir, 0, map[string]string{})
		source = "sshd_config"
		// OpenSSH's defaults for what the files leave out.
		for k, v := range map[string]string{"passwordauthentication": "yes", "kbdinteractiveauthentication": "yes", "usepam": "no", "permitrootlogin": "prohibit-password"} {
			if _, set := s[k]; !set {
				s[k] = v
			}
		}
	}
	kbd := s["kbdinteractiveauthentication"]
	if kbd == "" {
		kbd = s["challengeresponseauthentication"]
	}
	var bad []string
	if s["passwordauthentication"] == "yes" {
		bad = append(bad, "password login is on")
	} else if kbd == "yes" && s["usepam"] == "yes" {
		bad = append(bad, "keyboard-interactive login with PAM is on (passwords by another name)")
	}
	if s["permitrootlogin"] == "yes" && !windows {
		bad = append(bad, "root may log in directly (PermitRootLogin yes)")
	}
	if len(bad) > 0 {
		return result(protocol.Fail, "SSH: %s (%s).", strings.Join(bad, "; "), source)
	}
	if windows {
		return result(protocol.Pass, "SSH: keys only (%s).", source)
	}
	return result(protocol.Pass, "SSH: keys only; root login %s (%s).", s["permitrootlogin"], source)
}

// parseSSHDT: "key value" lines, keys lowercase.
func parseSSHDT(out string) map[string]string {
	s := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), " ")
		if ok {
			s[strings.ToLower(k)] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	return s
}

// readSSHDConfig: sshd_config as sshd reads it — the FIRST value of a key
// wins, Include pulls in other files at that point, and a Match block (which
// only applies to some connections) is left out.
func readSSHDConfig(h host.Host, path, dir string, depth int, s map[string]string) map[string]string {
	b, err := h.ReadFile(path)
	if err != nil || depth > 4 {
		return s
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(strings.Replace(l, "=", " ", 1))
		if len(f) < 2 {
			continue
		}
		k := strings.ToLower(f[0])
		switch k {
		case "match":
			return s
		case "include":
			for _, pat := range f[1:] {
				if !isAbs(pat) {
					pat = dir + pat
				}
				files, _ := h.Glob(pat)
				for _, inc := range files {
					readSSHDConfig(h, inc, dir, depth+1, s)
				}
			}
		default:
			if _, set := s[k]; !set {
				s[k] = strings.ToLower(f[1])
			}
		}
	}
	return s
}

// isAbs: an absolute path on Linux or Windows, whatever OS the agent was built for.
func isAbs(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\\`) ||
		(len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
}
