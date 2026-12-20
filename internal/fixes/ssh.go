package fixes

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// sshKeysOnly (check "ssh"): password sign-in off, root only with a key.
// A drop-in file that sorts first in sshd_config.d — sshd takes the FIRST
// value it reads — so sshd_config itself is never edited.
type sshKeysOnly struct{}

const (
	sshMain   = "/etc/ssh/sshd_config"
	sshDropIn = "/etc/ssh/sshd_config.d/00-vigrix.conf"
	sshHeader = "# Written by the Vigrix agent (fix ssh-keys-only)."
	sshConf   = sshHeader + " Delete this file and reload SSH to undo.\n" +
		"PasswordAuthentication no\n" +
		"KbdInteractiveAuthentication no\n" +
		"PermitRootLogin prohibit-password\n"
	shortCmd = 2 * time.Minute
)

func (sshKeysOnly) ID() string    { return "ssh-keys-only" }
func (sshKeysOnly) Check() string { return "ssh" }

// Precheck refuses unless the drop-in will win, systemd can reload SSH, the
// config is valid now, and an administrator (or root) can still sign in
// with a key afterwards.
func (sshKeysOnly) Precheck(ctx context.Context, e *Env) error {
	main, err := e.Host.ReadFile(sshMain)
	if err != nil {
		return fmt.Errorf("could not read %s", sshMain)
	}
	if err := includesDropIn(string(main)); err != nil {
		return err
	}
	if b, err := e.Host.ReadFile(sshDropIn); err == nil && !strings.HasPrefix(string(b), sshHeader) {
		return fmt.Errorf("%s exists and wasn't written by Vigrix", sshDropIn)
	}
	if _, err := e.Host.Run(ctx, "systemctl", "--version"); err != nil {
		return errors.New("this system has no systemd to reload SSH with")
	}
	out, err := e.Host.Run(ctx, "sshd", "-T")
	if err != nil {
		return fmt.Errorf("sshd's settings could not be read (sshd -T: %v)", err)
	}
	if _, err := e.Host.Run(ctx, "sshd", "-t"); err != nil {
		return fmt.Errorf("the SSH config has an error already (sshd -t: %v)", err)
	}
	who, err := keyHolders(e, sshdSetting(string(out), "authorizedkeysfile"))
	if err != nil {
		return err
	}
	e.Log.Add("SSH keys found for: %s", strings.Join(who, ", "))
	return nil
}

func (sshKeysOnly) Apply(ctx context.Context, e *Env, b *Backup, persist func()) error {
	if err := b.Save(e.Host, sshDropIn); err != nil {
		return err
	}
	persist()
	if err := e.W.WriteFile(sshDropIn, []byte(sshConf), 0o644); err != nil {
		e.Log.Add("write %s: %v", sshDropIn, err)
		return err
	}
	e.Log.Add("wrote %s", sshDropIn)
	if _, err := change(ctx, e, shortCmd, "sshd", "-t"); err != nil {
		return err
	}
	return reloadSSH(ctx, e)
}

func (sshKeysOnly) Undo(ctx context.Context, e *Env, b *Backup) error {
	if err := b.Restore(e); err != nil {
		return err
	}
	if _, err := change(ctx, e, shortCmd, "sshd", "-t"); err != nil {
		return err
	}
	return reloadSSH(ctx, e)
}

// reloadSSH: the service is "ssh" on Debian and Ubuntu, "sshd" elsewhere.
// Socket-activated SSH (newer Ubuntu) has nothing to reload: every new
// connection starts an sshd that reads the files afresh.
func reloadSSH(ctx context.Context, e *Env) error {
	for _, unit := range []string{"ssh", "sshd"} {
		if _, err := e.W.Change(ctx, shortCmd, "systemctl", "reload", unit); err == nil {
			e.Log.Add("systemctl reload %s: ok", unit)
			return nil
		}
	}
	if out, _ := e.Host.Run(ctx, "systemctl", "is-active", "ssh.socket"); strings.TrimSpace(string(out)) == "active" {
		e.Log.Add("SSH is socket-activated: new connections read the new settings")
		return nil
	}
	e.Log.Add("systemctl reload ssh / sshd: failed")
	return errors.New("SSH could not be reloaded (systemctl reload ssh / sshd)")
}

// includesDropIn: sshd_config includes sshd_config.d/*.conf, and sets none
// of our keys before that Include (the first value wins).
func includesDropIn(main string) error {
	ours := map[string]bool{"passwordauthentication": true, "kbdinteractiveauthentication": true, "challengeresponseauthentication": true, "permitrootlogin": true}
	for _, l := range strings.Split(main, "\n") {
		f := strings.Fields(strings.Replace(strings.TrimSpace(l), "=", " ", 1))
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		k := strings.ToLower(f[0])
		if k == "match" {
			break // what follows applies to some connections only; an Include there is no use
		}
		switch {
		case k == "include":
			for _, pat := range f[1:] {
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				if ok, _ := path.Match(pat, sshDropIn); ok {
					return nil
				}
			}
		case ours[k]:
			return fmt.Errorf("sshd_config sets %s before it reads sshd_config.d, so a drop-in file would not take effect", f[0])
		}
	}
	return errors.New("sshd_config doesn't read /etc/ssh/sshd_config.d/*.conf (no Include line)")
}

// keyHolders: the administrators (sudo, wheel, admin) and root who have a
// non-empty authorized_keys file — at least one, or SSH keys-only would lock
// everyone out.
func keyHolders(e *Env, keysFile string) ([]string, error) {
	homes := map[string]string{}
	if b, err := e.Host.ReadFile("/etc/passwd"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if f := strings.Split(l, ":"); len(f) >= 7 {
				homes[f[0]] = f[5]
			}
		}
	}
	admins := []string{"root"}
	if b, err := e.Host.ReadFile("/etc/group"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Split(strings.TrimSpace(l), ":")
			if len(f) < 4 || (f[0] != "sudo" && f[0] != "wheel" && f[0] != "admin") {
				continue
			}
			for _, u := range strings.Split(f[3], ",") {
				if u = strings.TrimSpace(u); u != "" {
					admins = append(admins, u)
				}
			}
		}
	}
	patterns := strings.Fields(keysFile)
	if len(patterns) == 0 || keysFile == "none" {
		patterns = []string{".ssh/authorized_keys", ".ssh/authorized_keys2"}
	}
	var who []string
	seen := map[string]bool{}
	for _, u := range admins {
		home, ok := homes[u]
		if !ok || home == "" || seen[u] {
			continue
		}
		seen[u] = true
		for _, p := range patterns {
			p = strings.NewReplacer("%%", "%", "%h", home, "%u", u).Replace(p)
			if !strings.HasPrefix(p, "/") {
				p = strings.TrimSuffix(home, "/") + "/" + p
			}
			if fi, err := e.Host.Stat(p); err == nil && fi.Size() > 0 {
				who = append(who, u)
				break
			}
		}
	}
	if len(who) == 0 {
		return nil, errors.New("no administrator (sudo, wheel, admin) and not root has an SSH key here — turning passwords off would lock everyone out")
	}
	return who, nil
}

// sshdSetting: one key's value from sshd -T (keys lowercase).
func sshdSetting(out, key string) string {
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok && strings.ToLower(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
