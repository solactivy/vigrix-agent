package events

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
	"github.com/solactivy/vigrix-agent/internal/protocol"
)

// sshLine is one message of sshd (or sshd-session, OpenSSH 9.8+).
type sshLine struct {
	at  time.Time
	msg string
}

var (
	// "Failed password for root from 203.0.113.9 port 51234 ssh2", also "for invalid user admin".
	reFailed = regexp.MustCompile(`^Failed (\S+) for (?:invalid user )?(.*?) from (\S+) port (\d+)`)
	// "Invalid user admin from 203.0.113.9 port 51234" — key-only servers log no "Failed" line for these.
	reInvalid = regexp.MustCompile(`^Invalid user (.*?) from (\S+) port (\d+)`)
	// "Connection closed by authenticating user root 203.0.113.9 port 51234 [preauth]" — gave up or was refused.
	reGaveUp = regexp.MustCompile(`^(?:Connection closed|Disconnected) by (?:invalid|authenticating) user (.*?) (\S+) port (\d+) \[preauth\]`)
	// "error: maximum authentication attempts exceeded for root from 203.0.113.9 port 51234 ssh2 [preauth]"
	reMaxTries = regexp.MustCompile(`^(?:error: )?maximum authentication attempts exceeded for (?:invalid user )?(.*?) from (\S+) port (\d+)`)
	// "Accepted publickey for deploy from 198.51.100.4 port 50022 ssh2: ED25519 SHA256:…"
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (.*?) from (\S+) port (\d+)`)
)

// conn is one SSH connection (address + source port) that failed.
type conn struct {
	source      string
	failed      int // "Failed …" lines: each one a guess
	gaveUp      bool
	users       []string
	first, last time.Time
}

// sshEvents: the failed sign-ins summed per address, and each successful one.
// A connection counts its "Failed" lines, or once when it only shows the
// other marks of a failed attempt (an unknown user on a key-only server).
func sshEvents(lines []sshLine) []protocol.Event {
	conns := map[string]*conn{}
	var order []string
	var logins []protocol.Event
	get := func(ip, port string, at time.Time) *conn {
		k := ip + " " + port
		c := conns[k]
		if c == nil {
			c = &conn{source: ip, first: at}
			conns[k] = c
			order = append(order, k)
		}
		c.last = at
		return c
	}
	addUser := func(c *conn, u string) {
		if u != "" && len(c.users) < 10 && !contains(c.users, u) {
			c.users = append(c.users, u)
		}
	}
	for _, l := range lines {
		if m := reFailed.FindStringSubmatch(l.msg); m != nil {
			c := get(m[3], m[4], l.at)
			c.failed++
			addUser(c, m[2])
		} else if m := reInvalid.FindStringSubmatch(l.msg); m != nil {
			c := get(m[2], m[3], l.at)
			c.gaveUp = true
			addUser(c, m[1])
		} else if m := reGaveUp.FindStringSubmatch(l.msg); m != nil {
			c := get(m[2], m[3], l.at)
			c.gaveUp = true
			addUser(c, m[1])
		} else if m := reMaxTries.FindStringSubmatch(l.msg); m != nil {
			c := get(m[2], m[3], l.at)
			c.gaveUp = true
			addUser(c, m[1])
		} else if m := reAccepted.FindStringSubmatch(l.msg); m != nil {
			logins = append(logins, protocol.Event{
				Type: protocol.Login, At: stamp(l.at), Service: "ssh", User: m[2], Source: m[3], Method: m[1],
			})
		}
	}

	// Per address: the sum over its connections.
	type agg struct {
		ev    protocol.Event
		first time.Time
	}
	bySource := map[string]*agg{}
	var sources []string
	for _, k := range order {
		c := conns[k]
		tries := c.failed
		if tries == 0 && c.gaveUp {
			tries = 1
		}
		if tries == 0 {
			continue
		}
		a := bySource[c.source]
		if a == nil {
			a = &agg{ev: protocol.Event{Type: protocol.LoginFailed, Service: "ssh", Source: c.source, At: stamp(c.first)}, first: c.first}
			bySource[c.source] = a
			sources = append(sources, c.source)
		}
		a.ev.Count += tries
		if c.first.Before(a.first) {
			a.first, a.ev.At = c.first, stamp(c.first)
		}
		a.ev.Last = stamp(c.last)
		for _, u := range c.users {
			if len(a.ev.Users) < 10 && !contains(a.ev.Users, u) {
				a.ev.Users = append(a.ev.Users, u)
			}
		}
	}
	out := make([]protocol.Event, 0, len(sources)+len(logins))
	for _, s := range sources {
		out = append(out, bySource[s].ev)
	}
	return append(out, logins...)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// ── where the lines come from ───────────────────────────────────────────────

// linuxLogins: journald when there is journalctl, else the auth log file.
func linuxLogins(ctx context.Context, e Env, st *State) []protocol.Event {
	lines, err := fromJournal(ctx, e, []string{"sshd", "sshd-session"}, &st.Journal, &st.Since)
	if errors.Is(err, host.ErrNoTool) {
		lines, err = fromFile(e, st)
	}
	if err != nil {
		slog.Warn("could not read the SSH sign-ins", "err", err)
		return nil
	}
	return sshEvents(lines)
}

// The journal's entries of these programs (SYSLOG_IDENTIFIER) after the
// cursor. The first look starts now. cursor and since are where this source
// stopped, in State.
func fromJournal(ctx context.Context, e Env, idents []string, cursor *string, since *int64) ([]sshLine, error) {
	args := []string{"--no-pager", "--quiet", "--output=json"}
	for _, id := range idents {
		args = append(args, "SYSLOG_IDENTIFIER="+id)
	}
	switch {
	case *cursor != "":
		args = append(args, "--after-cursor="+*cursor)
	case *since != 0:
		args = append(args, fmt.Sprintf("--since=@%d", *since))
	default:
		// Before the first look: only learn where now is. Probe that journalctl exists.
		if _, err := e.Host.Run(ctx, "journalctl", "--version"); err != nil {
			return nil, err
		}
		*since = e.Now.Unix()
		return nil, nil
	}
	out, err := e.Host.Run(ctx, "journalctl", args...)
	if err != nil {
		var ee *host.ExitError
		if errors.As(err, &ee) && *cursor != "" {
			// A cursor the journal no longer knows (rotated away, journal reset): start again from now.
			*cursor, *since = "", e.Now.Unix()
			return nil, nil
		}
		return nil, err
	}
	var lines []sshLine
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var j struct {
			Message any    `json:"MESSAGE"`
			Cursor  string `json:"__CURSOR"`
			Time    string `json:"__REALTIME_TIMESTAMP"`
		}
		if json.Unmarshal(sc.Bytes(), &j) != nil || j.Cursor == "" {
			continue // the output was cut short (size cap): the next look goes on from the last whole entry
		}
		*cursor = j.Cursor
		msg, ok := j.Message.(string) // non-UTF-8 messages come as byte arrays: not ours
		if !ok {
			continue
		}
		at := e.Now
		if us, err := strconv.ParseInt(j.Time, 10, 64); err == nil {
			at = time.UnixMicro(us)
		}
		lines = append(lines, sshLine{at: at, msg: msg})
	}
	if *cursor == "" {
		*since = e.Now.Unix() - 2 // no entry yet: keep the window short (a little overlap)
	}
	return lines, nil
}

var authLogs = []string{"/var/log/auth.log", "/var/log/secure"}

const (
	headLen  = 64
	maxChunk = 4 << 20
)

// "Dec 19 12:00:01 host sshd[123]: msg" or "2026-12-19T12:00:01.123456+00:00 host sshd-session[123]: msg"
var reSyslog = regexp.MustCompile(`^(\w{3} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:?\d\d)) \S+ sshd(?:-session)?\[\d+\]: (.*)$`)

// The auth log from where the last look stopped. The first look starts at its end.
func fromFile(e Env, st *State) ([]sshLine, error) {
	var path string
	var size int64
	for _, p := range authLogs {
		if fi, err := e.Host.Stat(p); err == nil && fi.Mode().IsRegular() {
			path, size = p, fi.Size()
			break
		}
	}
	if path == "" {
		return nil, nil // no auth log: nothing to follow (e.g. a journal-only system seen from the container)
	}
	text, err := followFile(e.Host, path, size, &st.File)
	if err != nil {
		return nil, err
	}
	var lines []sshLine
	for _, l := range text {
		m := reSyslog.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		lines = append(lines, sshLine{at: syslogTime(m[1], e.Now), msg: m[2]})
	}
	return lines, nil
}

// followFile: the whole lines written to a log since *pos, which it moves
// on. The first look (or another file) only learns where the file ends. A
// file that shrank or begins differently was rotated: read it from the start.
func followFile(h host.Host, path string, size int64, pp **FilePos) ([]string, error) {
	headB, err := h.ReadFrom(path, 0, headLen)
	if err != nil {
		return nil, err
	}
	head := string(headB)
	pos := *pp
	if pos == nil || pos.Path != path {
		*pp = &FilePos{Path: path, Offset: size, Head: head}
		return nil, nil
	}
	if !strings.HasPrefix(head, pos.Head) || size < pos.Offset {
		pos.Offset = 0 // rotated: a new file under the same name
	}
	pos.Head = head
	data, err := h.ReadFrom(path, pos.Offset, maxChunk)
	if err != nil {
		return nil, err
	}
	end := bytes.LastIndexByte(data, '\n') + 1 // whole lines only; the rest next time
	pos.Offset += int64(end)
	if end == 0 {
		return nil, nil
	}
	return strings.Split(string(data[:end-1]), "\n"), nil
}

// syslogTime reads both stamps. The old one has no year and no zone: this
// year, local time — or last year, if that would be in the future.
func syslogTime(s string, now time.Time) time.Time {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t
	}
	if t, err := time.Parse("2006-01-02T15:04:05.999999999-0700", s); err == nil {
		return t
	}
	t, err := time.ParseInLocation("Jan _2 15:04:05 2006", s+" "+strconv.Itoa(now.Year()), now.Location())
	if err != nil {
		return now
	}
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}
