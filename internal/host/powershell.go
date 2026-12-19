package host

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// PowerShellExe is Windows PowerShell 5.1, which every supported Windows has
// (PowerShell 7 is optional and not used).
const PowerShellExe = "powershell.exe"

// The script runs inside this frame:
//   - errors stop it, and come back as {"__error": "..."} rather than as
//     PowerShell's own error text on stderr (which may be CLIXML)
//   - dates are given as ISO 8601 with iso $date (” for none)
//   - the result is one line of JSON, ASCII only (other characters as \uXXXX),
//     so the console's code page can't garble names like "Administratoren"
const psFrame = `$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function iso($d) { if ($d -is [datetime] -and $d.Year -gt 1601) { $d.ToUniversalTime().ToString('o') } else { '' } }
try { $vigrixResult = & {
%s
} } catch { $vigrixResult = [ordered]@{ __error = [string]$_.Exception.Message } }
$vigrixJson = ConvertTo-Json -InputObject $vigrixResult -Depth 6 -Compress
[regex]::Replace($vigrixJson, '[^\x00-\x7f]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
`

// Framed: the script as PowerShell runs it, inside the frame.
func Framed(script string) string { return strings.Replace(psFrame, "%s", script, 1) }

// PowerShellArgs: the arguments that run script. The script travels base64
// encoded (UTF-16LE), so no quoting rule of the Windows command line can
// change it.
func PowerShellArgs(script string) []string {
	full := Framed(script)
	u := utf16.Encode([]rune(full))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", base64.StdEncoding.EncodeToString(b)}
}

// PSError: the script ran and reported an error (a cmdlet or class missing,
// access denied …).
type PSError struct{ Message string }

func (e *PSError) Error() string { return "PowerShell: " + e.Message }

// PowerShell runs script (its last expression is the result) and decodes the
// JSON into v.
func PowerShell(ctx context.Context, h Host, script string, v any) error {
	out, err := h.Run(ctx, PowerShellExe, PowerShellArgs(script)...)
	if err != nil {
		return err
	}
	line := lastLine(out)
	if len(line) == 0 {
		return errors.New("PowerShell printed nothing")
	}
	var e struct {
		Err *string `json:"__error"`
	}
	if line[0] == '{' && json.Unmarshal(line, &e) == nil && e.Err != nil {
		return &PSError{Message: strings.TrimSpace(*e.Err)}
	}
	if err := json.Unmarshal(line, v); err != nil {
		return fmt.Errorf("PowerShell output: %w", err)
	}
	return nil
}

func lastLine(b []byte) []byte {
	b = bytes.TrimSpace(b)
	if i := bytes.LastIndexByte(b, '\n'); i >= 0 {
		b = bytes.TrimSpace(b[i+1:])
	}
	return b
}

// PS sets the answer of a PowerShell script on a Fake (JSON, as the frame prints it).
func (f *Fake) PS(script, jsonOut string) *Fake {
	if f.Commands == nil {
		f.Commands = map[string]string{}
	}
	f.Commands[strings.Join(append([]string{PowerShellExe}, PowerShellArgs(script)...), " ")] = jsonOut
	return f
}

// List is a list as Windows PowerShell 5.1 prints it: an array, but also a
// single item when there was one, null when there were none, and sometimes
// {"value": [...], "Count": n}. All of them decode to a plain slice.
type List[T any] []T

func (l *List[T]) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch {
	case bytes.Equal(b, []byte("null")):
		*l = nil
		return nil
	case len(b) > 0 && b[0] == '[':
		var s []T
		err := json.Unmarshal(b, &s)
		*l = s
		return err
	case len(b) > 0 && b[0] == '{':
		var w struct {
			Value *[]T `json:"value"`
		}
		if json.Unmarshal(b, &w) == nil && w.Value != nil && bytes.Contains(b, []byte(`"Count"`)) {
			*l = *w.Value
			return nil
		}
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*l = List[T]{one}
	return nil
}
