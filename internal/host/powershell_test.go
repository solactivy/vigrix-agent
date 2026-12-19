package host

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestPowerShellArgsRoundTrip(t *testing.T) {
	script := `$x = "Grüße"; [ordered]@{ a = '100%' }`
	args := PowerShellArgs(script)
	if args[len(args)-2] != "-EncodedCommand" {
		t.Fatalf("args %v", args)
	}
	b, err := base64.StdEncoding.DecodeString(args[len(args)-1])
	if err != nil || len(b)%2 != 0 {
		t.Fatal(err)
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	got := string(utf16.Decode(u))
	if !strings.Contains(got, script) || !strings.Contains(got, "ConvertTo-Json") || strings.Contains(got, "%!") {
		t.Fatalf("decoded script:\n%s", got)
	}
}

func TestPowerShellDecodes(t *testing.T) {
	ctx := context.Background()
	var v struct {
		Names List[string] `json:"names"`
		One   List[struct {
			N int `json:"n"`
		}] `json:"one"`
		None List[string] `json:"none"`
		Wrap List[int]    `json:"wrap"`
	}
	f := (&Fake{}).PS("s", "WARNING: noise\r\n"+`{"names":["a","b"],"one":{"n":7},"none":null,"wrap":{"value":[1,2],"Count":2}}`+"\r\n")
	if err := PowerShell(ctx, f, "s", &v); err != nil {
		t.Fatal(err)
	}
	if len(v.Names) != 2 || len(v.One) != 1 || v.One[0].N != 7 || v.None != nil || len(v.Wrap) != 2 {
		t.Fatalf("decoded %+v", v)
	}
	f.PS("s", `{"__error":"Access is denied."}`)
	err := PowerShell(ctx, f, "s", &v)
	var pe *PSError
	if !errors.As(err, &pe) || pe.Message != "Access is denied." {
		t.Fatalf("error: %v", err)
	}
	if err := PowerShell(ctx, &Fake{}, "s", &v); err != ErrNoTool {
		t.Fatalf("no PowerShell: %v", err)
	}
}
