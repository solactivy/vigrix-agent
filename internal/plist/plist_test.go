package plist

import (
	"context"
	"testing"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
)

const sample = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<!-- a comment -->
	<key>AutomaticCheckEnabled</key>
	<true/>
	<key>CriticalUpdateInstall</key>
	<integer>0</integer>
	<key>LastSuccessfulDate</key>
	<date>2026-12-19T13:34:30Z</date>
	<key>Name</key>
	<string>Tom &amp; Jerry</string>
	<key>Ratio</key>
	<real>0.5</real>
	<key>Blob</key>
	<data>
	aGVs
	bG8=
	</data>
	<key>Empty</key>
	<string></string>
	<key>RecommendedUpdates</key>
	<array>
		<dict>
			<key>Display Name</key>
			<string>macOS Tahoe 26.7.4</string>
		</dict>
		<string>not a dict</string>
	</array>
	<key>Nested</key>
	<dict><key>Off</key><false/></dict>
</dict>
</plist>`

func TestParse(t *testing.T) {
	v, err := Parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	d := v.(Dict)
	if on, ok := d.Bool("AutomaticCheckEnabled"); !on || !ok {
		t.Error("true")
	}
	if on, ok := d.Bool("CriticalUpdateInstall"); on || !ok {
		t.Error("integer 0 as a bool")
	}
	if _, ok := d.Bool("Missing"); ok {
		t.Error("a missing key is not set")
	}
	if got := d.Time("LastSuccessfulDate"); !got.Equal(time.Date(2026, 12, 19, 13, 34, 30, 0, time.UTC)) {
		t.Errorf("date: %v", got)
	}
	if d.String("Name") != "Tom & Jerry" || d.String("Empty") != "" || d.String("Ratio") != "" {
		t.Errorf("strings: %q %q", d.String("Name"), d.String("Empty"))
	}
	if d["Ratio"].(float64) != 0.5 || string(d["Blob"].([]byte)) != "hello" {
		t.Errorf("real/data: %v %q", d["Ratio"], d["Blob"])
	}
	u := d.Dicts("RecommendedUpdates")
	if len(u) != 1 || u[0].String("Display Name") != "macOS Tahoe 26.7.4" {
		t.Errorf("array of dicts: %+v", u)
	}
	if off, ok := d["Nested"].(Dict).Bool("Off"); off || !ok {
		t.Error("nested false")
	}
}

func TestParseRefuses(t *testing.T) {
	for name, s := range map[string]string{
		"not xml":     "hello",
		"cut short":   `<plist><dict><key>a</key><string>b`,
		"bad integer": `<plist><integer>x</integer></plist>`,
		"unknown":     `<plist><thing/></plist>`,
	} {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	deep := ""
	for i := 0; i < 40; i++ {
		deep += "<array>"
	}
	if _, err := Parse([]byte("<plist>" + deep)); err == nil {
		t.Error("too deep: parsed")
	}
}

func TestReadBinaryGoesThroughPlutil(t *testing.T) {
	const p = "/Library/Preferences/com.apple.SoftwareUpdate.plist"
	h := &host.Fake{
		Files:    map[string]string{p: "bplist00\x00\x01binary"},
		Commands: map[string]string{"plutil -convert xml1 -o - " + p: sample},
	}
	d, err := Read(context.Background(), h, p)
	if err != nil || d.String("Name") != "Tom & Jerry" {
		t.Fatalf("binary plist: %v %v", d, err)
	}
	h.Commands = nil
	if _, err := Read(context.Background(), h, p); err == nil {
		t.Error("binary plist without plutil: read")
	}
	xml := &host.Fake{Files: map[string]string{"/a.plist": sample}}
	if d, err := Read(context.Background(), xml, "/a.plist"); err != nil || len(d) == 0 {
		t.Errorf("XML plist: %v", err)
	}
	if _, err := Read(context.Background(), &host.Fake{Files: map[string]string{"/b.plist": "<plist><array/></plist>"}}, "/b.plist"); err == nil {
		t.Error("an array at the top is not a dictionary")
	}
}
