// Package plist reads Apple property lists, the files macOS keeps settings
// and app versions in. XML plists are parsed here (standard library only);
// binary ones are first turned into XML by macOS's own plutil, which only
// prints: `plutil -convert xml1 -o - <file>` writes to standard output and
// leaves the file as it is.
package plist

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/solactivy/vigrix-agent/internal/host"
)

// Dict is a plist dictionary. Values are string, int64, float64, bool,
// time.Time, []byte, []any or Dict.
type Dict map[string]any

// Read a plist file as a dictionary, binary or XML.
func Read(ctx context.Context, h host.Host, path string) (Dict, error) {
	b, err := h.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if bytes.HasPrefix(b, []byte("bplist")) {
		if b, err = h.Run(ctx, "plutil", "-convert", "xml1", "-o", "-", path); err != nil {
			return nil, fmt.Errorf("plutil could not read %s: %w", path, err)
		}
	}
	v, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	d, ok := v.(Dict)
	if !ok {
		return nil, fmt.Errorf("%s: not a dictionary", path)
	}
	return d, nil
}

// Parse an XML plist: the value inside <plist>.
func Parse(b []byte) (any, error) {
	dec := xml.NewDecoder(bytes.NewReader(b))
	dec.Strict = false
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, errors.New("not a plist")
			}
			return nil, err
		}
		if se, ok := tok.(xml.StartElement); ok && se.Name.Local != "plist" {
			return value(dec, se, 0)
		}
	}
}

const maxDepth = 32

// value reads the element se has opened, up to and including its end.
func value(dec *xml.Decoder, se xml.StartElement, depth int) (any, error) {
	if depth > maxDepth {
		return nil, errors.New("plist nested too deep")
	}
	switch se.Name.Local {
	case "dict":
		d := Dict{}
		key := ""
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return d, nil
			case xml.StartElement:
				if t.Name.Local == "key" {
					if key, err = text(dec); err != nil {
						return nil, err
					}
					continue
				}
				v, err := value(dec, t, depth+1)
				if err != nil {
					return nil, err
				}
				d[key] = v
			}
		}
	case "array":
		var a []any
		for {
			tok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			switch t := tok.(type) {
			case xml.EndElement:
				return a, nil
			case xml.StartElement:
				v, err := value(dec, t, depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
		}
	case "true", "false":
		if err := dec.Skip(); err != nil {
			return nil, err
		}
		return se.Name.Local == "true", nil
	}
	s, err := text(dec)
	if err != nil {
		return nil, err
	}
	switch se.Name.Local {
	case "string":
		return s, nil
	case "integer":
		return strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	case "real":
		return strconv.ParseFloat(strings.TrimSpace(s), 64)
	case "date":
		return time.Parse(time.RFC3339, strings.TrimSpace(s))
	case "data":
		return base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), ""))
	}
	return nil, fmt.Errorf("unknown plist element <%s>", se.Name.Local)
}

// text: the character data up to the end of the current element.
func text(dec *xml.Decoder) (string, error) {
	var sb strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return "", err
		}
		switch t := tok.(type) {
		case xml.CharData:
			sb.Write(t)
		case xml.EndElement:
			return sb.String(), nil
		case xml.StartElement:
			return "", fmt.Errorf("unexpected <%s> in a value", t.Name.Local)
		}
	}
}

// String: a string value, "" when missing or another type.
func (d Dict) String(k string) string {
	s, _ := d[k].(string)
	return s
}

// Bool: a boolean (or 0/1 integer) value; ok false when missing.
func (d Dict) Bool(k string) (v, ok bool) {
	switch x := d[k].(type) {
	case bool:
		return x, true
	case int64:
		return x != 0, true
	}
	return false, false
}

// Time: a date value; zero when missing.
func (d Dict) Time(k string) time.Time {
	t, _ := d[k].(time.Time)
	return t
}

// Dicts: an array of dictionaries; other items are left out.
func (d Dict) Dicts(k string) []Dict {
	a, _ := d[k].([]any)
	var out []Dict
	for _, v := range a {
		if x, ok := v.(Dict); ok {
			out = append(out, x)
		}
	}
	return out
}
