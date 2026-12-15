// Package configio implements strict JSON and a documented TOML 1.0 subset.
package configio

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/DobbyVPN/mieru-dbby/model"
	"io"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const MaxInput = 1 << 20

func JSON(data []byte) (any, error) {
	if len(data) > MaxInput {
		return nil, errors.New("configuration exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	v, e := jsonValue(d, 0)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, errors.New("trailing JSON data")
	}
	return v, nil
}
func jsonValue(d *json.Decoder, depth int) (any, error) {
	if depth > 32 {
		return nil, errors.New("JSON nesting exceeds 32")
	}
	t, e := d.Token()
	if e != nil {
		return nil, e
	}
	switch t {
	case json.Delim('{'):
		m := map[string]any{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return nil, e
			}
			s, ok := k.(string)
			if !ok {
				return nil, errors.New("invalid JSON key")
			}
			if _, ok = m[s]; ok {
				return nil, model.Invalid(s, "duplicate key")
			}
			v, e := jsonValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			m[s] = v
		}
		_, e = d.Token()
		return m, e
	case json.Delim('['):
		var a []any
		for d.More() {
			v, e := jsonValue(d, depth+1)
			if e != nil {
				return nil, e
			}
			a = append(a, v)
		}
		_, e = d.Token()
		return a, e
	}
	return t, nil
}
func Read(r io.Reader, format string) (any, error) {
	b, e := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if e != nil {
		return nil, e
	}
	if len(b) > MaxInput {
		return nil, errors.New("configuration exceeds 1 MiB")
	}
	switch strings.ToLower(format) {
	case "json":
		return JSON(b)
	case "toml":
		return TOML(b)
	default:
		return nil, errors.New("format must be json or toml")
	}
}
func Decode(r io.Reader, format string, out any) error {
	v, e := Read(r, format)
	if e != nil {
		return e
	}
	return Assign(v, out)
}
func Assign(v any, out any) error {
	t := reflect.TypeOf(out)
	if t.Kind() != reflect.Pointer {
		return errors.New("configuration target must be pointer")
	}
	v, e := normalize(v, t.Elem(), "")
	if e != nil {
		return e
	}
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(out); e != nil {
		return model.Invalid("config", "value has an incompatible type")
	}
	return nil
}
func normalize(v any, t reflect.Type, path string) (any, error) {
	if t.Kind() == reflect.Pointer {
		if v == nil {
			return nil, nil
		}
		return normalize(v, t.Elem(), path)
	}
	if t == reflect.TypeOf(time.Duration(0)) {
		s, ok := v.(string)
		if !ok {
			return nil, model.Invalid(path, "duration must be Go duration text")
		}
		d, e := time.ParseDuration(s)
		if e != nil {
			return nil, model.Invalid(path, "invalid duration")
		}
		return int64(d), nil
	}
	switch t.Kind() {
	case reflect.Struct:
		m, ok := v.(map[string]any)
		if !ok {
			return nil, model.Invalid(path, "expected object")
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			key := strings.Split(f.Tag.Get("json"), ",")[0]
			if key != "-" && key != "" {
				fields[key] = f.Type
			}
		}
		out := map[string]any{}
		for k, x := range m {
			ft, ok := fields[k]
			if !ok {
				return nil, model.Invalid(path+k, "unknown key")
			}
			z, e := normalize(x, ft, path+k+".")
			if e != nil {
				return nil, e
			}
			out[k] = z
		}
		return out, nil
	case reflect.Slice:
		a, ok := v.([]any)
		if !ok {
			return v, nil
		}
		for i := range a {
			z, e := normalize(a[i], t.Elem(), path)
			if e != nil {
				return nil, e
			}
			a[i] = z
		}
		return a, nil
	}
	return v, nil
}
func splitOutside(s string, sep byte) ([]string, error) {
	var parts []string
	start, depth := 0, 0
	var q byte
	esc := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			if q == '"' && c == '\\' && !esc {
				esc = true
				continue
			}
			if c == q && !esc {
				q = 0
			}
			esc = false
			continue
		}
		if c == '"' || c == '\'' {
			q = c
			continue
		}
		if c == '[' || c == '{' {
			depth++
			if depth > 32 {
				return nil, errors.New("TOML nesting exceeds 32")
			}
		}
		if c == ']' || c == '}' {
			depth--
		}
		if c == sep && depth == 0 {
			parts = append(parts, strings.TrimSpace(s[start:i]))
			start = i + 1
		}
	}
	if q != 0 || depth != 0 {
		return nil, errors.New("unsupported multiline or unbalanced TOML value")
	}
	parts = append(parts, strings.TrimSpace(s[start:]))
	return parts, nil
}
func keys(s string) ([]string, error) {
	p, e := splitOutside(s, '.')
	if e != nil {
		return nil, e
	}
	for i, k := range p {
		if len(k) > 1 && (k[0] == '"' || k[0] == '\'') {
			v, e := value(k)
			if e != nil {
				return nil, e
			}
			p[i] = v.(string)
		} else {
			if k == "" {
				return nil, errors.New("empty TOML key")
			}
			for _, c := range k {
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
					return nil, errors.New("unsupported TOML key")
				}
			}
		}
	}
	return p, nil
}

// Distinct definition kinds prevent reopening sealed inline tables and arrays.
type inlineTable map[string]any
type tableArray []any

func value(s string) (any, error) {
	s = strings.TrimSpace(s)
	if len(s) == 0 {
		return nil, errors.New("empty TOML value")
	}
	if s[0] == '"' {
		v, e := strconv.Unquote(s)
		if e != nil {
			return nil, errors.New("invalid quoted TOML string")
		}
		return v, nil
	}
	if s[0] == '\'' {
		if len(s) < 2 || s[len(s)-1] != '\'' || strings.Contains(s[1:len(s)-1], "'") {
			return nil, errors.New("invalid TOML literal string")
		}
		return s[1 : len(s)-1], nil
	}
	if s == "true" {
		return true, nil
	}
	if s == "false" {
		return false, nil
	}
	if s[0] == '[' && s[len(s)-1] == ']' {
		p, e := splitOutside(s[1:len(s)-1], ',')
		if e != nil {
			return nil, e
		}
		out := []any{}
		for i, x := range p {
			if x == "" && i == len(p)-1 {
				continue
			}
			v, e := value(x)
			if e != nil {
				return nil, e
			}
			out = append(out, v)
		}
		return out, nil
	}
	if s[0] == '{' && s[len(s)-1] == '}' {
		m := map[string]any{}
		p, e := splitOutside(s[1:len(s)-1], ',')
		if e != nil {
			return nil, e
		}
		for _, x := range p {
			if x == "" {
				if len(p) == 1 {
					continue
				}
				return nil, errors.New("empty inline table entry")
			}
			if e = assignment(m, x, nil); e != nil {
				return nil, e
			}
		}
		return inlineTable(m), nil
	}
	if strings.ContainsAny(s, "._:eE") {
		return nil, errors.New("unsupported TOML numeric or date value")
	}
	digits := strings.TrimPrefix(strings.TrimPrefix(s, "+"), "-")
	if len(digits) > 1 && digits[0] == '0' {
		return nil, errors.New("leading zero in TOML decimal integer")
	}
	n, e := strconv.ParseInt(s, 10, 64)
	if e != nil {
		return nil, errors.New("unsupported TOML value")
	}
	return json.Number(strconv.FormatInt(n, 10)), nil
}
func descend(root map[string]any, p []string) (map[string]any, error) {
	m := root
	for _, k := range p {
		x, ok := m[k]
		if !ok {
			n := map[string]any{}
			m[k] = n
			m = n
			continue
		}
		if a, ok := x.(tableArray); ok {
			if len(a) == 0 {
				return nil, errors.New("empty array table")
			}
			x = a[len(a)-1]
		}
		n, ok := x.(map[string]any)
		if !ok {
			return nil, errors.New("conflicting TOML table")
		}
		m = n
	}
	return m, nil
}
func assignment(m map[string]any, s string, definitions map[string]string) error {
	p, e := splitOutside(s, '=')
	if e != nil || len(p) != 2 {
		return errors.New("invalid TOML assignment")
	}
	ks, e := keys(p[0])
	if e != nil {
		return e
	}
	for _, key := range ks[:len(ks)-1] {
		if _, array := m[key].(tableArray); array {
			return errors.New("dotted key traverses TOML array table")
		}
		if definitions != nil {
			id := fmt.Sprintf("%p/%s", m, key)
			if definitions[id] == "table" {
				return errors.New("dotted key redefines explicit TOML table")
			}
			definitions[id] = "dotted"
		}
		m, e = descend(m, []string{key})
		if e != nil {
			return e
		}
	}
	k := ks[len(ks)-1]
	if _, ok := m[k]; ok {
		return model.Invalid(k, "duplicate TOML definition")
	}
	v, e := value(p[1])
	if e != nil {
		return e
	}
	m[k] = v
	return nil
}
func TOML(b []byte) (any, error) {
	if len(b) > MaxInput {
		return nil, errors.New("configuration exceeds 1 MiB")
	}
	root := map[string]any{}
	cur := root
	tables := map[string]string{}
	scan := bufio.NewScanner(bytes.NewReader(b))
	scan.Buffer(make([]byte, 4096), MaxInput)
	line := 0
	for scan.Scan() {
		line++
		s := strings.TrimSpace(scan.Text())
		var q byte
		esc := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if q != 0 {
				if q == '"' && c == '\\' && !esc {
					esc = true
					continue
				}
				if c == q && !esc {
					q = 0
				}
				esc = false
				continue
			}
			if c == '"' || c == '\'' {
				q = c
			}
			if c == '#' {
				s = strings.TrimSpace(s[:i])
				break
			}
		}
		if s == "" {
			continue
		}
		if s[0] == '[' {
			array := strings.HasPrefix(s, "[[")
			n := 1
			if array {
				n = 2
			}
			if len(s) < 2*n || s[len(s)-n:] != strings.Repeat("]", n) {
				return nil, fmt.Errorf("invalid TOML table at line %d", line)
			}
			ks, e := keys(strings.TrimSpace(s[n : len(s)-n]))
			if e != nil || len(ks) > 32 {
				return nil, errors.New("invalid TOML table path")
			}
			parent, e := descend(root, ks[:len(ks)-1])
			if e != nil {
				return nil, e
			}
			k := ks[len(ks)-1]
			if array {
				x, ok := parent[k]
				if !ok {
					x = tableArray{}
				}
				a, ok := x.(tableArray)
				if !ok {
					return nil, errors.New("conflicting TOML array table")
				}
				cur = map[string]any{}
				parent[k] = append(a, cur)
			} else {
				key := fmt.Sprintf("%p/%s", parent, k)
				if tables[key] != "" {
					return nil, errors.New("duplicate TOML table")
				}
				if _, array := parent[k].(tableArray); array {
					return nil, errors.New("array table redefined as TOML table")
				}
				tables[key] = "table"
				cur, e = descend(parent, []string{k})
				if e != nil {
					return nil, e
				}
			}
			continue
		}
		if e := assignment(cur, s, tables); e != nil {
			return nil, fmt.Errorf("TOML line %d: %w", line, e)
		}
	}
	if e := scan.Err(); e != nil {
		return nil, e
	}
	return unseal(root), nil
}

// Return ordinary JSON-shaped values only after definition checks finish.
func unseal(v any) any {
	switch x := v.(type) {
	case inlineTable:
		return unseal(map[string]any(x))
	case map[string]any:
		for k, v := range x {
			x[k] = unseal(v)
		}
		return x
	case tableArray:
		return unseal([]any(x))
	case []any:
		for i, v := range x {
			x[i] = unseal(v)
		}
		return x
	}
	return v
}
