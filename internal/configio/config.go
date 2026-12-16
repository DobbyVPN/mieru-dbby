// Package configio implements strict JSON configuration decoding.
package configio

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

const MaxInput = 1 << 20

func Decode(r io.Reader, format string, out any) error {
	if format != "json" {
		return errors.New("configuration format must be json")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxInput+1))
	if err != nil {
		return err
	}
	if len(data) > MaxInput {
		return errors.New("configuration exceeds 1 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing JSON data")
	}
	return nil
}
