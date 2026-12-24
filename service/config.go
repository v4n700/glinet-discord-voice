package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	stateDir   = "/etc/glinet-discord-voice"
	runDir     = "/var/run/glinet-discord-voice"
	maxClients = 128
)

type Settings struct {
	Revision  uint64   `json:"revision"`
	Enabled   bool     `json:"enabled"`
	Autostart bool     `json:"autostart"`
	AllLAN    bool     `json:"allLAN"`
	Devices   []string `json:"devices"`
	Mode      string   `json:"mode"`
	Profile   string   `json:"profile"`
}
type saved struct {
	Settings
	Boot string `json:"boot"`
}

var macPattern = regexp.MustCompile("^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")

func validMAC(s string) bool {
	if !macPattern.MatchString(s) || s == "00:00:00:00:00:00" {
		return false
	}
	m, err := net.ParseMAC(s)
	return err == nil && m[0]&1 == 0
}
func (s Settings) valid() bool {
	if s.Mode == "zapret" {
		if !engineProfile(s.Profile) {
			return false
		}
	} else if (s.Mode != "vpn" && s.Mode != "direct") || !validProfile(s.Profile) {
		return false
	}
	if len(s.Devices) > maxClients || s.AllLAN && len(s.Devices) != 0 || s.Enabled && !s.AllLAN && len(s.Devices) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, m := range s.Devices {
		if !validMAC(m) || seen[m] {
			return false
		}
		seen[m] = true
	}
	return true
}
func strict(data []byte, target any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(target) == nil && d.Decode(new(any)) == io.EOF
}
func loadSettings(path, boot string) (Settings, error) {
	s := Settings{Devices: []string{}, Mode: "vpn", Profile: "auto"}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	// Versions 0.1.0-1 and -2 persisted a protocol preference. Accept it only
	// on disk and omit it on the next save, preserving the existing boot guard.
	var disk struct {
		saved
		Legacy json.RawMessage `json:"tunnel"`
	}
	// Only older files on disk may omit the mode. Never opt into direct
	// operation during migration, even when autostart was enabled.
	var fields map[string]json.RawMessage
	if err != nil || !strict(data, &disk) || !strict(data, &fields) {
		return s, errors.New("storage")
	}
	if fields["mode"] == nil && fields["profile"] == nil {
		disk.Profile = "auto"
		disk.Mode = "vpn"
	}
	if !disk.valid() || disk.Revision == 0 || disk.Boot == "" ||
		(disk.Legacy != nil && fields["mode"] != nil) ||
		(disk.Legacy != nil && string(disk.Legacy) != `"awg"` && string(disk.Legacy) != `"wg"`) {
		return s, errors.New("storage")
	}
	if !disk.Autostart && disk.Boot != boot {
		disk.Enabled = false
	}
	return disk.Settings, nil
}
func writePrivate(path string, b []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".write-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	if d, e := os.Open(dir); e == nil {
		defer d.Close()
		_ = d.Sync()
	}
	return nil
}
func saveSettings(path, boot string, s Settings) error {
	data, err := json.Marshal(saved{s, boot})
	if err != nil {
		return err
	}
	return writePrivate(path, data)
}

// A write replaces all settings. Never interpret a missing field as consent.
func decodeRequest(data []byte) (string, Settings) {
	var in struct {
		Action   string          `json:"action"`
		Settings json.RawMessage `json:"settings"`
		Revision json.RawMessage `json:"revision"`
	}
	if !strict(data, &in) {
		return "", Settings{}
	}
	if in.Action == "retry" && in.Settings == nil {
		var revision uint64
		if !strict(in.Revision, &revision) || revision == 0 {
			return "", Settings{}
		}
		return in.Action, Settings{Revision: revision}
	}
	if in.Revision != nil {
		return "", Settings{}
	}
	if in.Action == "get_status" && in.Settings == nil {
		return in.Action, Settings{}
	}
	var s Settings
	if in.Action != "apply" || !strict(in.Settings, &s) || !s.valid() {
		return "", Settings{}
	}
	var fields map[string]json.RawMessage
	if !strict(in.Settings, &fields) || len(fields) != 7 {
		return "", Settings{}
	}
	for _, k := range []string{"revision", "enabled", "autostart", "allLAN", "devices", "mode", "profile"} {
		v := string(fields[k])
		if v == "" || v == "null" {
			return "", Settings{}
		}
	}
	slices.Sort(s.Devices)
	return in.Action, s
}
func readText(path string) string {
	data, _ := os.ReadFile(path)
	return strings.TrimSpace(string(data))
}
func exists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, os.ErrNotExist)
}
