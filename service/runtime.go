package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// These interlocks outlive procd restarts and upgrades within the same boot.
// Store no client or server addresses and never replay nft state from disk.
type incident struct {
	Path     string   `json:"path"`
	Counters Counters `json:"counters"`
}

func pathID(p Path) string {
	// Rebuilding exclusions or renaming an unrelated policy does not repair
	// the route. Only a different LAN, VPN, protocol, mark or table can unlock.
	raw, _ := json.Marshal([]string{p.LAN, p.LANLink, p.VPN, p.Link, p.Kind, p.Mark, p.Table})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}
func (m *manager) runtimeFile(name string) string { return filepath.Join(m.fw.dir, name) }

func (m *manager) restoreIncident() {
	raw, err := os.ReadFile(m.runtimeFile("incident"))
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var stored incident
	if err != nil || !strict(raw, &stored) || stored.Counters.Other == 0 {
		m.blocked = &incident{}
		return
	}
	if digest, err := hex.DecodeString(stored.Path); err != nil || len(digest) != sha256.Size || hex.EncodeToString(digest) != stored.Path {
		stored.Path = "" // Unknown original path: require explicit retry.
	}
	m.blocked = &stored
}
func (m *manager) recordIncident(plan *Plan, c Counters) {
	if m.blocked != nil && (plan == nil || m.blocked.Path == "" || m.blocked.Path == pathID(plan.Path)) {
		return
	}
	c.Flows = 0
	m.blocked = &incident{Counters: c}
	if plan != nil {
		m.blocked.Path = pathID(plan.Path)
	}
	data, _ := json.Marshal(m.blocked)
	path := m.runtimeFile("incident")
	// Even an interrupted write leaves a marker requiring confirmation.
	if !exists(path) {
		if f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); e == nil {
			_ = f.Close()
		}
	}
	if writePrivate(path, data) != nil {
		m.blocked.Path = ""
	}
}
func unlinkMarker(path string) bool {
	err := os.Remove(path)
	return err == nil || errors.Is(err, os.ErrNotExist)
}
func (m *manager) clearIncident() bool {
	if !unlinkMarker(m.runtimeFile("incident")) {
		return false
	}
	m.blocked = nil
	return true
}
func (m *manager) restoreStop() {
	if exists(m.runtimeFile("disabled")) {
		m.stopSaved = !m.status.Config.Enabled
		m.status.Config.Enabled = false
		m.pendingStop = true
	}
}
func (m *manager) save(next Settings) bool {
	if m.pendingStop && next.Enabled {
		return false
	}
	next.Revision++
	marker := m.runtimeFile("disabled")
	if next.Revision == 0 || saveSettings(m.file, m.boot, next) != nil {
		if !next.Enabled {
			m.status.Config.Enabled = false
			m.pendingStop = true
			m.stopSaved = false
			// A zero-length interlock needs no data blocks on the RAM disk.
			if f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600); err == nil {
				_ = f.Close()
			}
		}
		return false
	}
	m.invalid = false
	m.status.Config = next
	if m.pendingStop && !unlinkMarker(marker) {
		m.stopSaved = true
		return false
	}
	m.pendingStop, m.stopSaved = false, false
	return true
}
