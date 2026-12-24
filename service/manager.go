package main

import (
	"context"
	"slices"
	"time"
)

type Status struct {
	Config    Settings `json:"config"`
	State     string   `json:"state"`
	Reason    string   `json:"reason"`
	Interface string   `json:"iface"`
	Protocol  string   `json:"protocol"`
	Clients   []Client `json:"clients"`
	Count     int      `json:"count"`
	Counters  Counters `json:"counters"`
	Error     string   `json:"error,omitempty"`
}
type manager struct {
	sys            system
	fw             firewall
	file, boot     string
	status         Status
	blocked        *Path
	invalid, dirty bool
}

func (m *manager) stop(why string) {
	m.status.Count = 0
	if why != "path" {
		m.status.Counters = Counters{}
	}
	// Keep the incident's packet counters, never report withdrawn flows as live.
	m.status.Counters.Flows = 0
	m.status.State = "waiting"
	switch why {
	case "off":
		m.status.State = "off"
	case "route", "vpn", "clients", "lan", "policy", "multiple", "reality", "prototype", "mismatch":
	default:
		m.status.State = "error"
	}
	if m.dirty || m.fw.previous != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		cleanup := m.fw.remove(ctx)
		m.dirty = cleanup != ""
		if m.dirty {
			m.status.State = "error"
			if cleanup == "foreign" {
				why = "foreign"
			} else {
				why = "cleanup"
			}
		}
	}
	m.status.Reason = why
}
func (m *manager) tick(parent context.Context, now time.Time) {
	if m.invalid {
		m.status.Interface, m.status.Protocol = "", ""
		m.stop("storage")
		return
	}
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	cfg := m.status.Config
	p, clients, why := m.sys.discover(ctx, cfg)
	m.status.Interface, m.status.Protocol = p.VPN, p.Kind
	m.status.Clients = clients
	if !cfg.Enabled {
		m.stop("off")
		return
	}
	if why != "" {
		m.stop(why)
		return
	}
	if m.blocked != nil && *m.blocked == p.Path {
		m.stop("path")
		return
	}
	m.blocked = nil
	if m.dirty {
		m.stop("cleanup")
		if m.dirty {
			return
		}
	}
	// Check again between --check and commit, including the peer, route and MACs.
	verify := func() string {
		again, _, problem := m.sys.discover(ctx, cfg)
		m.status.Interface, m.status.Protocol = again.VPN, again.Kind
		if problem != "" {
			return problem
		}
		if again.Path != p.Path || !slices.Equal(again.Members, p.Members) {
			return "route"
		}
		return ""
	}
	stats, why := m.fw.sync(ctx, p, now, verify)
	if why != "" {
		m.dirty = true
		if why == "path" {
			m.blocked = &p.Path
			m.status.Counters = stats
		}
		m.stop(why)
		return
	}
	m.status.State = "active"
	m.status.Reason = ""
	m.status.Count = len(p.Members)
	m.status.Counters = stats
}
func (m *manager) request(ctx context.Context, data []byte) Status {
	action, next := decodeRequest(data)
	switch action {
	case "get_status":
		return m.status
	case "apply":
		if next.Revision != m.status.Config.Revision {
			return Status{Error: "conflict"}
		}
		if !m.sys.supported() {
			return Status{Error: "firmware"}
		}
		next.Revision++
		if next.Revision == 0 || saveSettings(m.file, m.boot, next) != nil {
			if !next.Enabled {
				m.status.Config.Enabled = false
				m.stop("storage")
			}
			return Status{Error: "storage"}
		}
		m.status.Config = next
		m.invalid = false
		m.blocked = nil
		if !next.Enabled {
			m.stop("off")
		} else {
			m.tick(ctx, time.Now())
		}
		return m.status
	default:
		return Status{Error: "invalid"}
	}
}
