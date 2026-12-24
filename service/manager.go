package main

import (
	"context"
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
	sys                    system
	fw                     firewall
	file, boot             string
	status                 Status
	blocked                *incident
	pendingStop, stopSaved bool
	invalid, dirty         bool
}

func (m *manager) stop(why string) {
	m.status.Count = 0
	if (why == "path" || why == "incident") && m.blocked != nil {
		m.status.Counters = m.blocked.Counters
	} else {
		m.status.Counters = Counters{}
	}
	// Keep the incident's packet counters, never report withdrawn flows as live.
	m.status.Counters.Flows = 0
	m.status.State = "waiting"
	switch why {
	case "off":
		m.status.State = "off"
	case "route", "vpn", "wan", "clients", "lan", "policy", "multiple", "reality", "prototype", "mismatch":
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
	if m.pendingStop {
		// Keep the warning visible to every tab until durable storage recovers.
		if m.stopSaved {
			if !unlinkMarker(m.runtimeFile("disabled")) {
				m.stop("storage")
				return
			}
			m.pendingStop, m.stopSaved = false, false
		} else if !m.save(m.status.Config) {
			m.stop("storage")
			return
		}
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
	if m.blocked != nil {
		if m.blocked.Path == "" {
			m.stop("incident")
			return
		}
		if m.blocked.Path == pathID(p.Path) {
			m.stop("path")
			return
		}
	}
	if m.dirty {
		m.stop("cleanup")
		if m.dirty || m.blocked != nil {
			return
		}
	}
	// New neighbors can wait one tick. Never admit a pair which was not
	// verified twice. Re-plan once if a previously checked pair disappeared.
	var replacement Plan
	verify := func() string {
		again, clients, problem := m.sys.discover(ctx, cfg)
		m.status.Clients = clients
		m.status.Interface, m.status.Protocol = again.VPN, again.Kind
		if problem != "" {
			return problem
		}
		if again.Path != p.Path {
			return "route"
		}
		current := make(map[Client]bool, len(again.Members))
		for _, c := range again.Members {
			current[c] = true
		}
		for _, c := range p.Members {
			if !current[c] {
				replacement = again
				return "members"
			}
		}
		// Defer clearing an old incident until the new path has actually
		// passed both checks. Cleanup can also detect a late wrong exit.
		if m.blocked != nil {
			if m.blocked.Path == "" {
				return "incident"
			}
			if m.blocked.Path == pathID(p.Path) {
				return "path"
			}
			if !m.clearIncident() {
				return "incident"
			}
		}
		return ""
	}
	stats, why := m.fw.sync(ctx, p, now, verify)
	if why == "members" {
		p = replacement
		stats, why = m.fw.sync(ctx, p, now, verify)
		if why == "members" {
			why = "route"
		}
	}
	if why != "" {
		m.dirty = true
		if why == "path" {
			m.recordIncident(&p, stats)
			if m.blocked.Path == "" {
				why = "incident"
			}
		} else if ctx.Err() == context.DeadlineExceeded {
			why = "timeout"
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
	case "apply", "retry":
		if next.Revision != m.status.Config.Revision {
			return Status{Error: "conflict"}
		}
		if !m.sys.supported() {
			return Status{Error: "firmware"}
		}
		if action == "retry" {
			if !m.status.Config.Enabled || m.blocked == nil || (m.status.Reason != "path" && m.status.Reason != "incident") {
				return Status{Error: "conflict"}
			}
			if !m.clearIncident() {
				return Status{Error: "storage"}
			}
			m.tick(ctx, time.Now())
			return m.status
		}
		switchMode := next.Mode != m.status.Config.Mode
		if !m.save(next) {
			if !next.Enabled {
				m.stop("storage")
			}
			return Status{Error: "storage"}
		}
		if switchMode {
			// Remove the previous path before probing a different mode.
			m.stop("off")
			m.status.Interface, m.status.Protocol = "", ""
			if m.dirty {
				return m.status
			}
		}
		if !next.Enabled && !switchMode {
			m.stop("off")
		} else {
			m.tick(ctx, time.Now())
		}
		return m.status
	default:
		return Status{Error: "invalid"}
	}
}
