package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

type command func(context.Context, string, ...string) (string, error)
type Client struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}
type Path struct {
	LAN, VPN, Kind, Mark, Table, Link string
	Policy                            [32]byte
	Local                             string
}
type Plan struct {
	Path
	Members []Client
}
type system struct {
	run       command
	conflict  func() bool
	supported func() bool
}

var ifname = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)
var vpnName = regexp.MustCompile(`^wgclient[1-5]$`)
var targetName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}$`)
var vpnMark = regexp.MustCompile(`^0x[1-7]000$`)
var routeRule = regexp.MustCompile(`^6000:\s+from all fwmark (0x[1-7]000)/0xf000 lookup ([1-9][0-9]{0,8})$`)
var upLink = regexp.MustCompile(`^([1-9][0-9]*): [^ ]+ <([^>]+)>`)

func (sys system) lan(ctx context.Context) (string, []Client, string, string) {
	var info struct {
		Up        bool
		Dev       string `json:"l3_device"`
		Addresses []struct {
			Address string
			Mask    int
		} `json:"ipv4-address"`
	}
	raw, err := sys.run(ctx, "ubus", "-t", "2", "call", "network.interface.lan", "status")
	if err != nil || json.Unmarshal([]byte(raw), &info) != nil || !info.Up || !ifname.MatchString(info.Dev) {
		return "", nil, "", "lan"
	}
	prefixes := []netip.Prefix{}
	for _, a := range info.Addresses {
		ip, e := netip.ParseAddr(a.Address)
		if e != nil || !ip.Is4() || a.Mask < 1 || a.Mask > 30 {
			return "", nil, "", "lan"
		}
		prefixes = append(prefixes, netip.PrefixFrom(ip, a.Mask))
	}
	if len(prefixes) == 0 {
		return "", nil, "", "lan"
	}
	// Exclude the router's own addresses, including a public WAN address.
	local := []string{}
	ours := map[string]bool{}
	raw, err = sys.run(ctx, "ip", "-o", "-4", "addr", "show")
	if err != nil {
		return "", nil, "", "lan"
	}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		addr, e := netip.ParsePrefix(f[3])
		if e != nil || !addr.Addr().Is4() {
			return "", nil, "", "lan"
		}
		value := addr.Addr().String()
		if !ours[value] {
			// Include connected LAN prefixes even if a LAN uses public space.
			if f[1] == info.Dev && addr.Bits() > 0 {
				local = append(local, addr.Masked().String())
			} else {
				local = append(local, value)
			}
			ours[value] = true
		}
	}
	for _, p := range prefixes {
		if !ours[p.Addr().String()] {
			return "", nil, "", "lan"
		}
	}
	slices.Sort(local)
	raw, err = sys.run(ctx, "ip", "-4", "neigh", "show", "dev", info.Dev)
	if err != nil {
		return "", nil, "", "lan"
	}
	var clients []Client
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[1] != "lladdr" || !slices.Contains([]string{"REACHABLE", "DELAY", "PROBE", "STALE", "PERMANENT"}, f[len(f)-1]) {
			continue
		}
		ip, e := netip.ParseAddr(f[0])
		mac := strings.ToLower(f[2])
		if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ours[f[0]] || !validMAC(mac) {
			continue
		}
		for _, p := range prefixes {
			if !p.Contains(ip) || ip == p.Masked().Addr() || !p.Contains(ip.Next()) {
				continue
			}
			if seen[f[0]] {
				return "", nil, "", "lan"
			}
			seen[f[0]] = true
			clients = append(clients, Client{f[0], mac})
			break
		}
	}
	slices.SortFunc(clients, func(a, b Client) int { return strings.Compare(a.IP, b.IP) })
	return info.Dev, clients, strings.Join(local, " "), ""
}

type section map[string]any

func (r section) field(key string) string {
	if _, ok := r[key]; !ok {
		return ""
	}
	if s, ok := r[key].(string); ok {
		return s
	}
	return "?"
}
func acceptsLAN(r section) bool {
	for key := range r {
		if strings.HasPrefix(key, "from_") && key != "from_type" {
			return false
		}
	}
	switch r.field("from_type") {
	case "", "device":
		return r.field("from") == ""
	case "interface":
		if s, ok := r["from"].(string); ok {
			return s == "lan"
		}
		list, ok := r["from"].([]any)
		return ok && len(list) == 1 && list[0] == "lan"
	}
	return false
}
func policy(raw string) (section, string) {
	var data struct{ Values map[string]section }
	if json.Unmarshal([]byte(raw), &data) != nil {
		return nil, "policy"
	}
	var chosen section
	for _, r := range data.Values {
		switch r.field(".type") {
		case "policy", "rule_process":
			continue
		case "default":
			if r.field("enabled") != "0" && r.field("via") != "novpn" {
				return nil, "policy"
			}
			continue
		case "rule":
			if r.field("enabled") == "0" {
				continue
			}
			if chosen != nil || r.field("enabled") != "1" || r.field("to_type") != "ipset" || !targetName.MatchString(r.field("to")) || !acceptsLAN(r) {
				return nil, "policy"
			}
			if (r.field("via_type") != "" && r.field("via_type") != "wireguard") || !vpnName.MatchString(r.field("via")) || !vpnMark.MatchString(r.field("mark")) {
				return nil, "policy"
			}
			chosen = r
		default:
			return nil, "policy"
		}
	}
	if chosen == nil {
		return nil, "policy"
	}
	return chosen, ""
}

// Link status is observable even when voice routing is off. Never infer the
// protocol from the interface name: both drivers use wgclientN on this router.
func (sys system) activeVPN(ctx context.Context) (Path, string) {
	var path Path
	for _, kind := range []string{"awg", "wg"} {
		names, err := sys.run(ctx, kind, "show", "interfaces")
		if err != nil {
			return Path{}, "vpn"
		}
		for _, name := range strings.Fields(names) {
			if path.VPN != "" {
				return Path{}, "multiple"
			}
			path.VPN, path.Kind = name, kind
		}
	}
	if !vpnName.MatchString(path.VPN) {
		return Path{}, "vpn"
	}
	raw, err := sys.run(ctx, "ip", "-o", "link", "show", "dev", path.VPN)
	link := upLink.FindStringSubmatch(raw)
	if err != nil || len(link) != 3 || !slices.Contains(strings.Split(link[2], ","), "UP") {
		return Path{}, "vpn"
	}
	path.Link = link[1]
	return path, ""
}

func (sys system) discover(ctx context.Context, cfg Settings) (Plan, []Client, string) {
	if !sys.supported() {
		return Plan{}, nil, "firmware"
	}
	path, problem := sys.activeVPN(ctx)
	p := Plan{Path: path}
	lan, clients, local, reason := sys.lan(ctx)
	if reason != "" {
		return p, nil, reason
	}
	if !cfg.Enabled {
		return p, clients, "off"
	}
	if sys.conflict() {
		return p, clients, "reality"
	}
	if problem != "" {
		return p, clients, problem
	}
	p.LAN, p.Local = lan, local
	for _, c := range clients {
		if cfg.AllLAN || slices.Contains(cfg.Devices, c.MAC) {
			p.Members = append(p.Members, c)
		}
	}
	if len(p.Members) == 0 {
		return p, clients, "clients"
	}
	if len(p.Members) > maxClients {
		return p, clients, "limit"
	}
	raw, err := sys.run(ctx, "ubus", "-t", "2", "call", "uci", "get", `{"config":"route_policy"}`)
	if err != nil {
		return p, clients, "policy"
	}
	r, reason := policy(raw)
	if reason != "" {
		return p, clients, reason
	}
	p.Policy = sha256.Sum256([]byte(raw))
	if p.VPN != r.field("via") || p.VPN == lan {
		return p, clients, "mismatch"
	}
	p.Mark = r.field("mark")
	raw, err = sys.run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return p, clients, "route"
	}
	for _, line := range strings.Split(raw, "\n") {
		pair := routeRule.FindStringSubmatch(strings.TrimSpace(line))
		if len(pair) == 0 {
			continue
		}
		if pair[1] != p.Mark || p.Table != "" {
			return p, clients, "multiple"
		}
		p.Table = pair[2]
	}
	if p.Table == "" {
		return p, clients, "route"
	}
	raw, err = sys.run(ctx, "ip", "-4", "route", "show", "table", p.Table)
	if err != nil {
		return p, clients, "route"
	}
	defaults := 0
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "default" {
			if len(f) < 3 || f[1] != "dev" || f[2] != p.VPN {
				return p, clients, "route"
			}
			defaults++
		}
	}
	if defaults != 1 {
		return p, clients, "route"
	}
	for _, c := range p.Members {
		route, e := sys.run(ctx, "ip", "-4", "route", "get", c.IP)
		f := strings.Fields(route)
		if e != nil || len(f) < 3 || f[0] != c.IP || f[1] != "dev" || f[2] != p.LAN {
			return p, clients, "route"
		}
		route, e = sys.run(ctx, "ip", "-4", "route", "get", "203.0.113.17", "from", c.IP, "iif", p.LAN, "mark", p.Mark)
		f = strings.Fields(strings.Split(route, "\n")[0])
		i := slices.Index(f, "dev")
		if e != nil || i < 0 || i+1 >= len(f) || f[i+1] != p.VPN {
			return p, clients, "route"
		}
	}
	if sys.conflict() {
		return p, clients, "reality"
	}
	return p, clients, ""
}
