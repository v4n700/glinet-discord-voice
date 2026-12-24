package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type command func(context.Context, string, ...string) (string, error)
type Client struct {
	IP  string `json:"ip"`
	MAC string `json:"mac"`
}
type Path struct {
	Engine bool
	// VPN is the checked egress device. In direct mode it is the WAN device.
	LAN, VPN, Kind, Mark, Table, Link, LANLink string
	WANIP, Gateway, GatewayMAC, Profile        string
	Policy                                     [32]byte
	Local                                      string
}
type Plan struct {
	Path
	Members []Client
}
type system struct {
	run       command
	conflict  func() bool
	supported func() bool
	routes    func(context.Context, Plan) string
}

var ifname = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)
var vpnName = regexp.MustCompile(`^wgclient[1-5]$`)
var targetName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}$`)
var vpnMark = regexp.MustCompile(`^0x[1-7]000$`)
var routeRule = regexp.MustCompile(`^6000:\s+from all fwmark (0x[1-7]000)/0xf000 lookup ([1-9][0-9]{0,8})$`)
var mainRule = regexp.MustCompile(`^6000:\s+from all fwmark 0x8000/0xf000 lookup main$`)
var upLink = regexp.MustCompile(`^([1-9][0-9]*): ([^@ :]+)(?:@[^ :]+)?: <([^>]+)>`)

func commandReason(err error, fallback string) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	return fallback
}

type interfaceStatus struct {
	Up        bool
	Dev       string `json:"l3_device"`
	Addresses []struct {
		Address string
		Mask    int
	} `json:"ipv4-address"`
}

func usableNeighbor(fields []string) bool {
	return len(fields) >= 4 && fields[1] == "lladdr" &&
		slices.Contains([]string{"REACHABLE", "DELAY", "PROBE", "STALE", "PERMANENT"}, fields[len(fields)-1])
}

func (sys system) lan(ctx context.Context, addresses string) (Path, []Client, string) {
	var info interfaceStatus
	raw, err := sys.run(ctx, "ubus", "-t", "2", "call", "network.interface.lan", "status")
	if err != nil || json.Unmarshal([]byte(raw), &info) != nil || !info.Up || !ifname.MatchString(info.Dev) {
		return Path{}, nil, commandReason(err, "lan")
	}
	prefixes := []netip.Prefix{}
	for _, a := range info.Addresses {
		ip, e := netip.ParseAddr(a.Address)
		if e != nil || !ip.Is4() || a.Mask < 1 || a.Mask > 30 {
			return Path{}, nil, "lan"
		}
		prefixes = append(prefixes, netip.PrefixFrom(ip, a.Mask))
	}
	if len(prefixes) == 0 {
		return Path{}, nil, "lan"
	}
	// Exclude the router's own addresses, including a public WAN address.
	path := Path{LAN: info.Dev}
	local := []string{}
	ours := map[string]bool{}
	connected := map[netip.Prefix]bool{}
	for _, line := range strings.Split(addresses, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		dev, _, _ := strings.Cut(f[1], "@")
		// Point-to-point links print "inet LOCAL peer REMOTE/PREFIX".
		// The peer's prefix must never be treated as our LAN.
		if len(f) > 4 && f[4] == "peer" {
			if dev == info.Dev || len(f) < 6 {
				return Path{}, nil, "lan"
			}
			ip, e := netip.ParseAddr(f[3])
			peer, pe := netip.ParsePrefix(f[5])
			if e != nil || !ip.Is4() || pe != nil || !peer.Addr().Is4() {
				return Path{}, nil, "lan"
			}
			ours[ip.String()] = true
			local = append(local, ip.String())
			continue
		}
		addr, e := netip.ParsePrefix(f[3])
		if e != nil || !addr.Addr().Is4() {
			return Path{}, nil, "lan"
		}
		value := addr.Addr().String()
		ours[value] = true
		if dev == info.Dev {
			link, found := strings.CutSuffix(f[0], ":")
			index, err := strconv.ParseUint(link, 10, 31)
			if !found || err != nil || index == 0 || path.LANLink != "" && path.LANLink != link || addr.Bits() == 0 {
				return Path{}, nil, "lan"
			}
			path.LANLink = link
			connected[addr] = true
			local = append(local, addr.Masked().String())
		} else {
			local = append(local, value)
		}
	}
	for _, p := range prefixes {
		if !connected[p] {
			return Path{}, nil, "lan"
		}
	}
	slices.Sort(local)
	path.Local = strings.Join(slices.Compact(local), " ")
	raw, err = sys.run(ctx, "ip", "-4", "neigh", "show", "dev", info.Dev)
	if err != nil {
		return Path{}, nil, commandReason(err, "lan")
	}
	var clients []Client
	seen := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if !usableNeighbor(f) {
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
				return Path{}, nil, "lan"
			}
			seen[f[0]] = true
			clients = append(clients, Client{f[0], mac})
			break
		}
	}
	slices.SortFunc(clients, func(a, b Client) int { return strings.Compare(a.IP, b.IP) })
	return path, clients, ""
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
	global := data.Values["global"]
	if global.field(".type") != "policy" || global.field("enabled") != "1" {
		return nil, "policy"
	}
	var chosen section
	hasDefault := false
	for name, r := range data.Values {
		switch r.field(".type") {
		case "policy":
			if name != "global" || r.field(".name") != "" && r.field(".name") != name {
				return nil, "policy"
			}
		case "rule_process":
			continue
		case "default":
			if r.field("enabled") == "0" {
				continue
			}
			if hasDefault || r.field("via") != "novpn" || !acceptsLAN(r) ||
				r.field("enabled") != "" && r.field("enabled") != "1" ||
				r.field("mark") != "" && r.field("mark") != "0x8000" {
				return nil, "policy"
			}
			hasDefault = true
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
			return Path{}, commandReason(err, "vpn")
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
	if err != nil || len(link) != 4 || link[2] != path.VPN || !slices.Contains(strings.Split(link[3], ","), "UP") {
		return Path{}, commandReason(err, "vpn")
	}
	path.Link = link[1]
	return path, ""
}

func (sys system) discover(ctx context.Context, cfg Settings) (plan Plan, devices []Client, why string) {
	defer func() {
		if ctx.Err() == context.DeadlineExceeded {
			why = "timeout"
		}
	}()
	if !sys.supported() {
		return Plan{}, nil, "firmware"
	}
	var path Path
	var problem string
	if cfg.Mode == "vpn" || cfg.Mode == "" {
		path, problem = sys.activeVPN(ctx)
	}
	addresses, err := sys.run(ctx, "ip", "-o", "-4", "addr", "show")
	if err != nil {
		return Plan{Path: path}, nil, commandReason(err, "lan")
	}
	if cfg.Mode == "direct" || cfg.Mode == "zapret" {
		path, problem = sys.activeWAN(ctx, addresses, cfg.Enabled)
		path.Profile = cfg.Profile
		path.Engine = cfg.Mode == "zapret"
	}
	p := Plan{Path: path}
	lan, clients, reason := sys.lan(ctx, addresses)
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
	p.LAN, p.LANLink = lan.LAN, lan.LANLink
	p.Local = strings.TrimSpace(lan.Local + " " + p.Local)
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
	if p.Kind == "direct" {
		if p.LAN == p.VPN || p.Link == p.LANLink {
			return p, clients, "wan"
		}
	} else if reason := sys.vpnPolicy(ctx, &p); reason != "" {
		return p, clients, reason
	}
	check := sys.routes
	if check == nil {
		check = sys.commandRoutes
	}
	if reason := check(ctx, p); reason != "" {
		return p, clients, reason
	}
	if sys.conflict() {
		return p, clients, "reality"
	}
	return p, clients, ""
}

func (sys system) vpnPolicy(ctx context.Context, p *Plan) string {
	raw, err := sys.run(ctx, "ubus", "-t", "2", "call", "uci", "get", `{"config":"route_policy"}`)
	if err != nil {
		return commandReason(err, "policy")
	}
	r, reason := policy(raw)
	if reason != "" {
		return reason
	}
	p.Policy = sha256.Sum256([]byte(raw))
	if p.VPN != r.field("via") || p.VPN == p.LAN || p.Link == p.LANLink {
		return "mismatch"
	}
	p.Mark = r.field("mark")
	raw, err = sys.run(ctx, "ip", "-4", "rule", "show")
	if err != nil {
		return commandReason(err, "route")
	}
	hasMain := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "6000:") {
			continue
		}
		if !hasMain && mainRule.MatchString(line) {
			hasMain = true
			continue
		}
		pair := routeRule.FindStringSubmatch(line)
		if len(pair) == 0 || pair[1] != p.Mark || p.Table != "" {
			return "multiple"
		}
		p.Table = pair[2]
	}
	if p.Table == "" {
		return "route"
	}
	raw, err = sys.run(ctx, "ip", "-4", "route", "show", "table", p.Table)
	if err != nil {
		return commandReason(err, "route")
	}
	defaults := 0
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "default" {
			if len(f) < 3 || f[1] != "dev" || f[2] != p.VPN {
				return "route"
			}
			defaults++
		}
	}
	if defaults != 1 {
		return "route"
	}
	return ""
}

func (sys system) commandRoutes(ctx context.Context, p Plan) string {
	for _, c := range p.Members {
		route, e := sys.run(ctx, "ip", "-4", "route", "get", c.IP)
		f := strings.Fields(route)
		if e != nil || len(f) < 3 || f[0] != c.IP || f[1] != "dev" || f[2] != p.LAN {
			return commandReason(e, "route")
		}
		route, e = sys.run(ctx, "ip", "-4", "route", "get", routeProbe, "from", c.IP, "iif", p.LAN, "mark", p.Mark)
		f = strings.Fields(strings.Split(route, "\n")[0])
		i := slices.Index(f, "dev")
		if e != nil || i < 0 || i+1 >= len(f) || f[i+1] != p.VPN {
			return commandReason(e, "route")
		}
		via := slices.Index(f, "via")
		if p.Kind == "direct" {
			if via < 0 || via+1 >= len(f) || f[via+1] != p.Gateway {
				return "route"
			}
			if j := slices.Index(f, "table"); j >= 0 && (j+1 >= len(f) || f[j+1] != "main" && f[j+1] != p.Table) {
				return "route"
			}
		} else if via >= 0 {
			return "route"
		}
	}
	return ""
}
