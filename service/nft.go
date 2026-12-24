package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	table     = "ip gl_discord_voice"
	key       = "ip saddr . ip daddr . udp sport . udp dport"
	back      = "ip daddr . ip saddr . udp dport . udp sport"
	ports     = "{ 19294-19344, 50000-50100 }"
	special   = "{ 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, 198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 }"
	signature = "udp length 82 @th,64,32 0x00010046 @th,128,128 0 @th,256,128 0 @th,384,128 0 @th,512,128 0"
	interval  = 5 * time.Second
	lease     = 35 * time.Second
)

type Counters struct {
	Candidates  uint64 `json:"candidates"`
	Discoveries uint64 `json:"discoveries"`
	Marked      uint64 `json:"marked"`
	Sent        uint64 `json:"sent"`
	Answers     uint64 `json:"answers"`
	Other       uint64 `json:"other"`
	Flows       int    `json:"flows"`
}
type batch struct{ strings.Builder }

func (b *batch) line(s string, args ...any) {
	b.WriteString(fmt.Sprintf(strings.ReplaceAll(s, "$T", table), args...))
	b.WriteByte('\n')
}
func (b *batch) guard(owner string) {
	// If ownership changed since inspection, abort the whole transaction.
	b.line("delete chain $T %s", owner)
}
func (b *batch) bind(old, current []Client) {
	if len(old) > 0 {
		ips := make([]string, len(old))
		for i, c := range old {
			ips[i] = c.IP
		}
		b.line("delete element $T active { %s }", strings.Join(ips, ", "))
	}
	if len(current) > 0 {
		ips := make([]string, len(current))
		for i, c := range current {
			ips[i] = c.IP + " timeout 35s"
		}
		b.line("add element $T active { %s }", strings.Join(ips, ", "))
	}
	if !slices.Equal(old, current) {
		if len(old) > 0 {
			b.line("flush set $T bindings")
		}
		if len(current) > 0 {
			pairs := make([]string, len(current))
			for i, c := range current {
				pairs[i] = c.IP + " . " + c.MAC
			}
			b.line("add element $T bindings { %s }", strings.Join(pairs, ", "))
		}
	}
}
func rules(p Plan, owner string) string {
	var b batch
	b.line("create table $T")
	b.line("add chain $T %s", owner)
	b.line("add set $T active { type ipv4_addr; flags timeout; }")
	b.line("add set $T bindings { type ipv4_addr . ether_addr; }")
	b.line("add set $T flows { type ipv4_addr . ipv4_addr . inet_service . inet_service; flags dynamic,timeout; timeout 2m; size 512; }")
	b.line("add chain $T before_route { type filter hook prerouting priority -145; policy accept; }")
	b.line("add chain $T classify")
	b.line("add chain $T relinquish")
	b.line("add chain $T via_vpn")
	b.line("add chain $T count_path { type filter hook forward priority 5; policy accept; }")
	b.line("add chain $T count_sent")
	b.bind(nil, p.Members)
	b.line("add rule $T before_route iifname %q ip protocol udp udp dport %s ip saddr @active ip saddr . ether saddr @bindings counter jump classify", p.LAN, ports)
	b.line("add rule $T classify ip daddr %s return", special)
	for _, local := range strings.Fields(p.Local) {
		b.line("add rule $T classify ip daddr %s return", local)
	}
	// Relinquish this tuple only. A foreign mark already present on input
	// takes precedence. Later packets need a fresh Discovery to rejoin.
	b.line("add rule $T classify meta mark & 0x0000f000 != 0 meta mark & 0x0000f000 != 0x8000 meta mark & 0x0000f000 != %s goto relinquish", p.Mark)
	b.line("add rule $T relinquish ip protocol udp %s @flows delete @flows { %s }", key, key)
	b.line("add rule $T classify ip protocol udp %s @flows goto via_vpn", key)
	b.line("add rule $T classify ip protocol udp %s counter goto via_vpn", signature)
	b.line("add rule $T via_vpn ip protocol udp update @flows { %s timeout 2m }", key)
	// Never steer just the first packet if the set is full.
	b.line("add rule $T via_vpn ip protocol udp %s @flows counter meta mark set meta mark & 0xffff0fff | %s", key, p.Mark)
	// Recheck the pair. Do not rely on the current mark here: a later hook
	// can overwrite it after classification and send a marked packet astray.
	b.line("add rule $T count_path iifname %q ip protocol udp udp dport %s ip saddr @active ip saddr . ether saddr @bindings %s @flows jump count_sent", p.LAN, ports, key)
	b.line("add rule $T count_sent oifname %q counter", p.VPN)
	b.line("add rule $T count_sent oifname != %q counter", p.VPN)
	b.line("add rule $T count_path iifname %q ip daddr @active ip protocol udp udp sport %s %s @flows counter", p.VPN, ports, back)
	return b.String()
}

var (
	tag       = regexp.MustCompile(`^owner_[a-f0-9]{32}$`)
	packets   = regexp.MustCompile(`\bcounter packets ([0-9]+) bytes [0-9]+`)
	tuple     = regexp.MustCompile(`\b((?:[0-9]{1,3}\.){3}[0-9]{1,3})\s+\.\s+((?:[0-9]{1,3}\.){3}[0-9]{1,3})\s+\.\s+([0-9]+)\s+\.\s+([0-9]+)\b`)
	prototype = regexp.MustCompile(`(?m)^table ip dcv_[0-9]+_[0-9]+\s*$`)
)

func parseStats(list string) (Counters, [][]string, bool) {
	var c Counters
	chain := ""
	seen := map[string]bool{}
	for _, line := range strings.Split(list, "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "chain" {
			chain = f[1]
		}
		m := packets.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n, e := strconv.ParseUint(m[1], 10, 64)
		if e != nil {
			return c, nil, false
		}
		k := chain
		switch chain {
		case "before_route":
			c.Candidates = n
		case "classify":
			c.Discoveries = n
		case "via_vpn":
			c.Marked = n
		case "count_path":
			c.Answers = n
		case "count_sent":
			if strings.Contains(line, "!=") {
				c.Other = n
				k = "other"
			} else {
				c.Sent = n
			}
		default:
			return c, nil, false
		}
		if seen[k] {
			return c, nil, false
		}
		seen[k] = true
	}
	flows := tuple.FindAllStringSubmatch(list, -1)
	c.Flows = len(flows)
	return c, flows, len(seen) == 6 && strings.Contains(list, "set flows {") && strings.Contains(list, "set active {")
}

type firewall struct {
	run          command
	dir, owner   string
	previous     *Plan
	renewed      time.Time
	beforeRemove func(*Plan, Counters)
}

func (fw *firewall) inspect(ctx context.Context) (string, string, bool) {
	names, err := fw.run(ctx, "nft", "list", "tables")
	if err != nil {
		return "", "nft", false
	}
	legacy := prototype.MatchString(names)
	found := false
	for _, s := range strings.Split(names, "\n") {
		if strings.TrimSpace(s) == "table "+table {
			found = true
		}
	}
	if !found {
		return "", "", legacy
	}
	raw, err := fw.run(ctx, "nft", "-n", "list", "table", "ip", "gl_discord_voice")
	if err != nil {
		return "", "nft", legacy
	}
	if !tag.MatchString(fw.owner) || !strings.Contains(raw, "chain "+fw.owner+" {") {
		return "", "foreign", legacy
	}
	return raw, "", legacy
}
func (fw *firewall) apply(ctx context.Context, input string, verify func() string) string {
	file, err := os.CreateTemp(fw.dir, "batch-")
	if err != nil {
		return "storage"
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(input)
	if file.Close() != nil || err != nil {
		return "storage"
	}
	if _, err = fw.run(ctx, "nft", "-c", "-f", file.Name()); err != nil {
		return "check"
	}
	if verify != nil {
		if why := verify(); why != "" {
			return why
		}
	}
	if _, err = fw.run(ctx, "nft", "-f", file.Name()); err != nil {
		return "nft"
	}
	return ""
}
func (fw *firewall) remove(ctx context.Context) string {
	last := fw.previous
	fw.previous = nil
	raw, why, _ := fw.inspect(ctx)
	if why != "" || raw == "" {
		return why
	}
	// A crash or a failed discovery may lead straight to cleanup, without sync.
	if fw.beforeRemove != nil {
		if c, _, ok := parseStats(raw); ok && c.Other != 0 {
			fw.beforeRemove(last, c)
		}
	}
	var b batch
	b.guard(fw.owner)
	b.line("delete table $T")
	if why = fw.apply(ctx, b.String(), nil); why != "" {
		return why
	}
	raw, why, _ = fw.inspect(ctx)
	if why != "" || raw != "" {
		return "cleanup"
	}
	return ""
}
func (fw *firewall) renew(ctx context.Context, old, next []Client, verify func() string) string {
	var b batch
	b.guard(fw.owner)
	b.line("add chain $T %s", fw.owner)
	b.bind(old, next)
	return fw.apply(ctx, b.String(), verify)
}

// Withdraw departed MAC/IP pairs before reading their last tuples. Keep other
// calls intact, even when a DHCP address is immediately reused by a new MAC.
func (fw *firewall) rebind(ctx context.Context, old, next []Client, verify func() string) (Counters, string) {
	var keep []Client
	current := make(map[Client]bool, len(next))
	for _, c := range next {
		current[c] = true
	}
	removed := map[string]bool{}
	for _, c := range old {
		if current[c] {
			keep = append(keep, c)
		} else {
			removed[c.IP] = true
		}
	}
	if len(removed) == 0 {
		return Counters{}, fw.renew(ctx, old, next, verify)
	}
	if why := fw.renew(ctx, old, keep, verify); why != "" {
		return Counters{}, why
	}
	raw, why, _ := fw.inspect(ctx)
	if why != "" {
		return Counters{}, why
	}
	stats, flows, ok := parseStats(raw)
	if !ok {
		return Counters{}, "counters"
	}
	if stats.Other != 0 {
		return stats, "path"
	}
	var b batch
	b.guard(fw.owner)
	b.line("add chain $T %s", fw.owner)
	for _, t := range flows {
		if removed[t[1]] {
			b.line("delete element $T flows { %s }", strings.Join(t[1:], " . "))
		}
	}
	b.bind(keep, next)
	why = fw.apply(ctx, b.String(), verify)
	// We have already revoked the old pairs. Do not retry against a stale
	// snapshot or grant a recycled address before the tuple purge commits.
	if why == "members" {
		why = "route"
	}
	return Counters{}, why
}
func (fw *firewall) sync(ctx context.Context, p Plan, now time.Time, verify func() string) (Counters, string) {
	var c Counters
	raw, why, legacy := fw.inspect(ctx)
	if why != "" {
		return c, why
	}
	if legacy {
		return c, "prototype"
	}
	if raw != "" {
		current, _, ok := parseStats(raw)
		if !ok {
			return c, "counters"
		}
		if current.Other != 0 && (fw.previous == nil || fw.previous.Path == p.Path) {
			return current, "path"
		}
		if fw.previous == nil || fw.previous.Path != p.Path || now.Sub(fw.renewed) >= lease-interval {
			if why = fw.remove(ctx); why != "" {
				return c, why
			}
			raw = ""
		}
	}
	if raw == "" {
		why = fw.apply(ctx, rules(p, fw.owner), verify)
	} else {
		c, why = fw.rebind(ctx, fw.previous.Members, p.Members, verify)
	}
	if why != "" {
		return c, why
	}
	fw.previous = &p
	fw.renewed = now
	raw, why, _ = fw.inspect(ctx)
	if why != "" {
		return c, why
	}
	c, _, ok := parseStats(raw)
	if !ok {
		return c, "counters"
	}
	if c.Other != 0 {
		return c, "path"
	}
	return c, ""
}
func (fw *firewall) recoverFiles() error {
	return recoverTemps(fw.dir, true)
}

var temporary = regexp.MustCompile(`^(\.write-|batch-)[0-9]{1,10}$`)

func recoverTemps(dir string, batches bool) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !temporary.MatchString(name) || !batches && !strings.HasPrefix(name, ".write-") || !entry.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}
