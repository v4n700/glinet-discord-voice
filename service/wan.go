package main

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

func wanUnicast(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && ip.As4()[0] != 0 && ip.As4()[0] < 240
}

func wanHost(ip netip.Addr, subnet netip.Prefix) bool {
	// /31 has two usable endpoints. A /32 may have a separate on-link route
	// to a gateway outside the interface prefix.
	return wanUnicast(ip) && (!subnet.Contains(ip) || subnet.Bits() >= 31 ||
		ip != subnet.Masked().Addr() && subnet.Contains(ip.Next()))
}

// Check netifd against the same kernel address snapshot used for LAN
// exclusions. Do not select a source among multiple WAN addresses.
func wanAddress(info interfaceStatus, index, addresses string) netip.Prefix {
	if len(info.Addresses) != 1 {
		return netip.Prefix{}
	}
	a := info.Addresses[0]
	ip, err := netip.ParseAddr(a.Address)
	if err != nil || a.Mask < 1 || a.Mask > 32 {
		return netip.Prefix{}
	}
	want := netip.PrefixFrom(ip, a.Mask)
	if !wanHost(ip, want) {
		return netip.Prefix{}
	}
	found := false
	for _, line := range strings.Split(addresses, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[2] != "inet" {
			continue
		}
		dev, _, _ := strings.Cut(f[1], "@")
		if dev != info.Dev {
			continue
		}
		if found || f[0] != index+":" || f[3] != want.String() || slices.Contains(f, "peer") {
			return netip.Prefix{}
		}
		found = true
	}
	if !found {
		return netip.Prefix{}
	}
	return want
}

// Only a single, ordinary Ethernet next hop in the existing main table.
// The per-client lookups below still have to select this gateway themselves.
func wanGateway(routes, dev string, prefix netip.Prefix) netip.Addr {
	var gateway netip.Addr
	for _, line := range strings.Split(routes, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "nexthop" || len(f) > 1 && f[1] == "default" {
			return netip.Addr{}
		}
		if f[0] != "default" {
			continue
		}
		if gateway.IsValid() || len(f) < 5 || f[1] != "via" || f[3] != "dev" || f[4] != dev {
			return netip.Addr{}
		}
		addr, err := netip.ParseAddr(f[2])
		if err != nil || !wanHost(addr, prefix) || addr == prefix.Addr() {
			return netip.Addr{}
		}
		for i := 5; i < len(f); i++ {
			switch f[i] {
			case "linkdown", "dead", "nexthop", "via", "dev", "nhid":
				return netip.Addr{}
			case "src":
				if i+1 >= len(f) || f[i+1] != prefix.Addr().String() {
					return netip.Addr{}
				}
			}
		}
		gateway = addr
	}
	return gateway
}

func gatewayMAC(neighbors, gateway, ownMAC string) string {
	var mac string
	for _, line := range strings.Split(neighbors, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != gateway {
			continue
		}
		if mac != "" || !usableNeighbor(f) || slices.Contains(f[3:], "lladdr") {
			return ""
		}
		mac = strings.ToLower(f[2])
		if !validMAC(mac) || mac == ownMAC {
			return ""
		}
	}
	return mac
}

func (sys system) activeWAN(ctx context.Context, addresses string, enabled bool) (Path, string) {
	var info interfaceStatus
	raw, err := sys.run(ctx, "ubus", "-t", "2", "call", "network.interface.wan", "status")
	if err != nil || json.Unmarshal([]byte(raw), &info) != nil || !info.Up || !ifname.MatchString(info.Dev) {
		return Path{}, commandReason(err, "wan")
	}
	raw, err = sys.run(ctx, "ip", "-o", "link", "show", "dev", info.Dev)
	link := upLink.FindStringSubmatch(raw)
	if err != nil || len(link) != 4 || link[2] != info.Dev {
		return Path{}, commandReason(err, "wan")
	}
	flags := strings.Split(link[3], ",")
	fields := strings.Fields(raw)
	i := slices.Index(fields, "link/ether")
	if _, err := strconv.ParseUint(link[1], 10, 31); err != nil || !slices.Contains(flags, "UP") ||
		!slices.Contains(flags, "LOWER_UP") || i < 0 || i+1 >= len(fields) {
		return Path{}, "wan"
	}
	ownMAC := strings.ToLower(fields[i+1])
	p := Path{Kind: "direct", VPN: info.Dev, Link: link[1], Table: "254", Mark: "0"}
	prefix := wanAddress(info, p.Link, addresses)
	if !prefix.IsValid() || !validMAC(ownMAC) {
		return Path{}, "wan"
	}
	p.WANIP = prefix.Addr().String()
	// On-link traffic must never be sent to the default gateway.
	p.Local = prefix.Masked().String()
	if !enabled {
		return p, ""
	}
	raw, err = sys.run(ctx, "ip", "-4", "route", "show", "table", "main")
	if err != nil {
		return p, commandReason(err, "wan")
	}
	gateway := wanGateway(raw, p.VPN, prefix)
	if !gateway.IsValid() {
		return p, "wan"
	}
	p.Gateway = gateway.String()
	if !prefix.Contains(gateway) {
		p.Local += " " + p.Gateway
	}
	// A more specific route on the same Ethernet device can have a
	// different next hop. Do not send samples to the default gateway for it.
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		i := slices.Index(f, "dev")
		if i < 1 || i+1 >= len(f) || f[i+1] != p.VPN || f[0] == "default" || f[0] == prefix.Masked().String() {
			continue
		}
		if addr, err := netip.ParseAddr(f[0]); err == nil && addr.Is4() {
			p.Local += " " + addr.String()
		} else if subnet, err := netip.ParsePrefix(f[0]); err == nil && subnet.Addr().Is4() && subnet.Bits() > 0 {
			p.Local += " " + subnet.Masked().String()
		} else {
			return p, "wan"
		}
	}
	// Read only. An unresolved gateway can wait for normal router traffic.
	raw, err = sys.run(ctx, "ip", "-4", "neigh", "show", "dev", p.VPN)
	if err != nil {
		return p, commandReason(err, "wan")
	}
	p.GatewayMAC = gatewayMAC(raw, p.Gateway, ownMAC)
	if p.GatewayMAC == "" {
		return p, "wan"
	}
	return p, ""
}
