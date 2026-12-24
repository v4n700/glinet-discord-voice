package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Reviewed Discord-only subset of the Flowseal 2.0.0 profiles. Settings
// select a name, never a command, a host list or user-provided Lua.
//
//go:embed engine.json
var engineData []byte

type enginePlan map[string][]string

var engineCatalog = func() map[string]enginePlan {
	var catalog map[string]enginePlan
	if !strict(engineData, &catalog) || len(catalog["GENERAL"]) == 0 {
		panic("invalid engine catalog")
	}
	return catalog
}()

func engineProfile(name string) bool {
	_, ok := engineCatalog[name]
	return name == "auto" || ok
}

// Read the manifest's order. Equivalent action lists are grouped only
// within one stage. EXP is retained as a manual Discord-only adaptation.
var automatic = func() map[string][]string {
	out := map[string][]string{}
	dec := json.NewDecoder(bytes.NewReader(engineData))
	_, _ = dec.Token()
	for dec.More() {
		token, err := dec.Token()
		var p enginePlan
		if err != nil || dec.Decode(&p) != nil {
			panic("invalid engine profile")
		}
		name := token.(string)
		if name == "EXP" {
			continue
		}
		for stage, actions := range p {
			if !slices.ContainsFunc(out[stage], func(other string) bool {
				return slices.Equal(engineCatalog[other][stage], actions)
			}) {
				out[stage] = append(out[stage], name)
			}
		}
	}
	return out
}()

const discordNames = "dis.gd,discord-attachments-uploads-prd.storage.googleapis.com,discord.app,discord.co,discord.com,discord.design,discord.dev,discord.gift,discord.gifts,discord.gg,discord.media,discord.new,discord.store,discord.status,discord-activities.com,discordactivities.com,discordapp.com,discordapp.net,discordcdn.com,discordmerch.com,discordpartygames.com,discordsays.com,discordsez.com,discordstatus.com"
const engineDir = "/usr/libexec/glinet-discord-voice/"
const mediaPorts = "2053,2083,2087,2096,8443"

// The observation queue is reserved in the top quarter, the native
// worker binds a different queue. The private socket mark is confined
// to packets the worker creates locally, never to forwarded originals.
func nativeQueue(id uint16) uint16 { return id ^ 0x8000 }
func socketMark(id uint16) uint32  { return 0x40000000 | uint32(id&0x0fff)<<16 }

func engineArgs(profile string, id uint16) []string {
	if !engineProfile(profile) {
		return nil
	}
	auto := profile == "auto"
	args := []string{"--qnum=" + strconv.Itoa(int(nativeQueue(id))), "--bind-fix4",
		fmt.Sprintf("--fwmark=0x%08x", socketMark(id)), "--ipcache-hostname=0",
		"--lua-init=@" + engineDir + "zapret-lib.lua", "--lua-init=@" + engineDir + "zapret-antidpi.lua",
		"--lua-init=@" + engineDir + "quic-upgrade.lua",
		"--blob=zero4:0x00000000", "--blob=zero_byte:0x0F"}
	if auto {
		args = append(args, "--lua-init=@"+engineDir+"select.lua")
	}
	for _, name := range []string{"ACTIVE_DISCORD", "quic_google", "quic_google2", "quic_google3", "quic_rutube",
		"stun", "stun2", "tls_4pda", "tls_google", "tls_google2", "tls_google3", "tls_sochi_park", "tls_sferum"} {
		args = append(args, "--blob="+name+":@"+engineDir+name+".bin")
	}
	group := func(stage, filter, scope string) {
		if stage != "QUIC" {
			args = append(args, "--new")
		}
		args = append(args, "--filter-l3=ipv4", filter, scope)
		if auto {
			tag := fmt.Sprintf("dv_select:stage=%s:count=%d", stage, len(automatic[stage]))
			if stage == "TLS" {
				tag += ":http=" + strconv.Itoa(len(automatic["HTTP"]))
			}
			args = append(args, "--payload=all", "--in-range=a", "--lua-desync="+tag, "--in-range=x")
		}
	}
	stage := func(name, payload string) {
		args = append(args, "--payload="+payload)
		list := []string{profile}
		if auto {
			list = automatic[name]
		}
		for i, n := range list {
			for _, action := range engineCatalog[n][name] {
				if auto {
					action += ":strategy=" + strconv.Itoa(i+1)
				}
				args = append(args, "--lua-desync="+action)
			}
		}
	}
	group("QUIC", "--filter-udp=443", "--hostlist-domains="+discordNames)
	stage("QUIC", "quic_initial")
	group("Discovery", "--filter-udp=19294-19344,50000-50100", "--filter-l7=discord")
	stage("Discovery", "discord_ip_discovery")
	group("Media", "--filter-tcp="+mediaPorts, "--hostlist-domains=discord.media")
	stage("Media", "tls_client_hello")
	group("Download", "--filter-tcp=443", "--hostlist-domains=stable.dl2.discordapp.net")
	stage("Download", "tls_client_hello")
	group("TLS", "--filter-tcp=80,443", "--hostlist-domains="+discordNames)
	stage("TLS", "tls_client_hello")
	stage("HTTP", "http_req")
	return args
}

// Admit new handshakes in forward, where the incoming device and MAC
// are still available. After SNAT, check the original client and port
// again, including the MAC from the original Ethernet frame. Separate
// web tuples are short lived and never used for VPN or voice accounting.
func (b *batch) engineRules(p Plan, id uint16) {
	b.line("add chain $T handshakes")
	b.line("add rule $T before_route iifname %q oifname %q ip saddr @active ip saddr . ether saddr @bindings jump handshakes", p.LAN, p.VPN)
	b.line("add rule $T handshakes ip daddr %s return", special)
	for _, local := range strings.Fields(p.Local) {
		b.line("add rule $T handshakes ip daddr %s return", local)
	}
	b.line("add rule $T handshakes ct status dnat return")
	b.line("add rule $T handshakes meta mark & 0xfffff000 != 0 meta mark & 0xfffff000 != 0x8000 return")
	b.line("add set $T starts { type ipv4_addr . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 6s; size 512; }")
	b.line("add set $T initials { type ipv4_addr . inet_service . ipv4_addr . inet_service; flags dynamic,timeout; timeout 3s; size 256; }")
	b.line("add rule $T handshakes ip protocol tcp tcp dport { 80,443,%s } tcp flags & (syn | ack) == syn add @starts { ip saddr . tcp sport . ip daddr . tcp dport timeout 6s }", mediaPorts)
	b.line("add rule $T handshakes ip protocol udp udp dport 443 udp length >= 1208 @th,64,8 & 0xc0 == 0xc0 add @initials { ip saddr . udp sport . ip daddr . udp dport timeout 3s }")
	b.line("add rule $T after_nat meta mark & 0xffff0000 != 0 return")
	b.line("add rule $T after_nat ct status dnat return")
	for _, spec := range []struct{ proto, set, extra string }{{"tcp", "starts", ""}, {"udp", "initials", "udp dport 443 udp length >= 1208 @th,64,8 & 0xc0 == 0xc0 "}} {
		b.line("add rule $T after_nat oifname %q ip saddr %s ip protocol %s %sct direction original ct status snat ct original ip saddr @active ct original ip saddr . ct original proto-src . ip daddr . %s dport @%s jump check_mac", p.VPN, p.WANIP, spec.proto, spec.extra, spec.proto, spec.set)
	}
	b.line("add rule $T enqueue ip protocol tcp limit rate 240/second burst 64 packets queue num %d bypass", nativeQueue(id))
	b.line("add rule $T enqueue ip protocol udp udp dport 443 limit rate 32/second burst 16 packets queue num %d bypass", nativeQueue(id))
	if p.Profile == "auto" {
		// Native responses must refer to an admitted handshake, before
		// reverse SNAT. No listening socket or probing of external servers.
		for _, s := range []struct{ proto, set string }{{"tcp", "starts"}, {"udp", "initials"}} {
			b.line("add rule $T discovery_reply iifname %q ip daddr %s ip protocol %s ct direction reply ct original ip saddr @active ct original ip saddr . ct original proto-src . ip saddr . %s sport @%s limit rate 240/second burst 64 packets queue num %d bypass", p.VPN, p.WANIP, s.proto, s.proto, s.set, nativeQueue(id))
		}
	}
	// Stop passing established downloads into userspace on the first
	// pushed response. The set also times out independently without FIN.
	b.line("add rule $T count_path iifname %q ip protocol tcp tcp flags & (psh | rst | fin) != 0 ip daddr . tcp dport . ip saddr . tcp sport @starts delete @starts { ip daddr . tcp dport . ip saddr . tcp sport }", p.VPN)
	// Preserve the already translated source port on native raw sends.
	// Only locally created, marked packets from our worker match here.
	b.line("add chain $T native_output { type filter hook output priority -401; policy accept; }")
	b.line("add rule $T native_output meta skuid 65534 meta mark & 0xffff0000 == 0x%08x oifname %q ip saddr %s notrack", socketMark(id), p.VPN, p.WANIP)
}
