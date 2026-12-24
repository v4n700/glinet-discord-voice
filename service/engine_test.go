package main

import (
	"context"
	"slices"
	"strings"
	"testing"
)

func TestEngineCatalog(t *testing.T) {
	stages := map[string]int{"Discovery": 7, "Media": 19, "TLS": 22, "HTTP": 18, "QUIC": 13, "Download": 20}
	if len(engineCatalog) != 24 || len(automatic) != len(stages) {
		t.Fatal("incomplete engine catalog")
	}
	for stage, count := range stages {
		names := automatic[stage]
		if len(names) != count || names[0] != "GENERAL" || slices.Contains(names, "EXP") ||
			slices.Contains(names, "ALT11") != (stage != "Discovery") {
			t.Fatal(stage, names)
		}
	}
	for name, plan := range engineCatalog {
		if !(Settings{Mode: "zapret", Profile: name}).valid() || len(plan) != len(stages) {
			t.Fatal(name)
		}
		args := engineArgs(name, 0xc234)
		if !slices.Contains(args, "--qnum=16948") || slices.Contains(args, "--lua-init=@"+engineDir+"select.lua") {
			t.Fatal(name, "queue or mode")
		}
		for stage := range stages {
			if len(plan[stage]) == 0 {
				t.Fatal(name, stage)
			}
			for _, action := range plan[stage] {
				if !slices.Contains(args, "--lua-desync="+action) || strings.ContainsAny(action, " \t\r\n@/") || strings.Contains(action, "syndata") {
					t.Fatal(name, stage, action)
				}
			}
		}
	}
	for _, name := range []string{"", "ALT15", "ALT11 --debug", "../GENERAL", "auto\x00"} {
		if (Settings{Mode: "zapret", Profile: name}).valid() || engineArgs(name, 0xc001) != nil {
			t.Fatal(name)
		}
	}
	for _, mode := range []string{"direct", "vpn"} {
		if (Settings{Mode: mode, Profile: "ALT11"}).valid() {
			t.Fatal("implicit profile expansion", mode)
		}
	}
	auto := strings.Join(engineArgs("auto", 0xc234), " ")
	if strings.Count(auto, "--lua-desync=dv_select:") != 5 || !strings.Contains(auto, "dv_select:stage=TLS:count=22:http=18") ||
		!strings.Contains(auto, "--ipcache-hostname=0") || strings.Contains(auto, "--payload=stun") || strings.Contains(auto, "--payload=unknown") {
		t.Fatal("automatic scope")
	}
}

func TestEngineIsExplicit(t *testing.T) {
	m, _, _ := wanRig(t)
	cfg := m.status.Config
	for _, mode := range []string{"direct", "zapret"} {
		cfg.Mode, cfg.Profile = mode, "auto"
		p, _, why := m.sys.discover(context.Background(), cfg)
		if why != "" || p.Engine != (mode == "zapret") || p.Kind != "direct" {
			t.Fatal(why, p)
		}
		raw := rules(p, "testowner", 0xc234)
		if strings.Contains(raw, "mark set") || strings.Contains(raw, "dnat to") || strings.Contains(raw, "snat to") {
			t.Fatal("unexpected mark or NAT")
		}
		for _, required := range []string{"ip saddr . ether saddr @bindings jump handshakes", "ct original proto-src . ip daddr . tcp dport @starts jump check_mac", "udp length >= 1208", "queue num 16948 bypass", "meta skuid 65534", "notrack"} {
			if strings.Contains(raw, required) != p.Engine {
				t.Fatal(mode, required)
			}
		}
		if mode == "zapret" {
			p.Profile = "ALT11"
			if strings.Contains(rules(p, "testowner", 0xc234), "ct original proto-src . ip saddr . tcp sport @starts") {
				t.Fatal("fixed profile collecting replies")
			}
		}
	}
}
