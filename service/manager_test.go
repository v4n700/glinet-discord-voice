package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testOwner = "owner_1234567890abcdef1234567890abcdef"
const mac1 = "02:00:00:00:00:02"

type fixture struct {
	t                                                                                    *testing.T
	vpn, mark, number, route, neigh, kind, extra                                         string
	installed, foreign, lost, conflict, wrong, reject, switchAtCheck, failDelete, legacy bool
	changes, checks, creates, removals                                                   int
	checked                                                                              string
}

func (f *fixture) output() string {
	owner := testOwner
	if f.foreign {
		owner = "owner_foreign"
	}
	other := 0
	if f.wrong {
		other = 1
	}
	return fmt.Sprintf(`table ip gl_discord_voice {
 set active {
 }
 set flows {
  elements = { 192.168.9.2 . 11.0.0.1 . 40123 . 19335 timeout 2m expires 1m,
               192.168.9.3 . 11.0.0.1 . 40123 . 19335 timeout 2m expires 1m }
 }
 chain %s {
 }
 chain before_route {
  counter packets 12 bytes 0
 }
 chain classify {
  counter packets 2 bytes 0
 }
 chain via_vpn {
  counter packets 4 bytes 0
 }
 chain count_sent {
  oifname "wgclient1" counter packets 4 bytes 0
  oifname != "wgclient1" counter packets %d bytes 0
 }
 chain count_path {
  counter packets 10 bytes 0
 }
}`, owner, other)
}
func (f *fixture) run(_ context.Context, program string, args ...string) (string, error) {
	cmd := program + " " + strings.Join(args, " ")
	switch cmd {
	case "ubus -t 2 call network.interface.lan status":
		return `{"up":true,"l3_device":"br-home","ipv4-address":[{"address":"192.168.9.1","mask":24}]}`, nil
	case "ip -o -4 addr show":
		return "1: br-home inet 192.168.9.1/24\n2: wan inet 11.1.1.1/28", nil
	case "ip -4 neigh show dev br-home":
		return f.neigh, nil
	case `ubus -t 2 call uci get {"config":"route_policy"}`:
		return fmt.Sprintf(`{"values":{"global":{".type":"policy","enabled":"1"},"t":{".type":"rule","enabled":"1","via":"%s","mark":"%s","to_type":"ipset","to":"dst_net10"%s}}}`, f.vpn, f.mark, f.extra), nil
	case "wg show interfaces", "awg show interfaces":
		if program == f.kind && !f.lost {
			return f.vpn, nil
		}
		return "", nil
	case "ip -o link show dev " + f.vpn:
		return "17: " + f.vpn + ": <UP,LOWER_UP>", nil
	case "ip -4 rule show":
		return "6000: from all fwmark " + f.mark + "/0xf000 lookup " + f.number + "\n6000: from all fwmark 0x8000/0xf000 lookup main" + f.route, nil
	case "ip -4 route show table " + f.number:
		return "default dev " + f.vpn + "\nblackhole default metric 42760", nil
	case "nft list tables":
		if f.legacy {
			return "table ip dcv_42_88", nil
		}
		if f.installed {
			return "table ip keep\ntable ip gl_discord_voice\n", nil
		}
		return "table ip keep", nil
	case "nft -n list table ip gl_discord_voice":
		return f.output(), nil
	}
	if strings.HasPrefix(cmd, "ip -4 route get 192.168.9.") {
		return args[3] + " dev br-home", nil
	}
	if strings.HasPrefix(cmd, "ip -4 route get 203.0.113.17 from ") {
		return "203.0.113.17 dev " + f.vpn, nil
	}
	if program != "nft" || args[len(args)-2] != "-f" {
		f.t.Fatalf("unexpected command %s", cmd)
	}
	b, e := os.ReadFile(args[len(args)-1])
	if e != nil {
		f.t.Fatal(e)
	}
	body := string(b)
	if strings.Contains(body, "flush ruleset") || strings.Contains(body, "keep") || !strings.Contains(body, testOwner) {
		f.t.Fatal("isolation")
	}
	if args[0] == "-c" {
		f.checked = body
		f.checks++
		if f.switchAtCheck {
			f.lost = true
		}
		if f.reject && strings.Contains(body, "create table") {
			return "", fmt.Errorf("rejected")
		}
		return "", nil
	}
	if body != f.checked {
		f.t.Fatal("unchecked command")
	}
	f.changes++
	if strings.Contains(body, "delete table") {
		if f.failDelete {
			return "", fmt.Errorf("busy")
		}
		f.installed = false
		f.removals++
	}
	if strings.Contains(body, "create table") {
		if f.installed {
			f.t.Fatal("overwriting existing table")
		}
		f.installed = true
		f.creates++
	}
	return "", nil
}
func rig(t *testing.T) (*manager, *fixture) {
	dir := t.TempDir()
	f := &fixture{t: t, kind: "awg", vpn: "wgclient1", mark: "0x1000", number: "1001", neigh: "192.168.9.2 lladdr " + mac1 + " REACHABLE\n192.168.9.3 lladdr 02:00:00:00:00:03 STALE\n192.168.8.9 lladdr 02:00:00:00:00:99 REACHABLE\n192.168.9.23 lladdr 02:00:00:00:00:05 FAILED"}
	m := &manager{sys: system{run: f.run, conflict: func() bool { return f.conflict }, supported: func() bool { return true }}, file: filepath.Join(dir, "config.json"), boot: "a", fw: firewall{run: f.run, dir: dir, owner: testOwner}}
	m.status.Config = Settings{Enabled: true, AllLAN: true, Devices: []string{}, Mode: "vpn", Profile: "auto"}
	return m, f
}
func TestRecovery(t *testing.T) {
	m, f := rig(t)
	ctx := context.Background()
	now := time.Now()
	tick := func(want string) {
		t.Helper()
		m.tick(ctx, now)
		now = now.Add(5 * time.Second)
		if m.status.Reason != want || f.installed != (want == "") {
			t.Fatalf("want %q got %+v", want, m.status)
		}
	}
	tick("")
	tick("")
	if f.creates != 1 || m.status.Count != 2 || m.status.Counters.Flows != 2 {
		t.Fatal(m.status)
	}
	f.lost = true
	tick("vpn")
	f.lost = false
	tick("")
	f.vpn = "wgclient2"
	f.mark = "0x2000"
	f.number = "1002"
	tick("")
	if f.creates != 3 || f.removals != 2 || m.status.Interface != f.vpn {
		t.Fatal(f)
	}
	f.conflict = true
	tick("reality")
	f.conflict = false
	tick("")
	f.route = "\n6000: from all fwmark 0x1000/0xf000 lookup 1001"
	tick("multiple")
	f.route = ""
	tick("")
	f.wrong = true
	tick("path")
	if m.status.Counters.Flows != 0 || m.status.Counters.Other != 1 {
		t.Fatal("expected historical incident counters with zero active flows")
	}
	f.wrong = false
	tick("path")
	f.vpn = "wgclient1"
	f.mark = "0x1000"
	f.number = "1001"
	tick("")
	before := f.creates
	now = now.Add(36 * time.Second)
	tick("")
	if f.creates != before+1 {
		t.Fatal("expired lease reused")
	}
	f.installed = false
	tick("")
	before = f.creates
	f.kind = "wg"
	tick("")
	if m.status.Protocol != "wg" || f.creates != before+1 {
		t.Fatal("protocol changed under the same interface without invalidating flows")
	}
	f.neigh = ""
	tick("clients")
}
func TestReject(t *testing.T) {
	for _, scenario := range []string{"foreign", "prototype", "check", "vpn", "policy"} {
		t.Run(scenario, func(t *testing.T) {
			m, f := rig(t)
			switch scenario {
			case "foreign":
				f.installed = true
				f.foreign = true
			case "prototype":
				f.legacy = true
			case "check":
				f.reject = true
			case "vpn":
				f.switchAtCheck = true
			case "policy":
				f.extra = `,"from_type":"ipset","from":"!src"`
			}
			m.tick(context.Background(), time.Now())
			if f.changes != 0 || m.status.Reason != scenario {
				t.Fatal(f, m.status)
			}
		})
	}
}
func TestCleanupRetry(t *testing.T) {
	m, f := rig(t)
	ctx := context.Background()
	m.tick(ctx, time.Now())
	f.failDelete = true
	f.lost = true
	m.tick(ctx, time.Now())
	if !f.installed || m.status.Reason != "cleanup" {
		t.Fatal(m.status)
	}
	f.failDelete = false
	m.tick(ctx, time.Now())
	if f.installed || m.status.Reason != "vpn" {
		t.Fatal(m.status)
	}
}
func TestPolicy(t *testing.T) {
	const row = `{".type":"rule","enabled":"1","via":"wgclient1","mark":"0x1000","to_type":"ipset","to":"dst_net10"}`
	parse := func(s string) bool {
		_, why := policy(`{"values":{"global":{".type":"policy","enabled":"1"},"one":` + s + `}}`)
		return why == ""
	}
	for _, good := range []string{row, row[:len(row)-1] + `,"from_type":"interface","from":["lan"]}`, row + `,"default":{".type":"default","via":"novpn"}`} {
		if !parse(good) {
			t.Error(good)
		}
	}
	for _, bad := range []string{strings.Replace(row, "dst_net", "!dst_net", 1), row + `,"extra":` + row, strings.Replace(row, "ipset", "all", 1), strings.Replace(row, "wgclient1", "wgclient1; reboot", 1), strings.Replace(row, "0x1000", "0xf000", 1), row[:len(row)-1] + `,"from_type":"device","from":"!lan"}`, row[:len(row)-1] + `,"from_mac":["02:00:00:00:00:02"]}`} {
		if parse(bad) {
			t.Error(bad)
		}
	}
}
func TestConfig(t *testing.T) {
	m, f := rig(t)
	ctx := context.Background()
	s, err := loadSettings(m.file, "a")
	if err != nil || s.Enabled || s.AllLAN {
		t.Fatal("unsafe default")
	}
	cfg := Settings{Enabled: true, Devices: []string{mac1}, Mode: "vpn", Profile: "auto"}
	apply := func() Status {
		data, _ := json.Marshal(map[string]any{"action": "apply", "settings": cfg})
		return m.request(ctx, data)
	}
	if r := apply(); r.Count != 1 || !f.installed {
		t.Fatal(r)
	}
	if apply().Error != "conflict" {
		t.Fatal("stale revision")
	}
	for _, boot := range []string{"a", "b"} {
		got, e := loadSettings(m.file, boot)
		if e != nil || got.Enabled != (boot == "a") {
			t.Fatal(got)
		}
	}
	cfg.Autostart = true
	cfg.Revision = 1
	apply()
	if got, e := loadSettings(m.file, "b"); e != nil || !got.Enabled {
		t.Fatal(got)
	}
	cfg.Enabled = false
	cfg.Revision = 2
	if r := apply(); r.State != "off" || f.installed {
		t.Fatal(r)
	}
	if got, e := loadSettings(m.file, "b"); e != nil || got.Enabled || got.Devices[0] != mac1 {
		t.Fatal(got)
	}
	if err = os.WriteFile(m.file, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, e := loadSettings(m.file, "a"); e == nil || got.Enabled {
		t.Fatal(got)
	}
}
func TestRPC(t *testing.T) {
	cfg := `{"action":"apply","settings":{"revision":0,"allLAN":true,"devices":[],"enabled":true,"autostart":false,"mode":"vpn","profile":"auto"}}`
	if a, _ := decodeRequest([]byte(cfg)); a != "apply" {
		t.Fatal("correct request rejected")
	}
	for _, bad := range []string{cfg + "{}", strings.Replace(cfg, "[]", "null", 1), strings.Replace(cfg, "[]", `["ff:ff:ff:ff:ff:ff"]`, 1), strings.Replace(cfg, `"revision":0`, `"revision":0,"tunnel":"awg"`, 1), strings.Replace(cfg, `,"autostart":false`, "", 1), strings.Replace(cfg, `"revision":0`, `"revision":0,"run":"true"`, 1), strings.Replace(cfg, "true", "false", 1)} {
		if a, _ := decodeRequest([]byte(bad)); a != "" {
			t.Error(bad)
		}
	}
}
func TestRules(t *testing.T) {
	m, f := rig(t)
	for _, mark := range []string{"0x1000", "0x2000"} {
		f.mark = mark
		p, _, e := m.sys.discover(context.Background(), m.status.Config)
		if e != "" {
			t.Fatal(e)
		}
		body := rules(p, testOwner, 0)
		for _, want := range []string{key + " @flows", back + " @flows", "192.168.9.2 . " + mac1, "ip saddr . ether saddr @bindings", "delete @flows { " + key + " }", signature, "timeout 35s", "timeout 2m; size 512", "11.1.1.1", "0xffff0fff | " + mark} {
			if !strings.Contains(body, want) {
				t.Error(want)
			}
		}
		if out := os.Getenv("VOICE_RULE_DIR"); out != "" {
			if err := os.WriteFile(filepath.Join(out, mark+".nft"), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
}
func TestObserveAndRevalidate(t *testing.T) {
	m, f := rig(t)
	tick := func() { m.tick(context.Background(), time.Now()) }
	m.status.Config.Enabled = false
	tick()
	if m.status.State != "off" || m.status.Protocol != "awg" || m.status.Interface != f.vpn || f.changes != 0 {
		t.Fatal(m.status)
	}
	f.kind = "wg"
	tick()
	if m.status.Protocol != "wg" || f.changes != 0 {
		t.Fatal(m.status)
	}
	m.status.Config.Enabled = true
	tick()
	if !f.installed || m.status.Protocol != "wg" {
		t.Fatal(m.status)
	}
	// Withhold one driver's result, report both drivers, a wrong policy, a down link.
	for _, bad := range []string{"error", "both", "extra", "mismatch", "down", "race"} {
		m.sys.run = func(ctx context.Context, exe string, args ...string) (string, error) {
			line := exe + " " + strings.Join(args, " ")
			switch {
			case bad == "error" && line == "awg show interfaces":
				return "", fmt.Errorf("query failed")
			case bad == "both" && line == "awg show interfaces":
				return f.vpn, nil
			case bad == "extra" && line == "wg show interfaces":
				return f.vpn + " wgclient2", nil
			case bad == "down" && strings.HasPrefix(line, "ip -o link"):
				return "17: wgclient1: <LOWER_UP>", nil
			case bad == "mismatch" && strings.HasPrefix(line, "ubus -t 2 call uci"):
				raw, e := f.run(ctx, exe, args...)
				return strings.Replace(raw, f.vpn, "wgclient2", 1), e
			case bad == "race" && strings.HasPrefix(line, "nft -c"):
				f.kind = "awg"
			}
			return f.run(ctx, exe, args...)
		}
		m.fw.run = m.sys.run
		tick()
		if f.installed || m.status.State != "waiting" || m.status.Count != 0 {
			t.Fatal(bad, m.status)
		}
		if bad != "mismatch" && bad != "race" && (m.status.Interface != "" || m.status.Protocol != "") {
			t.Fatal("stale", bad, m.status)
		}
		m.sys.run, m.fw.run = f.run, f.run
		tick()
		if !f.installed || m.status.Protocol != f.kind {
			t.Fatal(bad, m.status)
		}
	}
}
func TestLegacyTunnel(t *testing.T) {
	m, f := rig(t)
	const old = `{"enabled":true,"autostart":false,"allLAN":false,"devices":["02:00:00:00:00:02"],"tunnel":"wg","revision":4,"boot":"a"}`
	if err := os.WriteFile(m.file, []byte(old), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadSettings(m.file, "a")
	if err != nil || !cfg.Enabled || cfg.Revision != 4 || cfg.Devices[0] != mac1 || cfg.Mode != "vpn" {
		t.Fatal(cfg, err)
	}
	if next, err := loadSettings(m.file, "b"); err != nil || next.Enabled {
		t.Fatal(next, err)
	}
	m.status.Config = cfg
	m.tick(context.Background(), time.Now())
	if !f.installed || m.status.Protocol != "awg" || m.status.Count != 1 {
		t.Fatal(m.status)
	}
	if err := saveSettings(m.file, "a", cfg); err != nil || strings.Contains(readText(m.file), "tunnel") {
		t.Fatal(err)
	}
	for _, bad := range []string{"null", `"auto"`, `"other"`} {
		if err := os.WriteFile(m.file, []byte(strings.Replace(old, `"wg"`, bad, 1)), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSettings(m.file, "a"); err == nil {
			t.Fatal("accepted invalid legacy config")
		}
	}
}
