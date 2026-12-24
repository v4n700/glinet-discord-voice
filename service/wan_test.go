package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

const (
	wanStatusCmd    = "ubus -t 2 call network.interface.wan status"
	wanLinkCmd      = "ip -o link show dev wan0"
	wanAddrCmd      = "ip -o -4 addr show"
	wanRouteCmd     = "ip -4 route show table main"
	wanNeighborsCmd = "ip -4 neigh show dev wan0"
	wanProbeCmd     = "ip -4 route get 203.0.113.17 from 192.168.9.3 iif br-home mark 0"
)

func wanRig(t *testing.T) (*manager, *fixture, map[string]string) {
	m, f := rig(t)
	m.status.Config.Mode = "direct"
	results := map[string]string{
		wanStatusCmd:    `{"up":true,"l3_device":"wan0","ipv4-address":[{"address":"192.0.2.2","mask":24}]}`,
		wanLinkCmd:      `5: wan0@eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\    link/ether 02:00:00:ff:00:01`,
		wanAddrCmd:      "1: br-home inet 192.168.9.1/24\n5: wan0@eth0 inet 192.0.2.2/24 scope global wan0",
		wanRouteCmd:     "default via 192.0.2.1 dev wan0 proto dhcp src 192.0.2.2 metric 10\n192.0.2.0/24 dev wan0",
		wanNeighborsCmd: "192.0.2.5 FAILED\n192.0.2.1 lladdr 02:00:00:FF:00:02 STALE",
		wanProbeCmd:     "203.0.113.17 from 192.168.9.3 via 192.0.2.1 dev wan0 table main",
		strings.Replace(wanProbeCmd, "9.3", "9.2", 1): "203.0.113.17 from 192.168.9.2 via 192.0.2.1 dev wan0",
	}
	m.sys.run = func(ctx context.Context, exe string, args ...string) (string, error) {
		cmd := exe + " " + strings.Join(args, " ")
		if reply, ok := results[cmd]; ok {
			return reply, nil
		}
		if cmd != "ubus -t 2 call network.interface.lan status" && cmd != "ip -4 neigh show dev br-home" &&
			!strings.HasPrefix(cmd, "ip -4 route get 192.168.9.") {
			t.Fatalf("unexpected command in direct mode: %s", cmd)
		}
		return f.run(ctx, exe, args...)
	}
	return m, f, results
}

func TestWANDiscovery(t *testing.T) {
	m, f, results := wanRig(t)
	cfg := m.status.Config
	discover := func(want string) Plan {
		t.Helper()
		p, clients, why := m.sys.discover(context.Background(), cfg)
		if why != want || len(clients) != 2 {
			t.Fatalf("expected %q, got %q with %d devices", want, why, len(clients))
		}
		return p
	}
	p := discover("")
	if p.Kind != "direct" || p.VPN != "wan0" || p.Link != "5" || p.WANIP != "192.0.2.2" ||
		p.Gateway != "192.0.2.1" || p.GatewayMAC != "02:00:00:ff:00:02" ||
		p.Table != "254" || p.Mark != "0" || len(p.Members) != 2 || !strings.Contains(p.Local, "192.0.2.0/24") {
		t.Fatal(p)
	}
	var lookups int
	why := verifyClientRoutes(context.Background(), p, func(q routeQuery) error {
		client := [4]byte{192, 168, 9, byte(2 + lookups/2)}
		want := routeQuery{dst: client, out: 1}
		if lookups%2 != 0 {
			want = routeQuery{dst: [4]byte{203, 0, 113, 17}, src: client, in: 1, out: 5, gateway: [4]byte{192, 0, 2, 1}, table: 254}
		}
		if q != want {
			t.Fatal(q)
		}
		lookups++
		return nil
	})
	if why != "" || lookups != 4 {
		t.Fatal(why, lookups)
	}
	for _, invalid := range []struct{ mark, table, gateway string }{
		{"0x1000", "254", p.Gateway}, {"0", "1001", p.Gateway}, {"0", "254", ""}, {"0", "254", "::1"},
	} {
		bad := p
		bad.Mark, bad.Table, bad.Gateway = invalid.mark, invalid.table, invalid.gateway
		if verifyClientRoutes(context.Background(), bad, nil) != "route" {
			t.Fatal(invalid)
		}
	}
	f.conflict = true
	discover("reality")
	f.conflict = false
	cfg.AllLAN, cfg.Devices = false, []string{mac1}
	results[wanProbeCmd] = "unexpected"
	if p := discover(""); len(p.Members) != 1 || p.Members[0].MAC != mac1 {
		t.Fatal(p.Members)
	}
	cfg.Enabled = false
	delete(results, wanNeighborsCmd)
	delete(results, wanRouteCmd)
	if p := discover("off"); p.VPN != "wan0" || p.Kind != "direct" || len(p.Members) != 0 {
		t.Fatal(p)
	}
}

func TestWANReject(t *testing.T) {
	for _, tc := range []struct{ name, cmd, bad, want string }{
		{"no status", wanStatusCmd, "{}", "wan"},
		{"invalid device", wanStatusCmd, `{"up":true,"l3_device":"wan;cmd"}`, "wan"},
		{"no carrier", wanLinkCmd, "5: wan0: <UP> link/ether 02:00:00:ff:00:01", "wan"},
		{"PPP", wanLinkCmd, "5: wan0: <UP,LOWER_UP> link/ppp", "wan"},
		{"new index", wanLinkCmd, "6: wan0: <UP,LOWER_UP> link/ether 02:00:00:ff:00:01", "wan"},
		{"changed IP", wanAddrCmd, "1: br-home inet 192.168.9.1/24\n5: wan0 inet 192.0.2.3/24", "wan"},
		{"two IPs", wanAddrCmd, "1: br-home inet 192.168.9.1/24\n5: wan0 inet 192.0.2.2/24\n5: wan0 inet 192.0.2.3/24", "wan"},
		{"no default", wanRouteCmd, "192.0.2.0/24 dev wan0", "wan"},
		{"two defaults", wanRouteCmd, "default via 192.0.2.1 dev wan0\ndefault dev wgclient1", "wan"},
		{"different device", wanRouteCmd, "default via 192.0.2.1 dev wan1", "wan"},
		{"own gateway", wanRouteCmd, "default via 192.0.2.2 dev wan0", "wan"},
		{"broadcast gateway", wanRouteCmd, "default via 192.0.2.255 dev wan0", "wan"},
		{"route down", wanRouteCmd, "default via 192.0.2.1 dev wan0 linkdown", "wan"},
		{"source mismatch", wanRouteCmd, "default via 192.0.2.1 dev wan0 src 192.0.2.4", "wan"},
		{"failed neighbor", wanNeighborsCmd, "192.0.2.1 lladdr 02:00:00:ff:00:02 FAILED", "wan"},
		{"unresolved", wanNeighborsCmd, "192.0.2.1 INCOMPLETE", "wan"},
		{"multicast MAC", wanNeighborsCmd, "192.0.2.1 lladdr 01:00:00:ff:00:02 STALE", "wan"},
		{"own MAC", wanNeighborsCmd, "192.0.2.1 lladdr 02:00:00:ff:00:01 REACHABLE", "wan"},
		{"two MACs", wanNeighborsCmd, "192.0.2.1 lladdr 02:00:00:ff:00:02 STALE\n192.0.2.1 lladdr 02:00:00:ff:00:03 STALE", "wan"},
		{"second client on VPN", wanProbeCmd, "203.0.113.17 dev wgclient1", "route"},
		{"different gateway", wanProbeCmd, "203.0.113.17 via 192.0.2.3 dev wan0", "route"},
		{"different table", wanProbeCmd, "203.0.113.17 via 192.0.2.1 dev wan0 table 1001", "route"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, _, results := wanRig(t)
			results[tc.cmd] = tc.bad
			_, _, why := m.sys.discover(context.Background(), m.status.Config)
			if why != tc.want {
				t.Fatalf("expected %q, got %q", tc.want, why)
			}
		})
	}
}

type wanTestQueue struct{ closed bool }

func (*wanTestQueue) number() uint16          { return 100 }
func (*wanTestQueue) status(*Counters) string { return "" }
func (q *wanTestQueue) close()                { q.closed = true }

func TestWANRevalidation(t *testing.T) {
	m, f, results := wanRig(t)
	queue := &wanTestQueue{}
	m.fw.openQueue = func(Path) (directQueue, string) { return queue, "" }
	m.fw.run = func(ctx context.Context, exe string, args ...string) (string, error) {
		if exe == "nft" && args[0] == "-c" {
			results[wanNeighborsCmd] = "192.0.2.1 lladdr 02:00:00:ff:00:03 PERMANENT"
		}
		return f.run(ctx, exe, args...)
	}
	m.tick(context.Background(), time.Now())
	if m.status.Reason != "route" || f.installed || f.changes != 0 || !queue.closed {
		t.Fatal("gateway changed between discovery and commit", m.status)
	}
}
