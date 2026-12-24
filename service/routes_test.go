package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestRouteMessages(t *testing.T) {
	// Synthetic, little-endian Linux UAPI packets for the ARM64 target.
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("little-endian fixture")
	}
	packet := func(data string) []byte {
		b, err := hex.DecodeString(strings.ReplaceAll(data, " ", ""))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	client := [4]byte{192, 168, 9, 15}
	direct := routeQuery{dst: client, out: 7}
	forward := routeQuery{dst: [4]byte{203, 0, 113, 17}, src: client, in: 7, out: 17, mark: 0x2000, table: 1002}
	get := packet("24000000 1a000100 01000000 00000000 02200000 00000000 00100000 08000100 c0a8090f")
	probe := packet("3c000000 1a000100 02000000 00000000 02202000 00000000 00100000 " +
		"08000100 cb007111 08000200 c0a8090f 08000300 07000000 08001000 00200000")
	if !slices.Equal(get, direct.request(1)) || !slices.Equal(probe, forward.request(2)) {
		t.Fatal("RTM_GETROUTE request mismatch")
	}
	lan := packet("34000000 18000000 01000000 0a000000 02200000 fe000001 00000000 " +
		"08000f00 fe000000 08000100 c0a8090f 08000400 07000000")
	vpn := packet("4c000000 18000000 02000000 0a000000 02202000 fc000001 00000000 " +
		"08000f00 ea030000 08000100 cb007111 08000200 c0a8090f 08000400 11000000 " +
		"08001000 00200000 08000300 07000000")
	if !direct.accepts(lan, 1) || !forward.accepts(vpn, 2) {
		t.Fatal("valid RTM_NEWROUTE rejected")
	}
	wan := packet("4c000000 18000000 02000000 0a000000 02202000 fe000001 00000000 " +
		"08000f00 fe000000 08000100 cb007111 08000200 c0a8090f 08000400 11000000 " +
		"08000500 c0000201 08000300 07000000")
	unmarked := routeQuery{dst: forward.dst, src: client, in: 7, out: 17, table: 254, gateway: [4]byte{192, 0, 2, 1}}
	if !unmarked.accepts(wan, 2) {
		t.Fatal("unmarked route via expected WAN gateway rejected")
	}
	// Validation must not select the gateway, table or interface in the request.
	binary.NativeEndian.PutUint32(probe[len(probe)-4:], 0)
	if !slices.Equal(unmarked.request(2), probe) {
		t.Fatal("constrained WAN lookup")
	}
	for _, i := range []int{32, 56, 64} {
		b := slices.Clone(wan)
		b[i] ^= 1
		if unmarked.accepts(b, 2) {
			t.Fatalf("wrong WAN route accepted at byte %d", i)
		}
	}
	for _, b := range [][]byte{wan, vpn} {
		withGateway := append(slices.Clone(b), packet("08000500 c0000201")...)
		withGateway[0] = byte(len(withGateway))
		if unmarked.accepts(withGateway, 2) || forward.accepts(withGateway, 2) {
			t.Fatal("duplicate gateway or gateway on VPN route accepted")
		}
	}
	// Alter size, type, flags, sequence, family, prefix and route type. Also
	// corrupt the attribute framing and each field identifying the VPN path.
	for _, i := range []int{0, 4, 6, 8, 16, 17, 23, 28, 32, 40, 48, 56, 64, 72} {
		b := slices.Clone(vpn)
		b[i] ^= 2
		if forward.accepts(b, 2) {
			t.Fatalf("accepted corrupted response at byte %d", i)
		}
	}
	for i := 0; i < len(vpn); i++ {
		b := slices.Clone(vpn)
		b[0] = byte(i)
		if forward.accepts(b[:i], 2) {
			t.Fatalf("accepted truncated response at %d", i)
		}
	}
	for _, attr := range []string{"08000500 c0a809fe", "08001200 00000000", "08000900 00000000", "08000400 07000000"} {
		b := append(slices.Clone(lan), packet(attr)...)
		b[0] = byte(len(b))
		if direct.accepts(b, 1) {
			t.Fatalf("accepted indirect or ambiguous LAN route %s", attr)
		}
	}
}

func TestRouteChecksForEveryClient(t *testing.T) {
	p := Plan{Path: Path{LANLink: "31", Link: "73", Mark: "0x2000", Table: "1002"}}
	for i := 0; i < maxClients; i++ {
		p.Members = append(p.Members, Client{IP: fmt.Sprintf("192.168.9.%d", i+2)})
	}
	for _, tc := range []struct {
		fail int
		err  error
		want string
	}{
		{0, nil, ""},
		{1, errors.New("client unreachable"), "route"},
		{4, errors.New("wrong output"), "route"},
		{2 * maxClients, context.DeadlineExceeded, "timeout"},
	} {
		count := 0
		why := verifyClientRoutes(context.Background(), p, func(q routeQuery) error {
			client := [4]byte{192, 168, 9, byte(2 + count/2)}
			want := routeQuery{dst: client, out: 31}
			if count%2 == 1 {
				want = routeQuery{dst: [4]byte{203, 0, 113, 17}, src: client, in: 31, out: 73, mark: 0x2000, table: 1002}
			}
			if q != want {
				t.Fatalf("lookup %d: %+v", count, q)
			}
			count++
			if count == tc.fail {
				return tc.err
			}
			return nil
		})
		if why != tc.want || count != tc.fail && !(tc.fail == 0 && count == 2*maxClients) {
			t.Fatalf("lookup %d: %s", count, why)
		}
	}
}

func TestRouteDiscovery(t *testing.T) {
	const one = "3: br-home@source inet 192.168.9.1/24"
	const peer = "4: pppoe-wan inet 11.1.1.1 peer 11.1.1.2/32 scope global"
	for _, tc := range []struct {
		name, addrs, rules, want string
	}{
		{"peer", one + "\n" + peer, "", ""},
		{"bad peer", one + "\n4: pppoe-wan inet 11.1.1.1 peer bad", "", "lan"},
		{"peer LAN", "3: br-home inet 192.168.9.1 peer 192.168.9.2/24", "", "lan"},
		{"wrong interface", "4: wan inet 192.168.9.1/24", "", "lan"},
		{"wrong mask", "3: br-home inet 192.168.9.1/25", "", "lan"},
		{"ambiguous index", one + "\n4: br-home inet 192.168.10.1/24", "", "lan"},
		{"duplicate main", one, "\n6000: from all fwmark 0x8000/0xf000 lookup main", "multiple"},
		{"different mask", one, "\n6000: from all fwmark 0x1000/0x1000 lookup 1002", "multiple"},
		{"multiple sources", one, "\n6000: from 192.168.9.0/24 fwmark 0x1000/0xf000 lookup 1002", "multiple"},
		{"timeout", one, "", "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, f := rig(t)
			f.route = tc.rules
			m.sys.run = func(ctx context.Context, exe string, args ...string) (string, error) {
				switch exe + " " + strings.Join(args, " ") {
				case "ip -o -4 addr show":
					if tc.name == "timeout" {
						return "", context.DeadlineExceeded
					}
					return tc.addrs, nil
				case "ip -o link show dev wgclient1":
					return "17: wgclient1@server: <UP,LOWER_UP>", nil
				}
				if len(args) > 2 && args[1] == "route" && args[2] == "get" {
					t.Fatal("unexpected per-client process")
				}
				return f.run(ctx, exe, args...)
			}
			called := false
			m.sys.routes = func(ctx context.Context, p Plan) string {
				called = true
				if p.LANLink != "3" || p.Link != "17" || p.Local != "11.1.1.1 192.168.9.0/24" {
					t.Fatal(p.Path)
				}
				return ""
			}
			_, _, why := m.sys.discover(context.Background(), m.status.Config)
			if why != tc.want || called != (tc.want == "") {
				t.Fatalf("reason %q, routes checked %v", why, called)
			}
		})
	}
}

func TestRoutePolicyGlobal(t *testing.T) {
	const base = `"voice":{".type":"rule","enabled":"1","via":"wgclient1","mark":"0x1000","to_type":"ipset","to":"dst_net10"}`
	const enabled = `,"global":{".type":"policy",".name":"global","enabled":"1"}`
	const fallback = `{".type":"default","enabled":"1","via":"novpn","mark":"0x8000","from_type":"device"}`
	check := func(extra string, allow bool) {
		_, why := policy(`{"values":{` + base + extra + `}}`)
		if (why == "") != allow {
			t.Fatalf("global policy %q: %s", extra, why)
		}
	}
	check(enabled+`,"default":`+fallback, true)
	for _, bad := range []string{
		"", `,"global":{".type":"policy"}`, `,"global":{".type":"policy","enabled":"0"}`,
		`,"global":{".type":"policy","enabled":true}`, `,"global":{".type":"rule_process","enabled":"1"}`,
		enabled + `,"extra":{".type":"policy","enabled":"1"}`,
		enabled + `,"default":` + fallback + `,"extra":` + fallback,
		enabled + `,"default":{".type":"default","via":"novpn","from":"!lan"}`,
	} {
		check(bad, false)
	}
}
