package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"strings"
	"testing"
	"time"
)

var testWAN = [4]byte{192, 0, 2, 2}

func discoveryPair() ([]byte, []byte) {
	b := make([]byte, 102)
	b[0], b[3], b[8], b[9] = 0x45, 102, 47, 17
	copy(b[12:], testWAN[:])
	copy(b[16:], []byte{11, 0, 0, 1})
	be := binary.BigEndian
	be.PutUint16(b[20:], 42123)
	be.PutUint16(b[22:], 19335)
	b[25], b[29], b[31], b[34] = 82, 1, 70, 42
	reply := bytes.Clone(b)
	copy(reply[12:], b[16:20])
	copy(reply[16:], b[12:16])
	copy(reply[20:], b[22:24])
	copy(reply[22:], b[20:22])
	reply[29] = 2
	copy(reply[36:], "198.51.100.1") // remote address can differ behind CGNAT
	be.PutUint16(reply[100:], 43210)
	return b, reply
}

func TestProfiles(t *testing.T) {
	req, resp := discoveryPair()
	if !isRequest(req, testWAN) || isRequest(resp, testWAN) {
		t.Fatal("request signature")
	}
	for _, i := range []int{0, 3, 6, 7, 9, 12, 16, 22, 25, 29, 31, 36, 99} {
		bad := bytes.Clone(req)
		bad[i] ^= 1
		if isRequest(bad, testWAN) {
			t.Errorf("accepted change at %d", i)
		}
	}
	if isRequest(nil, testWAN) || isRequest(req[:101], testWAN) {
		t.Fatal("short")
	}
	for _, p := range profiles {
		t.Run(p.Name, func(t *testing.T) {
			s := selectProfile(p.Name)
			now := time.Now()
			for range 2 {
				if got := s.request(req, now); got.Name != p.Name {
					t.Fatal("changed fixed profile")
				}
				now = now.Add(4 * time.Second)
			}
			if s.reply(resp, testWAN, now) {
				t.Fatal("late answer")
			}
			for _, blob := range p.packets {
				sample := makeFake(req, blob)
				if !bytes.Equal(sample[12:24], req[12:24]) || !bytes.Equal(sample[28:], blob) ||
					checksum(sample[:20], 0) != 0 || checksum(sample[12:], 17+uint32(len(sample)-20)) != 0 ||
					int(binary.BigEndian.Uint16(sample[2:])) != len(sample) || int(binary.BigEndian.Uint16(sample[24:])) != len(sample)-20 {
					t.Fatal("translated tuple, length, checksum or payload mismatch")
				}
			}
		})
	}
	if original, _ := discoveryPair(); !bytes.Equal(original, req) {
		t.Fatal("modified original")
	}
}

func TestAutoSelect(t *testing.T) {
	req, reply := discoveryPair()
	s := selectProfile("auto")
	now := time.Now()
	want := []string{"GENERAL", "ALT", "ALT5", "ALT12", "ALT13", "ALT14", "FAKE TLS AUTO ALT4"}
	if len(profiles) != len(want) {
		t.Fatal("catalog")
	}
	for i, p := range profiles {
		if p.Name != want[i] {
			t.Fatalf("profile %d: got %s, want %s", i, p.Name, want[i])
		}
		if s.request(req, now).Name != p.Name {
			t.Fatal("skipped candidate", p.Name)
		}
		another := bytes.Clone(req)
		another[21]++
		if s.request(another, now.Add(2*time.Second)).Name != p.Name {
			t.Fatal("overlap")
		}
		now = now.Add(responseWindow)
		if s.reply(reply, testWAN, now) {
			t.Fatal("expired")
		}
	}
	if s.request(req, now).Name != "GENERAL" {
		t.Fatal("did not wrap")
	}
	now = now.Add(responseWindow)
	if s.request(req, now).Name != "ALT" {
		t.Fatal("did not advance")
	}
	for _, i := range []int{3, 12, 16, 20, 22, 29, 31, 34, 36} {
		bad := bytes.Clone(reply)
		bad[i] ^= 128
		if s.reply(bad, testWAN, now) || s.confirmed {
			t.Fatal("wrong reply", i)
		}
	}
	for _, bad := range [][]byte{nil, reply[:101], req, append(bytes.Clone(reply[:100]), 0, 0)} {
		if s.reply(bad, testWAN, now) {
			t.Fatal("accepted invalid answer")
		}
	}
	if !s.reply(reply, testWAN, now.Add(100*time.Millisecond)) || !s.confirmed || len(s.pending) > 0 {
		t.Fatal("missing confirmation")
	}
	if s.reply(reply, testWAN, now) {
		t.Fatal("replayed reply")
	}
	now = now.Add(10 * time.Minute)
	req[19]++
	if s.request(req, now).Name != "ALT" {
		t.Fatal("preferred profile forgotten")
	}
	s.expire(now.Add(responseWindow))
	if s.confirmed || len(s.pending) > 0 {
		t.Fatal("stale confirmation")
	}
	if s.request(req, now.Add(4*time.Second)).Name != "ALT5" {
		t.Fatal("no recovery")
	}
}

func TestQueueCodec(t *testing.T) {
	ne, be := binary.NativeEndian, binary.BigEndian
	const queue = 55001
	req, reply := discoveryPair()
	for _, msg := range [][]byte{bindQueue(queue), configureQueue(queue), acceptPacket(queue, 81)} {
		if int(ne.Uint32(msg)) != len(msg) || be.Uint16(msg[18:]) != queue {
			t.Fatal("header")
		}
	}
	v := acceptPacket(queue, 81)
	if ne.Uint16(v[4:]) != 0x301 || ne.Uint16(v[22:]) != 2 || be.Uint32(v[24:]) != 1 || be.Uint32(v[28:]) != 81 || len(v) != 32 {
		t.Fatal("verdict")
	}
	for _, tc := range []struct {
		hook byte
		dev  uint16
		data []byte
	}{{4, 6, req}, {0, 5, reply}} {
		b := nfMessage(0x300, queue, 0)
		b = nfAttr(b, 1, []byte{0, 0, 0, 81, 8, 0, tc.hook})
		b = nfAttr(b, 4, make([]byte, 16)) // NFQA_TIMESTAMP is not an interface
		b = nfAttr(b, tc.dev, []byte{0, 0, 0, 5})
		b = nfAttr(b, 10, tc.data)
		for _, n := range []int{len(b), len(b) - 2} {
			b = b[:n]
			ne.PutUint32(b, uint32(n))
			if id, packet, ok := queuedPacket(b, queue, 5); !ok || id != 81 || !bytes.Equal(packet, tc.data) {
				t.Fatal("payload", tc.hook, n)
			}
			if id, packet, ok := queuedPacket(b, queue, 6); !ok || id != 81 || packet != nil {
				t.Fatal("wrong WAN")
			}
			if _, _, ok := queuedPacket(b, queue+1, 5); ok {
				t.Fatal("foreign queue")
			}
		}
		for i := 0; i < len(b); i++ {
			if i >= 4 {
				ne.PutUint32(b, uint32(i))
			}
			if _, packet, _ := queuedPacket(b[:i], queue, 5); packet != nil {
				t.Fatal("truncated", i)
			}
		}
		ne.PutUint32(b, uint32(len(b)))
		for _, size := range []uint16{0, 3, 6, 65535} {
			ne.PutUint16(b[20:], size)
			if _, _, ok := queuedPacket(b, queue, 5); ok {
				t.Fatal("bad header", size)
			}
		}
	}
}

func TestDirectGuard(t *testing.T) {
	m, f, results := wanRig(t)
	results[wanRouteCmd] += "\n11.0.0.0/29 via 192.0.2.7 dev wan0\n11.0.1.1 dev wan0"
	p, _, e := m.sys.discover(context.Background(), m.status.Config)
	if e != "" {
		t.Fatal(e)
	}
	body := rules(p, testOwner, 55444)
	for _, want := range []string{"11.0.0.0/29 return", "11.0.1.1 return", "ct original ip saddr @active", "@ll,48,48 0x020000000002", "ip saddr . ether saddr @bindings", "limit rate 8/second", "ct status snat", "ct status dnat", signature, "queue num 55444 bypass"} {
		if !strings.Contains(body, want) {
			t.Fatal(want)
		}
	}
	if strings.Contains(body, "mark set") || strings.Contains(body, "2112a442") || strings.Count(body, "queue num") != 2 {
		t.Fatal("scope")
	}
	m.tick(context.Background(), time.Now())
	if m.status.Reason != "queue" || f.installed {
		t.Fatal("missing queue went unnoticed")
	}
	m.fw.openQueue = func(Path) (directQueue, string) { return nil, "direct" }
	m.tick(context.Background(), time.Now())
	if m.status.Reason != "direct" || f.installed {
		t.Fatal(m.status)
	}
}

func TestDirectSettings(t *testing.T) {
	m, _ := rig(t)
	const cfg = `{"revision":7,"enabled":true,"autostart":true,"devices":[],"allLAN":true`
	const fields = `,"mode":"direct","profile":"GENERAL"`
	for _, extra := range []string{"", fields, `,"mode":"direct"`, `,"profile":"auto"`, `,"mode":null,"profile":"auto"`, `,"mode":"direct","profile":""`, `,"mode":"direct","profile":"EXP"`, `,"mode":"direct","profile":false`, `,"mode":"DIRECT","profile":"auto"`} {
		wire := []byte(`{"action":"apply","settings":` + cfg + extra + "}}")
		if action, _ := decodeRequest(wire); (action == "apply") != (extra == fields) {
			t.Fatal("request", extra)
		}
		if err := os.WriteFile(m.file, []byte(cfg+extra+`,"boot":"old"}`), 0600); err != nil {
			t.Fatal(err)
		}
		old, err := loadSettings(m.file, "new")
		if extra == "" {
			if err != nil || !old.Enabled || old.Mode != "vpn" || old.Profile != "auto" {
				t.Fatal("migration", old)
			}
		} else if extra == fields {
			if err != nil || !old.Enabled || old.Mode != "direct" || old.Profile != "GENERAL" {
				t.Fatal("direct reload", old)
			}
		} else if err == nil {
			t.Fatal("accepted invalid disk config", extra)
		}
	}
}
