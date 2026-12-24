package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Switch profiles through the same local control socket as the panel. Keep
// manifest values in JSON and never pass them to a shell.
func applyCatalogProfile(name string, revision int) {
	c, err := net.DialTimeout("unix", "/var/run/glinet-discord-voice/panel.sock", time.Second)
	check(err)
	defer c.Close()
	check(c.SetDeadline(time.Now().Add(14 * time.Second)))
	check(json.NewEncoder(c).Encode(map[string]any{
		"action": "apply",
		"settings": map[string]any{
			"profile": name, "mode": "zapret", "revision": revision, "allLAN": false,
			"enabled": true, "autostart": false, "devices": []string{"02:00:00:00:00:02"},
		},
	}))
	var status struct {
		State, Reason, Error, Iface string
		Config                      struct {
			Mode, Profile string
			Revision      int
		}
	}
	check(json.NewDecoder(c).Decode(&status))
	if status.State != "active" || status.Error != "" || status.Iface != "wan0" || status.Config.Mode != "zapret" ||
		status.Config.Profile != name || status.Config.Revision != revision+1 {
		panic(fmt.Sprintf("apply %q returned %+v", name, status))
	}
	// The disposable lab has no other NFQUEUE consumers. Each switch must
	// leave just the manager and a single worker on the two related queues.
	table, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
	check(err)
	rows := strings.Split(strings.TrimSpace(string(table)), "\n")
	if len(rows) != 2 {
		panic(fmt.Sprintf("unexpected queues %q", table))
	}
	var ids [2]int
	for i, row := range rows {
		ids[i], err = strconv.Atoi(strings.Fields(row)[0])
		check(err)
	}
	if ids[0]^ids[1] != 0x8000 {
		panic("stale worker queue")
	}
}

func discoverySamples() map[string][]byte {
	samples := map[string][]byte{}
	for name, digest := range map[string]string{
		"ACTIVE_DISCORD": "2fe18b3bd20807d36704d0b072092ee49ae84edca907a4420ab9a0f0f28fddcf",
		"quic_google2":   "0a396c1cc4114927e543a708cb674cffcf8d88147df5f4871fd7d83d4a3fc1cd",
		"quic_google3":   "790ebc8b60f2cf0c84ba6ed3c8ab2573353e4771fb44cb43185b7ef9ba372ce8",
		"stun":           "9cd5469309780ca56c0bd97266524a48c7ee529d02c3179cfecb20b260a59641",
	} {
		data, err := os.ReadFile("/usr/libexec/glinet-discord-voice/" + name + ".bin")
		check(err)
		expectBlob(data, digest)
		samples[name] = data
	}
	return samples
}

func catalogDiscovery(wan, lan receiver, host byte, name string, actions []string, samples map[string][]byte) {
	server := fmt.Sprintf("11.0.0.%d", host)
	request := sendTo(2, "discovery", host)
	count := 0
	for _, action := range actions {
		// EXP's length adjustment only covers 1200–1300-byte datagrams.
		if name == "EXP" && action == "udplen:increment=32:min=1200:max=1300" && len(request) == 74 {
			continue
		}
		arg, ok := strings.CutPrefix(action, "fake:blob=")
		blob, repeat, explicit := strings.Cut(arg, ":repeats=")
		data := samples[blob]
		if !ok || data == nil {
			panic("unknown Discovery action " + action)
		}
		n := 1
		if explicit {
			var err error
			n, err = strconv.Atoi(repeat)
			check(err)
		}
		if n < 1 || count+n > 10 {
			panic("unexpected Discovery repeat count")
		}
		for range n {
			wan.expect(labWAN, server, 42123, 19335, len(data), data)
		}
		count += n
	}
	if count == 0 {
		panic("empty Discovery profile")
	}
	wan.expect(labWAN, server, 42123, 19335, len(request), request)
	reply := sendTo(2, "wan-reply", host)
	lan.expect(server, labLAN, 19335, 40123, len(reply), reply)
	// Give delayed duplicates a chance to surface and verify ordinary media
	// on this exact tuple is passed without a second invocation.
	media := sendTo(2, "media", host)
	wan.expect(labWAN, server, 42123, 19335, len(media), media)
	for _, r := range []receiver{wan, lan} {
		if _, _, err := syscall.Recvfrom(r.fd, make([]byte, 2048), syscall.MSG_DONTWAIT); err != syscall.EAGAIN {
			panic(fmt.Sprintf("unexpected extra datagram or socket error %v", err))
		}
	}
	fmt.Printf("PASS catalog %s, %d verified samples, single translated Discovery, reply and media\n", name, count)
}

func checkCatalog() {
	f, err := os.Open("/engine.json")
	check(err)
	defer f.Close()
	// Decode object keys in manifest order, not Go map iteration order.
	dec := json.NewDecoder(f)
	open, err := dec.Token()
	check(err)
	if open != json.Delim('{') {
		panic("invalid engine catalog")
	}
	wan, lan := listenPeer("wanpeer"), listenPeer("source")
	defer syscall.Close(wan.fd)
	defer syscall.Close(lan.fd)
	samples := discoverySamples()
	seen := map[string]bool{}
	for dec.More() {
		key, err := dec.Token()
		check(err)
		name := key.(string)
		index := len(seen)
		if seen[name] || index >= 24 || name == "auto" {
			panic("unexpected profile " + name)
		}
		seen[name] = true
		var plan struct{ Discovery []string }
		check(dec.Decode(&plan))
		fmt.Printf("Checking catalog %d/24 %s\n", index+1, name)
		applyCatalogProfile(name, 3+index)
		catalogDiscovery(wan, lan, byte(100+index), name, plan.Discovery, samples)
		if name == "ALT6" {
			// Its media and download splits match GENERAL. Exercise both
			// through live TLS peers with fresh source ports.
			wire{wan, lan, 45001, 8443}.checkTLS(name, "discord.media")
			wire{wan, lan, 45002, 443}.checkTLS(name, "stable.dl2.discordapp.net")
		}
	}
	end, err := dec.Token()
	check(err)
	if end != json.Delim('}') || len(seen) != 24 || !seen["EXP"] {
		panic("incomplete engine catalog")
	}
	fmt.Println("PASS all 24 fixed profiles including EXP, real Discovery after SNAT without duplicate processing")
}
