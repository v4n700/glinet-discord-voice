// Offline integration probe. Each endpoint can only transmit on a lab veth.
// The TLS peers exchange the bytes captured after routing and SNAT.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	labLAN    = "192.168.9.2"
	labWAN    = "192.0.2.2"
	labServer = "11.0.0.1"
)

var order = binary.BigEndian

// Separate tuples avoid reusing conntrack state across profiles. For TLS,
// HTTP and QUIC all hostnames deliberately share the same destination IP.
type wire struct {
	wan, lan       receiver
	client, server uint16
}

func transportChecksum(ip []byte) uint16 {
	length := len(ip) - 20
	buf := append([]byte{}, ip[12:20]...)
	buf = append(buf, 0, ip[9], byte(length>>8), byte(length))
	return checksum(append(buf, ip[20:]...))
}

func (w wire) inject(reply bool, proto byte, body []byte) {
	from, to, src, dst := "source", "br-lan", labLAN, labServer
	sport, dport := w.client, w.server
	if reply {
		from, to, src, dst = "wanpeer", "wan0", labServer, labWAN
		sport, dport = dport, sport
	}
	tx, err := net.InterfaceByName(from)
	check(err)
	rx, err := net.InterfaceByName(to)
	check(err)
	frame := make([]byte, 34+len(body))
	copy(frame, rx.HardwareAddr)
	copy(frame[6:], tx.HardwareAddr)
	order.PutUint16(frame[12:], 0x0800)
	ip := frame[14:]
	ip[0], ip[6], ip[8], ip[9] = 0x45, 0x40, 48, proto
	order.PutUint16(ip[2:], uint16(len(ip)))
	copy(ip[12:], net.ParseIP(src).To4())
	copy(ip[16:], net.ParseIP(dst).To4())
	order.PutUint16(ip[10:], checksum(ip[:20]))
	copy(ip[20:], body)
	order.PutUint16(ip[20:], sport)
	order.PutUint16(ip[22:], dport)
	sum := transportChecksum(ip)
	if proto == syscall.IPPROTO_TCP {
		order.PutUint16(ip[36:], sum)
	} else {
		if sum == 0 {
			sum = 0xffff
		}
		order.PutUint16(ip[26:], sum)
	}
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	check(err)
	defer syscall.Close(fd)
	check(syscall.Sendto(fd, frame, 0, &syscall.SockaddrLinklayer{Ifindex: tx.Index, Protocol: 8}))
}

func (w wire) receive(reply bool, proto byte) []byte {
	peer, src, dst, sport, dport := w.wan, labWAN, labServer, w.client, w.server
	if reply {
		peer, src, dst, sport, dport = w.lan, labServer, labLAN, w.server, w.client
	}
	frame := make([]byte, 2048)
	n, _, err := syscall.Recvfrom(peer.fd, frame, 0)
	check(err)
	if n < 42 || !bytes.Equal(frame[:6], peer.mac) || order.Uint16(frame[12:]) != 0x0800 {
		panic(fmt.Sprintf("unexpected frame len=%d mac=%x", n, frame[:6]))
	}
	ip := frame[14:n]
	if ip[0] != 0x45 || ip[9] != proto || int(order.Uint16(ip[2:])) != len(ip) ||
		net.IP(ip[12:16]).String() != src || net.IP(ip[16:20]).String() != dst ||
		order.Uint16(ip[20:]) != sport || order.Uint16(ip[22:]) != dport ||
		checksum(ip[:20]) != 0 || transportChecksum(ip) != 0 {
		panic(fmt.Sprintf("wrong translated packet, protocol %d %s:%d to %s:%d, received %x", proto, src, sport, dst, dport, ip[:28]))
	}
	return ip[20:]
}

// Pin the captured patterns independently of the files inside the IPK.
const (
	googleTLS  = "936c2bee4cfb80aa3c426b2dcbcc834b3fbcd1adb17172959dc569c73a14275c"
	googleTLS3 = "05e92aa4d8648b0a9ed29cbab02cb9ac495cb84c07b321715207c13c80489cbc"
	double4pda = "44d2dd700846531607440d61ab6a6cb2a8a383a3ee384235b3866d768a45d418"
	sferumTLS  = "e6dd8d724eecc6a7340bf64e2ebec81c60bc4e078c6f702b4b6ba9bf184180ad"
	stun2      = "b7c2497496039c541f7337ac8536813f0a1cf52363ab2faa5213b7816d458813"
)

func expectBlob(data []byte, want string) {
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want {
		panic(fmt.Sprintf("unexpected blob len=%d digest=%s want=%s", len(data), got, want))
	}
}

type split struct {
	overlap int
	pattern string
	extra   []string
}

type stream struct {
	wire
	mu                     sync.Mutex
	clientNext, serverNext uint32
	first                  split
}

// The two synthetic peers advertise TCP timestamps, allowing us to check
// ALT11's additional packets separately from the original stream.
func (s *stream) transfer(reply bool, flags byte, data []byte) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	next, ack, ts, echo := &s.clientNext, s.serverNext, uint32(900100), uint32(700100)
	if reply {
		next, ack, ts, echo = &s.serverNext, s.clientNext, echo, ts
	}
	if flags&0x10 == 0 {
		ack, echo = 0, 0
	}
	seq := *next
	tcp := make([]byte, 32)
	order.PutUint32(tcp[4:], seq)
	order.PutUint32(tcp[8:], ack)
	tcp[12], tcp[13] = 0x80, flags
	order.PutUint16(tcp[14:], 32768)
	copy(tcp[20:], []byte{1, 1, 8, 10})
	order.PutUint32(tcp[24:], ts)
	order.PutUint32(tcp[28:], echo)
	s.inject(reply, syscall.IPPROTO_TCP, append(tcp, data...))
	*next += uint32(len(data))
	if flags&2 != 0 {
		*next += 1
	}
	read := func(pos, wantAck, stamp uint32) []byte {
		packet := s.receive(reply, syscall.IPPROTO_TCP)
		if len(packet) < 32 || order.Uint32(packet[4:]) != pos || order.Uint32(packet[8:]) != wantAck ||
			!bytes.Equal(packet[12:16], tcp[12:16]) || !bytes.Equal(packet[20:24], tcp[20:24]) ||
			order.Uint32(packet[24:]) != stamp || order.Uint32(packet[28:]) != echo {
			panic(fmt.Sprintf("TCP seq=%d ack=%d flags=%x ts=%d received len=%d header=%x", pos, wantAck, flags, stamp, len(packet), packet[:min(32, len(packet))]))
		}
		return packet[32:]
	}
	var got []byte
	if !reply && len(data) > 0 && s.first.overlap != 0 {
		p := s.first
		s.first = split{}
		for _, digest := range p.extra {
			for range 8 {
				expectBlob(read(seq, ack, ts-600000), digest)
			}
		}
		cuts := []int{1}
		if p.pattern == googleTLS3 {
			// ALT11's download profile splits at sld, sld+3 and endhost-1.
			for range 7 {
				if !bytes.Equal(read(seq-10000, ack-66000, ts), []byte{0, 0, 0, 0}) {
					panic("expected four zero bytes")
				}
			}
			for range 6 {
				fake := read(seq-10000, ack-66000, ts)
				if len(fake) < 6 || fake[0] != 22 || fake[5] != 1 || !bytes.Contains(fake, []byte("www.google.com")) {
					panic("unexpected synthetic download ClientHello")
				}
			}
			sld := bytes.Index(data, []byte("discordapp.net"))
			if sld <= 0 {
				panic("missing download hostname")
			}
			cuts = []int{sld, sld + 3, sld + len("discordapp.net") - 1}
		}
		first := read(seq-uint32(p.overlap), ack, ts)
		if len(first) != p.overlap+cuts[0] {
			panic(fmt.Sprintf("unexpected first split length %d", len(first)))
		}
		expectBlob(first[:p.overlap], p.pattern)
		got = first[p.overlap:]
		for _, cut := range cuts {
			if len(got) != cut {
				panic("wrong TCP segment boundary")
			}
			got = append(got, read(seq+uint32(cut), ack, ts)...)
		}
	} else {
		got = read(seq, ack, ts)
	}
	if !bytes.Equal(got, data) {
		panic("changed TCP stream")
	}
	return got
}

func (w wire) connect(profile, host string) *stream {
	fmt.Printf("Checking %s %s:%d\n", profile, host, w.server)
	s := &stream{wire: w, clientNext: 123456, serverNext: 654321}
	switch {
	case profile == "off" || host == "other.example":
	case host == "stable.dl2.discordapp.net":
		s.first = split{681, googleTLS, nil}
		if profile == "ALT11" {
			s.first = split{600, googleTLS3, nil}
		}
	case w.server == 8443:
		s.first = split{681, googleTLS, nil}
		if profile == "ALT11" {
			s.first.extra = []string{googleTLS}
		}
	case profile == "ALT11":
		s.first = split{661, sferumTLS, []string{sferumTLS}}
		if w.server == 443 {
			s.first.extra = []string{stun2, sferumTLS}
		}
	default:
		s.first = split{568, double4pda, nil}
	}
	s.transfer(false, 0x02, nil)
	s.transfer(true, 0x12, nil)
	s.transfer(false, 0x10, nil)
	return s
}

type streamEnd struct {
	net.Conn
	flow  *stream
	reply bool
}

func (e streamEnd) Write(data []byte) (int, error) {
	return e.Conn.Write(e.flow.transfer(e.reply, 0x18, data))
}

func (w wire) checkTLS(profile, host string) {
	flow := w.connect(profile, host)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	now := time.Now()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	check(err)
	cert, err := x509.ParseCertificate(der)
	check(err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	check(a.SetDeadline(now.Add(15 * time.Second)))
	check(b.SetDeadline(now.Add(15 * time.Second)))
	client := tls.Client(streamEnd{a, flow, false}, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
	server := tls.Server(streamEnd{b, flow, true}, &tls.Config{SessionTicketsDisabled: true, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	check(client.Handshake())
	check(<-done)
	if server.ConnectionState().ServerName != host {
		panic("wrong SNI")
	}
	for _, pair := range [][2]*tls.Conn{{client, server}, {server, client}} {
		msg := []byte("lab TLS application data")
		go func() { _, err := pair[0].Write(msg); done <- err }()
		got := make([]byte, len(msg))
		_, err = io.ReadFull(pair[1], got)
		check(err)
		check(<-done)
		if !bytes.Equal(msg, got) {
			panic("wrong TLS application data")
		}
	}
	fmt.Printf("PASS %s TLS 1.3 %s:%d, verified certificate and bidirectional application data\n", profile, host, w.server)
}

// Produce only our own client packet, using Go's TLS stack and the QUIC v1
// Initial format from RFC 9000 §17.2.2 and RFC 9001 §§5.2–5.4. The packet
// number is zero. No capture, account or external connection is involved.
func quicInitial(host string) []byte {
	var dcid, scid [8]byte
	_, err := rand.Read(dcid[:])
	check(err)
	_, err = rand.Read(scid[:])
	check(err)
	q := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		ServerName: host, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}})
	defer q.Close()
	q.SetTransportParameters(append([]byte{0x0f, 8}, scid[:]...)) // initial_source_connection_id
	check(q.Start(context.Background()))
	event := q.NextEvent()
	if event.Kind != tls.QUICWriteData || event.Level != tls.QUICEncryptionLevelInitial {
		panic("missing QUIC ClientHello")
	}
	salt := []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	initial, err := hkdf.Extract(sha256.New, dcid[:], salt)
	check(err)
	expand := func(secret []byte, label string, n int) []byte {
		name := "tls13 " + label
		info := string([]byte{0, byte(n), byte(len(name))}) + name + "\x00"
		out, err := hkdf.Expand(sha256.New, secret, info, n)
		check(err)
		return out
	}
	client := expand(initial, "client in", 32)
	block, err := aes.NewCipher(expand(client, "quic key", 16))
	check(err)
	protector, err := cipher.NewGCM(block)
	check(err)
	header := append([]byte{0xc3, 0, 0, 0, 1, 8}, dcid[:]...)
	header = append(append(header, 8), scid[:]...)
	header = append(header, 0) // empty token
	header = order.AppendUint16(header, 0x4000|uint16(1200-len(header)-2))
	header = order.AppendUint32(header, 0)
	plain := make([]byte, 1200-len(header)-protector.Overhead())
	plain[0] = 6 // CRYPTO at offset 0, followed by PADDING to one datagram
	order.PutUint16(plain[2:], 0x4000|uint16(len(event.Data)))
	if copy(plain[4:], event.Data) != len(event.Data) {
		panic("oversized QUIC ClientHello")
	}
	packet := append(header, protector.Seal(nil, expand(client, "quic iv", 12), plain, header)...)
	hp, err := aes.NewCipher(expand(client, "quic hp", 16))
	check(err)
	var mask [16]byte
	hp.Encrypt(mask[:], packet[len(header):])
	packet[0] ^= mask[0] & 0x0f
	for i := range 4 {
		packet[len(header)-4+i] ^= mask[1+i]
	}
	return packet
}

func (w wire) checkQUIC(profile, host string) []byte {
	fmt.Printf("Checking %s QUIC/443 %s\n", profile, host)
	data := quicInitial(host)
	udp := make([]byte, 8)
	order.PutUint16(udp[4:], uint16(len(udp)+len(data)))
	w.inject(false, syscall.IPPROTO_UDP, append(udp, data...))
	read := func() []byte {
		packet := w.receive(false, syscall.IPPROTO_UDP)
		if int(order.Uint16(packet[4:])) != len(packet) {
			panic("wrong UDP length")
		}
		return packet[8:]
	}
	if host == "discord.com" {
		switch profile {
		case "GENERAL":
			for range 6 {
				expectBlob(read(), "f4589c57749f956bb30538197a521d7005f8b0a8723b4707e72405e51ddac50a")
			}
		case "ALT", "ALT11":
			for range 4 {
				expectBlob(read(), "0a396c1cc4114927e543a708cb674cffcf8d88147df5f4871fd7d83d4a3fc1cd")
			}
			expectBlob(read(), "790ebc8b60f2cf0c84ba6ed3c8ab2573353e4771fb44cb43185b7ef9ba372ce8")
			if profile == "ALT11" {
				data = append(data, make([]byte, 32)...)
			} else if !bytes.Equal(read(), data) {
				// ALT's send:repeats=1 emits one additional intact Initial.
				panic("wrong duplicate QUIC Initial")
			}
		}
	}
	got := read()
	if !bytes.Equal(got, data) {
		panic(fmt.Sprintf("QUIC expected %d bytes, received %d", len(data), len(got)))
	}
	fmt.Printf("PASS %s QUIC v1 Initial %s, final datagram %d bytes\n", profile, host, len(got))
	return got
}

// Synthetic header-only responses exercise correlation, not an HTTP/3 session.
func (w wire) quicReply(request []byte, kind string) {
	reply := make([]byte, 1200)
	copy(reply, request[:23])
	copy(reply[6:14], request[15:23])
	copy(reply[15:23], request[6:14])
	switch kind {
	case "retry":
		reply[0] = 0xf0
	case "version":
		clear(reply[1:5])
	case "unrelated":
		reply[6] ^= 1
	case "matching":
	default:
		panic(kind)
	}
	udp := make([]byte, 8)
	order.PutUint16(udp[4:], uint16(len(udp)+len(reply)))
	w.inject(true, syscall.IPPROTO_UDP, append(udp, reply...))
	if !bytes.Equal(w.receive(true, syscall.IPPROTO_UDP)[8:], reply) {
		panic("modified QUIC response")
	}
}

func (w wire) checkDiscovery(profile string, host byte) {
	dst := fmt.Sprintf("11.0.0.%d", host)
	data := sendTo(2, "discovery", host)
	if profile != "off" {
		for range 6 {
			w.wan.expect(labWAN, dst, 42123, 19335, 1200, nil)
		}
	}
	w.wan.expect(labWAN, dst, 42123, 19335, len(data), data)
	reply := sendTo(2, "wan-reply", host)
	w.lan.expect(dst, labLAN, 19335, 40123, len(reply), reply)
	for _, c := range []struct {
		client byte
		kind   string
		port   uint16
	}{
		{2, "media", 42123},
		{2, "wan-stun", 42123},
		{2, "invalid", 42123},
		{2, "changed-mac", 42123},
		{3, "discovery", 42124},
	} {
		host++
		data = sendTo(c.client, c.kind, host)
		w.wan.expect(labWAN, fmt.Sprintf("11.0.0.%d", host), c.port, 19335, len(data), data)
	}
	fmt.Printf("PASS %s Discovery with translated port and reply, ordinary UDP, STUN, malformed and unselected clients unchanged\n", profile)
}

// Emulate a path that times out for GENERAL through ALT10. Never answer
// these handshakes. Use local TLS for the first successful one and its retry.
func checkTLSSelection() {
	a, b := net.Pipe()
	check(a.SetDeadline(time.Now().Add(4 * time.Second)))
	done := make(chan error, 1)
	go func() {
		c := tls.Client(a, &tls.Config{ServerName: "discord.com", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
		done <- c.Handshake()
	}()
	buf := make([]byte, 1500)
	n, err := b.Read(buf)
	check(err)
	b.Close()
	a.Close()
	if <-done == nil || n < 6 || buf[0] != 22 || buf[5] != 1 || int(order.Uint16(buf[3:]))+5 != n {
		panic("missing isolated ClientHello")
	}
	attempt := func(i int, respond bool) {
		wan, lan := listenPeer("wanpeer"), listenPeer("source")
		defer syscall.Close(wan.fd)
		defer syscall.Close(lan.fd)
		w := wire{wan, lan, uint16(45000 + i), 443}
		if respond {
			w.checkTLS("ALT11", "discord.com")
			return
		}
		s := w.connect("unanswered", "discord.com")
		tcp := make([]byte, 32)
		order.PutUint32(tcp[4:], s.clientNext)
		order.PutUint32(tcp[8:], s.serverNext)
		tcp[12], tcp[13] = 0x80, 0x18
		order.PutUint16(tcp[14:], 32768)
		copy(tcp[20:], []byte{1, 1, 8, 10})
		order.PutUint32(tcp[24:], 900100)
		order.PutUint32(tcp[28:], 700100)
		w.inject(false, syscall.IPPROTO_TCP, append(tcp, buf[:n]...))
		// Confirm that the attempt left the router. No server reply follows.
		w.receive(false, syscall.IPPROTO_TCP)
	}
	for i := 0; i < 12; i++ {
		attempt(i, i == 11)
		time.Sleep(3500 * time.Millisecond)
	}
	attempt(12, true)
	fmt.Println("PASS TLS auto reaches ALT11 after 11 unanswered handshakes and retains ALT11 after success")
}

func checkEngine(profile string) {
	wan, lan := listenPeer("wanpeer"), listenPeer("source")
	defer syscall.Close(wan.fd)
	defer syscall.Close(lan.fd)
	index := map[string]byte{"GENERAL": 1, "ALT11": 2, "off": 3, "auto": 4}[profile]
	port := uint16(44000) + 100*uint16(index)
	flow := func(server uint16) wire {
		port++
		return wire{wan, lan, port, server}
	}
	first := profile
	if profile == "auto" {
		first = "GENERAL"
	}
	flow(8443).checkTLS(first, "discord.media")
	flow(443).checkTLS(first, "discord.com")
	flow(443).checkTLS(first, "stable.dl2.discordapp.net")
	flow(443).checkTLS(first, "other.example")
	http := flow(80).connect(first, "discord.com")
	http.transfer(false, 0x18, []byte("GET / HTTP/1.1\r\nHost: discord.com\r\n\r\n"))
	http.transfer(true, 0x18, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"))
	fmt.Printf("PASS %s HTTP/80 by Host and response\n", first)
	initial := flow(443)
	payload := initial.checkQUIC(first, "discord.com")
	flow(443).checkQUIC(first, "other.example")
	if profile == "auto" {
		for _, kind := range []string{"retry", "version", "unrelated"} {
			initial.quicReply(payload, kind)
		}
		time.Sleep(4 * time.Second)
		second := flow(443)
		second.quicReply(second.checkQUIC("ALT", "discord.com"), "matching")
		flow(443).checkTLS("GENERAL", "discord.com")
		time.Sleep(4 * time.Second)
		flow(443).checkQUIC("ALT", "discord.com")
		fmt.Println("PASS auto QUIC ignores Retry, version negotiation and wrong CID, advances to ALT and retains after matching header, TLS remains GENERAL")
	} else {
		flow(19335).checkDiscovery(profile, index*10)
	}
	if _, _, err := syscall.Recvfrom(wan.fd, make([]byte, 2048), 0); err != syscall.EAGAIN {
		panic(fmt.Sprintf("unexpected extra WAN packet or socket error %v", err))
	}
}
