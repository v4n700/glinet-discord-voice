package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"syscall"
	"time"
)

// Only the far ends of the isolated VM's veth pairs are observed. Nothing
// here runs on the router or records user traffic.
type receiver struct {
	fd  int
	mac net.HardwareAddr
}

func listenPeer(name string) receiver {
	peer, err := net.InterfaceByName(name)
	check(err)
	const ipv4 = 8 // htons(ETH_P_IP) on little-endian ARM64.
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	check(err)
	check(syscall.Bind(fd, &syscall.SockaddrLinklayer{Protocol: ipv4, Ifindex: peer.Index}))
	check(syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 1}))
	return receiver{fd, peer.HardwareAddr}
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) > 0 {
		sum += uint32(data[0]) << 8
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	return ^uint16(sum)
}

func (r receiver) expect(src, dst string, sport, dport uint16, size int, original []byte) {
	frame := make([]byte, 2048)
	n, _, err := syscall.Recvfrom(r.fd, frame, 0)
	check(err)
	get := binary.BigEndian.Uint16
	if n != 14+20+8+size || !bytes.Equal(frame[:6], r.mac) || get(frame[12:]) != 0x0800 {
		panic(fmt.Sprintf("wanted UDP payload %d, received frame size %d, destination MAC %x", size, n, frame[:6]))
	}
	ip := frame[14:n]
	udp := ip[20:]
	if ip[0] != 0x45 || ip[9] != 17 || checksum(ip[:20]) != 0 || int(get(ip[2:])) != len(ip) ||
		net.IP(ip[12:16]).String() != src || net.IP(ip[16:20]).String() != dst ||
		get(udp) != sport || get(udp[2:]) != dport || int(get(udp[4:])) != len(udp) {
		panic(fmt.Sprintf("wrong IPv4/UDP header %x", ip[:28]))
	}
	if get(udp[6:]) != 0 {
		pseudo := append([]byte{}, ip[12:20]...)
		pseudo = append(pseudo, 0, 17, udp[4], udp[5])
		if checksum(append(pseudo, udp...)) != 0 {
			panic("invalid UDP checksum")
		}
	}
	if original != nil && !bytes.Equal(udp[8:], original) {
		panic("modified original payload")
	}
	if original == nil {
		// Check the actual data received on the peer, independently of the
		// profile selection and counters in the service.
		want := map[int]string{
			1200: "2fe18b3bd20807d36704d0b072092ee49ae84edca907a4420ab9a0f0f28fddcf",
			1250: "0a396c1cc4114927e543a708cb674cffcf8d88147df5f4871fd7d83d4a3fc1cd",
		}
		if get(udp[6:]) == 0 || fmt.Sprintf("%x", sha256.Sum256(udp[8:])) != want[size] {
			panic("unexpected additional datagram")
		}
	}
}

func checkWAN(mode string) {
	wan := listenPeer("wanpeer")
	defer syscall.Close(wan.fd)
	lan := listenPeer("source")
	defer syscall.Close(lan.fd)
	const outside = "192.0.2.2"
	general := []int{1200, 1200, 1200, 1200, 1200, 1200}
	alt := []int{1200, 1200, 1200, 1200, 1200, 1200, 1250, 1250, 1250}
	connect := func(host byte, sizes []int, answer bool) {
		server := fmt.Sprintf("11.0.0.%d", host)
		data := sendTo(2, "discovery", host)
		for _, size := range sizes {
			wan.expect(outside, server, 42123, 19335, size, nil)
		}
		wan.expect(outside, server, 42123, 19335, len(data), data)
		if answer {
			reply := sendTo(2, "wan-reply", host)
			lan.expect(server, "192.168.9.2", 19335, 40123, len(reply), reply)
		}
	}
	switch mode {
	case "fixed":
		connect(5, general, false)
		time.Sleep(4 * time.Second)
		connect(4, general, true)
	case "auto":
		connect(5, general, false)
		time.Sleep(4 * time.Second)
		connect(4, alt, true)
		time.Sleep(4 * time.Second)
		connect(6, alt, true)
	case "plain":
		connect(1, nil, false)
	case "direct":
		connect(1, general, true)
		fmt.Println("PASS six additional packets before intact Discovery, same translated IPv4 and ports")
		fmt.Println("PASS return packet delivered to the original LAN client and port")
		for _, test := range []struct {
			client, host byte
			kind         string
			port         uint16
		}{
			{2, 1, "media", 42123},
			{2, 2, "wan-stun", 42123},
			{2, 3, "invalid", 42123},
			{3, 1, "discovery", 42124},
			{2, 1, "changed-mac", 42123},
		} {
			data := sendTo(test.client, test.kind, test.host)
			wan.expect(outside, fmt.Sprintf("11.0.0.%d", test.host), test.port, 19335, len(data), data)
		}
	}
	if _, _, err := syscall.Recvfrom(wan.fd, make([]byte, 2048), 0); err != syscall.EAGAIN {
		panic(fmt.Sprintf("unexpected extra WAN packet or socket error %v", err))
	}
	switch mode {
	case "auto":
		fmt.Println("PASS GENERAL timeout, ALT success and reuse for a new server")
	case "direct":
		fmt.Println("PASS media, STUN, malformed Discovery, unselected client and changed MAC unchanged")
	case "plain":
		fmt.Println("PASS only original Discovery after withdrawal")
	}
}
