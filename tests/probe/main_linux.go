// ARM64 lab client. Only operates inside the isolated test initramfs.
package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	if _, err := os.Stat("/lab.cpio.marker"); err != nil {
		panic("not a lab")
	}
	if len(os.Args) == 2 {
		switch os.Args[1] {
		case "engine-tls-selection":
			checkTLSSelection()
			return
		case "engine-catalog":
			checkCatalog()
			return
		case "direct", "plain", "auto", "fixed":
			checkWAN(os.Args[1])
			return
		case "engine-GENERAL", "engine-ALT11", "engine-auto", "engine-off":
			checkEngine(os.Args[1][len("engine-"):])
			return
		}
		c, err := net.DialTimeout("unix", "/var/run/glinet-discord-voice/panel.sock", time.Second)
		check(err)
		defer c.Close()
		c.SetDeadline(time.Now().Add(14 * time.Second))
		_, err = fmt.Fprintln(c, os.Args[1])
		check(err)
		s, err := bufio.NewReader(c).ReadString('\n')
		check(err)
		fmt.Print(s)
		return
	}
	// Fixed packet cases, from the two ends of the lab veth pairs.
	send(2, "invalid")
	send(2, "stun")
	send(2, "private")
	send(2, "port")
	send(2, "discovery")
	send(3, "media")
	send(2, "media")
	send(2, "reply")
	send(3, "discovery")
	send(3, "media")
	send(3, "reply")
}
func send(client byte, kind string) []byte {
	return sendTo(client, kind, 1)
}

func sendTo(client byte, kind string, host byte) []byte {
	src, dst := "source", "br-lan"
	source, target := []byte{192, 168, 9, client}, []byte{11, 0, 0, host}
	srcPort, dstPort := uint16(40123), uint16(19335)
	if kind == "reply" {
		src, dst = "server", "wgclient1"
		source, target = target, source
		srcPort, dstPort = dstPort, srcPort
	}
	if kind == "wan-reply" {
		src, dst = "wanpeer", "wan0"
		source, target = target, []byte{192, 0, 2, 2}
		srcPort, dstPort = dstPort, 42123
	}
	if kind == "private" {
		target = []byte{10, 1, 1, 2}
	}
	if kind == "port" {
		dstPort = 19345
	}
	from, e := net.InterfaceByName(src)
	check(e)
	to, e := net.InterfaceByName(dst)
	check(e)
	mac := net.HardwareAddr{2, 0, 0, 0, 0, client}
	if kind == "changed-mac" {
		mac[5] = 4
	}
	if kind == "wan-reply" {
		mac = from.HardwareAddr
	}
	frame := make([]byte, 14+20+82)
	if kind == "wan-stun" {
		frame = frame[:14+20+8+20]
	}
	copy(frame, to.HardwareAddr)
	copy(frame[6:], mac)
	put := binary.BigEndian.PutUint16
	put(frame[12:], 0x0800)
	ip := frame[14:]
	ip[0] = 0x45
	ip[8] = 48
	ip[9] = 17
	put(ip[2:], uint16(len(ip)))
	copy(ip[12:], source)
	copy(ip[16:], target)
	put(ip[10:], checksum(ip[:20]))
	udp := ip[20:]
	put(udp, srcPort)
	put(udp[2:], dstPort)
	put(udp[4:], uint16(len(udp)))
	put(udp[8:], 1)
	put(udp[10:], 70)
	udp[14] = 42
	switch kind {
	case "media", "reply":
		udp[8] = 0x80
	case "wan-reply":
		put(udp[8:], 2)
		copy(udp[16:80], "192.0.2.2")
		put(udp[80:], 42123)
	case "invalid":
		udp[79] = 8
	case "stun":
		binary.BigEndian.PutUint32(udp[12:], 0x2112a442)
		put(udp[10:], 54)
	case "wan-stun":
		binary.BigEndian.PutUint32(udp[12:], 0x2112a442)
		put(udp[10:], 0)
		udp[16] = 42
	}
	fd, e := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	check(e)
	defer syscall.Close(fd)
	check(syscall.Sendto(fd, frame, 0, &syscall.SockaddrLinklayer{Ifindex: from.Index, Protocol: 8}))
	time.Sleep(20 * time.Millisecond)
	return udp[8:]
}
