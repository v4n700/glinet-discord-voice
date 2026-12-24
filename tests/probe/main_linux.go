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
func send(client byte, kind string) {
	src, dst := "source", "br-lan"
	source, target := []byte{192, 168, 9, client}, []byte{11, 0, 0, 1}
	srcPort, dstPort := uint16(40123), uint16(19335)
	if kind == "reply" {
		src, dst = "server", "wgclient1"
		source, target = target, source
		srcPort, dstPort = dstPort, srcPort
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
	frame := make([]byte, 14+20+82)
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
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(ip[i:]))
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	put(ip[10:], ^uint16(sum))
	udp := ip[20:]
	put(udp, srcPort)
	put(udp[2:], dstPort)
	put(udp[4:], 82)
	put(udp[8:], 1)
	put(udp[10:], 70)
	udp[14] = 42
	switch kind {
	case "media", "reply":
		udp[8] = 0x80
	case "invalid":
		udp[79] = 8
	case "stun":
		binary.BigEndian.PutUint32(udp[12:], 0x2112a442)
		put(udp[10:], 54)
	}
	fd, e := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, 0)
	check(e)
	defer syscall.Close(fd)
	check(syscall.Sendto(fd, frame, 0, &syscall.SockaddrLinklayer{Ifindex: from.Index, Protocol: 8}))
	time.Sleep(20 * time.Millisecond)
}
