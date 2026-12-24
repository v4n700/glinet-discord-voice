package main

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// A single reader owns both descriptors. No traffic is received on the
// packet socket (protocol 0). Only nft-selected Discovery enters netlink.
type linuxQueue struct {
	worker      *engineWorker
	engineName  string
	id          uint16
	netlink, tx int
	dst         syscall.SockaddrLinklayer
	wan         [4]byte
	stop, done  chan struct{}
	mu          sync.Mutex
	selection   selection
	sent        uint64
	failure     string
}

func (q *linuxQueue) number() uint16 { return q.id }
func (q *linuxQueue) close()         { close(q.stop); <-q.done }
func (q *linuxQueue) status(c *Counters) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	c.Fakes, c.Profile, c.Confirmed = q.sent, profiles[q.selection.index].Name, q.selection.confirmed
	if q.worker != nil {
		if !q.worker.alive() {
			return "engine"
		}
		c.Profile = q.engineName
		if q.engineName == "auto" {
			var confirmed bool
			c.Engine, confirmed = q.worker.choices()
			c.Confirmed = c.Confirmed && confirmed
			c.Profile = c.Engine["Discovery"]
		}
	}
	return q.failure
}

func (q *linuxQueue) send(b []byte) error {
	return syscall.Sendto(q.netlink, b, syscall.MSG_DONTWAIT, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK})
}

func (q *linuxQueue) receive(buf []byte) ([]byte, error) {
	n, _, flags, addr, err := syscall.Recvmsg(q.netlink, buf, nil, 0)
	if err != nil {
		return nil, err
	}
	from, ok := addr.(*syscall.SockaddrNetlink)
	if !ok || from.Pid != 0 || from.Groups != 0 || flags&syscall.MSG_TRUNC != 0 {
		return nil, syscall.EINVAL
	}
	return buf[:n], nil
}

func (q *linuxQueue) configure(msg []byte) bool {
	if q.send(msg) != nil {
		return false
	}
	var buf [1024]byte
	b, err := q.receive(buf[:])
	ne := binary.NativeEndian
	return err == nil && len(b) >= 20 && ne.Uint16(b[4:]) == syscall.NLMSG_ERROR &&
		ne.Uint32(b[8:]) == ne.Uint32(msg[8:]) && ne.Uint32(b[16:]) == 0
}

func openDirectQueue(p Path) (directQueue, string) {
	dev, err := strconv.Atoi(p.Link)
	wan, e := netip.ParseAddr(p.WANIP)
	mac, m := net.ParseMAC(p.GatewayMAC)
	if err != nil || dev <= 0 || e != nil || !wan.Is4() || m != nil || len(mac) != 6 {
		return nil, "wan"
	}
	var token [2]byte
	if _, err := rand.Read(token[:]); err != nil {
		return nil, "queue"
	}
	q := &linuxQueue{
		id:  0xc000 | binary.BigEndian.Uint16(token[:]),
		wan: wan.As4(), selection: selectProfile(p.Profile),
		stop: make(chan struct{}), done: make(chan struct{}),
		dst: syscall.SockaddrLinklayer{Ifindex: dev, Protocol: 8, Halen: 6}, // htons(ETH_P_IP) on ARM64 LE
	}
	copy(q.dst.Addr[:], mac)
	q.netlink, err = syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_NETFILTER)
	if err != nil {
		return nil, "queue"
	}
	tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
	if syscall.Bind(q.netlink, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}) != nil ||
		syscall.SetsockoptTimeval(q.netlink, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv) != nil ||
		!q.configure(bindQueue(q.id)) || !q.configure(configureQueue(q.id)) {
		syscall.Close(q.netlink)
		return nil, "queue"
	}
	if p.Engine {
		q.worker = startEngine(p.Profile, q.id)
		if q.worker == nil {
			syscall.Close(q.netlink)
			return nil, "engine"
		}
		q.engineName = p.Profile
		// Native selection belongs to Lua. Go only validates Discovery replies.
		q.selection.fixed = true
		q.tx = -1
	} else {
		q.tx, err = syscall.Socket(syscall.AF_PACKET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			syscall.Close(q.netlink)
			return nil, "direct"
		}
	}
	go q.run()
	return q, ""
}

func (q *linuxQueue) run() {
	defer close(q.done)
	defer syscall.Close(q.netlink)
	if q.worker != nil {
		defer q.worker.close()
	} else {
		defer syscall.Close(q.tx)
	}
	failure := q.readPackets()
	q.mu.Lock()
	q.failure = failure
	q.mu.Unlock()
}

func (q *linuxQueue) readPackets() string {
	var buf [2048]byte
	paused := false
	var nextCheck time.Time
	for {
		select {
		case <-q.stop:
			return ""
		default:
		}
		start := time.Now()
		if q.worker != nil && !start.Before(nextCheck) {
			if !q.worker.healthy(q.id) {
				return "engine"
			}
			nextCheck = start.Add(time.Second)
		}
		b, err := q.receive(buf[:])
		now := time.Now()
		if err == syscall.EINTR {
			continue
		}
		if err == syscall.EAGAIN {
			paused = false
			q.mu.Lock()
			q.selection.expire(now)
			q.mu.Unlock()
			continue
		}
		if err != nil {
			return "queue"
		}
		id, ip, ok := queuedPacket(b, q.id, uint32(q.dst.Ifindex))
		if !ok {
			return "queue"
		}
		// After a long pause drain the backlog without sending stale samples.
		paused = paused || now.Sub(start) >= time.Second
		failure := ""
		relay := false
		select {
		case <-q.stop:
			paused = true
		default:
		}
		if !paused {
			q.mu.Lock()
			failure, relay = q.handle(ip, now)
			q.mu.Unlock()
		}
		// No drop verdict, including on an error sending the extra packets.
		verdict := acceptPacket(q.id, id)
		if relay && q.worker != nil && q.worker.alive() {
			// Hand off a fully validated, translated Discovery exactly once.
			// NF_QUEUE_NR | NF_VERDICT_FLAG_QUEUE_BYPASS if the child dies.
			verdict = packetVerdict(q.id, id, uint32(nativeQueue(q.id))<<16|0x8003)
		}
		if q.send(verdict) != nil {
			return "queue"
		}
		if failure != "" {
			return failure
		}
	}
}

func (q *linuxQueue) handle(ip []byte, now time.Time) (string, bool) {
	if isRequest(ip, q.wan) {
		p := q.selection.request(ip, now)
		if q.worker != nil {
			return "", true
		}
		// The real datagram is about to leave after SNAT. Send the fixed
		// samples to that Ethernet gateway without opening a second NAT flow.
		for _, blob := range p.packets {
			if err := syscall.Sendto(q.tx, makeFake(ip, blob), syscall.MSG_DONTWAIT, &q.dst); err != nil {
				return "direct", false
			}
			q.sent++
		}
	} else {
		return "", q.selection.reply(ip, q.wan, now) && q.engineName == "auto"
	}
	return "", false
}
