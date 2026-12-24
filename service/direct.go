package main

import (
	"encoding/binary"
	"net/netip"
)

const (
	qPacket  = 0x300 // NFNL_SUBSYS_QUEUE
	qVerdict = 0x301
	qConfig  = 0x302
)

func checksum(b []byte, sum uint32) uint16 {
	for len(b) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	return ^uint16(sum)
}

func discoveryPacket(ip []byte, kind uint16) bool {
	u16 := binary.BigEndian.Uint16
	return len(ip) == 102 && ip[0] == 0x45 && u16(ip[2:]) == 102 && ip[9] == 17 &&
		ip[8] != 0 && u16(ip[6:])&^0x4000 == 0 && u16(ip[24:]) == 82 &&
		u16(ip[28:]) == kind && u16(ip[30:]) == 70
}

func isRequest(ip []byte, wan [4]byte) bool {
	if !discoveryPacket(ip, 1) || [4]byte(ip[12:]) != wan || [64]byte(ip[36:]) != [64]byte{} {
		return false
	}
	dst := netip.AddrFrom4([4]byte(ip[16:]))
	port := binary.BigEndian.Uint16(ip[22:])
	return binary.BigEndian.Uint16(ip[20:]) != 0 &&
		(port >= 19294 && port <= 19344 || port >= 50000 && port <= 50100) &&
		wanUnicast(dst) && !dst.IsPrivate() && dst.As4() != wan
}

// Only the already translated IPv4 endpoints, UDP ports, TOS and TTL are
// reused. No original payload, IP options or fragmentation state is copied.
func makeFake(ip, blob []byte) []byte {
	frame := make([]byte, 28+len(blob))
	put := binary.BigEndian.PutUint16
	frame[0], frame[1], frame[6], frame[8], frame[9] = 0x45, ip[1], 0x40, ip[8], 17
	put(frame[2:], uint16(len(frame)))
	copy(frame[12:24], ip[12:24])
	put(frame[10:], checksum(frame[:20], 0))
	put(frame[24:], uint16(len(frame)-20))
	copy(frame[28:], blob)
	// Pseudo-header addresses immediately precede the UDP header.
	sum := checksum(frame[12:], 17+uint32(len(frame)-20))
	if sum == 0 {
		sum = 0xffff
	}
	put(frame[26:], sum)
	return frame
}

// Netlink headers and attribute lengths use host order. nfgenmsg.res_id,
// packet identifiers, interface numbers and verdicts are in network order.
func nfMessage(kind, queue uint16, seq uint32) []byte {
	b := make([]byte, 20, 72)
	order := binary.NativeEndian
	order.PutUint16(b[4:], kind)
	order.PutUint16(b[6:], 1) // NLM_F_REQUEST
	if kind == qConfig {
		order.PutUint16(b[6:], 5)
	} // also NLM_F_ACK
	order.PutUint32(b[8:], seq)
	b[16] = 2 // AF_INET
	binary.BigEndian.PutUint16(b[18:], queue)
	return b
}

func nfAttr(b []byte, kind uint16, value []byte) []byte {
	order := binary.NativeEndian
	b = order.AppendUint16(b, uint16(4+len(value)))
	b = order.AppendUint16(b, kind)
	b = append(b, value...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	order.PutUint32(b, uint32(len(b)))
	return b
}

func bindQueue(queue uint16) []byte {
	// Bind only our own queue. Never unbind another consumer or protocol.
	b := nfMessage(qConfig, queue, 1)
	return nfAttr(b, 1, []byte{1, 0, 0, 2}) // NFQNL_CFG_CMD_BIND
}
func configureQueue(queue uint16) []byte {
	b := nfMessage(qConfig, queue, 2)
	b = nfAttr(b, 2, []byte{0, 0, 0, 128, 2}) // COPY_PACKET, up to 128 bytes
	b = nfAttr(b, 3, []byte{0, 0, 0, 16})     // bounded outstanding packets
	b = nfAttr(b, 4, []byte{0, 0, 0, 1})      // mask
	return nfAttr(b, 5, []byte{0, 0, 0, 1})   // NFQA_CFG_F_FAIL_OPEN
}

func acceptPacket(queue uint16, id uint32) []byte {
	return packetVerdict(queue, id, 1)
}

func packetVerdict(queue uint16, id, verdict uint32) []byte {
	b := nfMessage(qVerdict, queue, 0)
	v := binary.BigEndian.AppendUint32(nil, verdict)
	return nfAttr(b, 2, binary.BigEndian.AppendUint32(v, id))
}

// Return the ID even for unexpected packet contents so that the original
// can continue without any additional datagrams.
func queuedPacket(b []byte, queue uint16, out uint32) (uint32, []byte, bool) {
	order := binary.NativeEndian
	be := binary.BigEndian
	if len(b) < 20 || int(order.Uint32(b)) != len(b) || order.Uint16(b[4:]) != qPacket ||
		b[16] != 2 || b[17] != 0 || be.Uint16(b[18:]) != queue {
		return 0, nil, false
	}
	var id, dev, input uint32
	var packet []byte
	var header, post, pre bool
	for b = b[20:]; len(b) > 0; {
		if len(b) < 4 {
			return 0, nil, false
		}
		size := int(order.Uint16(b))
		next := (size + 3) &^ 3
		// NFQA_PAYLOAD can end at the last packet byte. The kernel
		// doesn't append padding to the zero-copy tail of a message.
		if size == len(b) {
			next = size
		}
		if size < 4 || next > len(b) {
			return 0, nil, false
		}
		value := b[4:size]
		switch order.Uint16(b[2:]) {
		case 1: // NFQA_PACKET_HDR
			if header || len(value) != 7 {
				return 0, nil, false
			}
			id, header = be.Uint32(value), true
			post = be.Uint16(value[4:]) == 0x0800 && value[6] == 4
			pre = be.Uint16(value[4:]) == 0x0800 && value[6] == 0
		case 5: // NFQA_IFINDEX_INDEV
			if len(value) != 4 || input != 0 {
				return 0, nil, false
			}
			input = be.Uint32(value)
		case 6: // NFQA_IFINDEX_OUTDEV
			if len(value) != 4 || dev != 0 {
				return 0, nil, false
			}
			dev = be.Uint32(value)
		case 10: // NFQA_PAYLOAD
			if packet != nil {
				return 0, nil, false
			}
			packet = value
		}
		b = b[next:]
	}
	if out == 0 || !(post && dev == out && discoveryPacket(packet, 1) || pre && input == out && discoveryPacket(packet, 2)) {
		packet = nil
	}
	return id, packet, header
}
