package main

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strconv"
)

// Linux rtnetlink wire format. Keep the codec independent of the host OS so
// the same requests, replies and rejection cases can be tested offline.
const (
	routeProbe = "203.0.113.17"

	netlinkHeader = 16
	routeHeader   = netlinkHeader + 12
	getRoute      = 26
	newRoute      = 24
	lookupTable   = 0x1000 // RTM_F_LOOKUP_TABLE asks for the selected table.
	rtaDst        = 1
	rtaSrc        = 2
	rtaIIF        = 3
	rtaOIF        = 4
	rtaGateway    = 5
	rtaMultipath  = 9
	rtaTable      = 15
	rtaMark       = 16
	rtaVia        = 18
)

type routeQuery struct {
	dst, src [4]byte
	gateway  [4]byte
	in, out  uint32
	mark     uint32
	table    uint32
}

func verifyClientRoutes(ctx context.Context, p Plan, lookup func(routeQuery) error) string {
	lan, le := strconv.ParseUint(p.LANLink, 10, 31)
	output, oe := strconv.ParseUint(p.Link, 10, 31)
	mark, me := strconv.ParseUint(p.Mark, 0, 32)
	table, te := strconv.ParseUint(p.Table, 10, 32)
	if le != nil || oe != nil || me != nil || te != nil || lan == 0 || output == 0 || output == lan || table == 0 {
		return "route"
	}
	var gateway [4]byte
	if p.Kind == "direct" {
		via, err := netip.ParseAddr(p.Gateway)
		if err != nil || !wanUnicast(via) || mark != 0 || table != 254 {
			return "route"
		}
		gateway = via.As4()
	} else if mark == 0 {
		return "route"
	}
	probe := netip.MustParseAddr(routeProbe).As4()
	for _, c := range p.Members {
		ip, err := netip.ParseAddr(c.IP)
		if err != nil || !ip.Is4() {
			return "route"
		}
		for _, q := range [...]routeQuery{
			{dst: ip.As4(), out: uint32(lan)},
			{dst: probe, src: ip.As4(), in: uint32(lan), out: uint32(output), mark: uint32(mark), table: uint32(table), gateway: gateway},
		} {
			if err := ctx.Err(); err != nil {
				return commandReason(err, "route")
			}
			if err := lookup(q); err != nil {
				return commandReason(err, "route")
			}
		}
	}
	return ""
}

// RTM_GETROUTE with no dump or change flags. Never constrain the output
// interface or table in the request, both must come from the kernel's lookup.
func (q routeQuery) request(seq uint32) []byte {
	order := binary.NativeEndian
	b := make([]byte, routeHeader, routeHeader+4*8)
	order.PutUint16(b[4:], getRoute)
	order.PutUint16(b[6:], 1) // NLM_F_REQUEST
	order.PutUint32(b[8:], seq)
	b[16], b[17] = 2, 32 // AF_INET, exact destination
	order.PutUint32(b[24:], lookupTable)
	attr := func(kind uint16, value uint32) {
		b = order.AppendUint16(b, 8)
		b = order.AppendUint16(b, kind)
		b = order.AppendUint32(b, value)
	}
	// Addresses are already in network byte order.
	attr(rtaDst, order.Uint32(q.dst[:]))
	if q.in != 0 {
		b[18] = 32
		attr(rtaSrc, order.Uint32(q.src[:]))
		attr(rtaIIF, q.in)
		attr(rtaMark, q.mark)
	}
	order.PutUint32(b, uint32(len(b)))
	return b
}

// Accept one matching IPv4 unicast result. Reject multipart replies, kernel
// errors, truncated attributes and indirect paths to the LAN client.
func (q routeQuery) accepts(b []byte, seq uint32) bool {
	order := binary.NativeEndian
	if len(b) < routeHeader || int(order.Uint32(b)) != len(b) ||
		order.Uint16(b[4:]) != newRoute || order.Uint16(b[6:])&2 != 0 ||
		order.Uint32(b[8:]) != seq || b[16] != 2 || b[17] != 32 || b[23] != 1 {
		return false
	}
	var result routeQuery
	var seen uint32
	for b = b[routeHeader:]; len(b) != 0; {
		if len(b) < 4 {
			return false
		}
		size := int(order.Uint16(b))
		kind := order.Uint16(b[2:])
		next := (size + 3) &^ 3
		if size < 4 || next > len(b) {
			return false
		}
		value := b[4:size]
		b = b[next:]
		switch kind {
		case rtaMultipath, rtaVia:
			return false
		case rtaDst, rtaSrc, rtaIIF, rtaOIF, rtaTable, rtaMark, rtaGateway:
			if size != 8 || seen&(1<<kind) != 0 {
				return false
			}
			seen |= 1 << kind
			switch kind {
			case rtaDst:
				copy(result.dst[:], value)
			case rtaSrc:
				copy(result.src[:], value)
			case rtaGateway:
				if q.in == 0 || q.gateway == [4]byte{} {
					return false
				}
				copy(result.gateway[:], value)
			case rtaIIF:
				result.in = order.Uint32(value)
			case rtaOIF:
				result.out = order.Uint32(value)
			case rtaTable:
				result.table = order.Uint32(value)
			case rtaMark:
				result.mark = order.Uint32(value)
			}
		}
	}
	if q.in == 0 {
		return result.dst == q.dst && result.out == q.out
	}
	return result == q
}
