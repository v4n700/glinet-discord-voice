package main

import (
	"context"
	"syscall"
	"time"
)

// One private, unsubscribed route socket per discovery. Each request is a
// local route lookup, with a single outstanding sequence and no IP traffic.
func verifyLinuxRoutes(ctx context.Context, p Plan) string {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return "route"
	}
	defer syscall.Close(fd)
	kernel := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	if syscall.Bind(fd, kernel) != nil {
		return "route"
	}
	// Bound both the blocking receive and cancellation latency.
	tv := syscall.NsecToTimeval(int64(100 * time.Millisecond))
	if syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv) != nil {
		return "route"
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var seq uint32
	var buffer [8192]byte
	return verifyClientRoutes(ctx, p, func(q routeQuery) error {
		seq++
		if err := syscall.Sendto(fd, q.request(seq), syscall.MSG_DONTWAIT, kernel); err != nil {
			return err
		}
		for ctx.Err() == nil {
			n, _, flags, addr, err := syscall.Recvmsg(fd, buffer[:], nil, 0)
			if err == syscall.EINTR || err == syscall.EAGAIN {
				continue
			}
			from, ok := addr.(*syscall.SockaddrNetlink)
			if err != nil || !ok || from.Pid != 0 || from.Groups != 0 || flags&syscall.MSG_TRUNC != 0 ||
				!q.accepts(buffer[:n], seq) {
				return syscall.EINVAL
			}
			return nil
		}
		return ctx.Err()
	})
}
