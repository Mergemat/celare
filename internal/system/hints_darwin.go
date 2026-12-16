package system

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// UplinkHints passively observes route changes. No route or client
// identifiers leave this function. A failed subscription simply leaves
// the ordinary polling watcher in charge.
func UplinkHints(ctx context.Context) <-chan struct{} {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return nil
	}
	unix.CloseOnExec(fd)
	if unix.SetNonblock(fd, true) != nil {
		unix.Close(fd)
		return nil
	}
	f := os.NewFile(uintptr(fd), "celare-route-events")
	// Close must be able to interrupt a blocked read on service shutdown.
	if f.SetReadDeadline(time.Time{}) != nil {
		f.Close()
		return nil
	}
	hints := make(chan struct{}, 1)
	go func() {
		defer close(hints)
		defer f.Close()
		cancel := context.AfterFunc(ctx, func() { f.Close() })
		defer cancel()
		buf := make([]byte, 64*1024)
		for {
			n, err := f.Read(buf)
			if err != nil && !errors.Is(err, unix.ENOBUFS) {
				return
			}
			if err == nil && !uplinkEvent(buf[:n]) {
				continue
			}
			select {
			case hints <- struct{}{}:
			default:
			}
		}
	}()
	return hints
}

func uplinkEvent(buf []byte) bool {
	if len(buf) < 4 || buf[2] != unix.RTM_VERSION {
		return false
	}
	switch buf[3] {
	case unix.RTM_NEWADDR, unix.RTM_DELADDR, unix.RTM_IFINFO:
		return true
	case unix.RTM_ADD, unix.RTM_DELETE, unix.RTM_CHANGE:
		// Ignore host routes and cache activity. The notification never
		// supplies a gateway for a write. A fresh RIB read is required.
		msgs, err := route.ParseRIB(route.RIBTypeRoute, buf)
		if err != nil || len(msgs) != 1 {
			return false
		}
		m, ok := msgs[0].(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_HOST != 0 || len(m.Addrs) <= unix.RTAX_DST {
			return false
		}
		switch dst := m.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			return dst.IP == [4]byte{}
		case *route.Inet6Addr:
			return dst.IP == [16]byte{}
		}
	}
	return false
}
