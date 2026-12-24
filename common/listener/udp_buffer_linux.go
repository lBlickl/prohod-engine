package listener

import (
	"syscall"

	"github.com/sagernet/sing/common/control"

	"golang.org/x/sys/unix"
)

// UDPReceiveBuffer raises the receive buffer of a UDP socket to udpReceiveBuffer; a larger
// one stays. It is a control function of a dialer or of a listen configuration and never
// fails: with the system's buffer the socket works as before. SO_RCVBUFFORCE passes over
// net.core.rmem_max (212992 on routers) for a process with CAP_NET_ADMIN; without it the
// buffer gets as large as that limit allows.
func UDPReceiveBuffer(network, address string, conn syscall.RawConn) error {
	_ = control.Raw(conn, func(fd uintptr) error {
		current, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err != nil || current >= udpReceiveBuffer {
			return err
		}
		// the kernel doubles the value it is given
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, udpReceiveBuffer/2) == nil {
			return nil
		}
		return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, udpReceiveBuffer/2)
	})
	return nil
}
