//go:build linux

package v2rayxhttp

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

const canRelay = true

// write writes b to the socket and returns how much that took. Without wait
// this is what it takes now, and a full socket is no error.
func (s *socketSink) write(b []byte, wait bool) (n int, err error) {
	var errno error
	send := func(fd uintptr) bool {
		for n < len(b) {
			size, sendErr := unix.SendmsgN(int(fd), b[n:], nil, nil, unix.MSG_DONTWAIT|unix.MSG_NOSIGNAL)
			switch sendErr {
			case nil:
				n += size
				if !wait {
					return true // it took what it could
				}
			case unix.EINTR:
			case unix.EAGAIN:
				return !wait
			default:
				errno = sendErr
				return true
			}
		}
		return true
	}
	if wait {
		err = s.socket.Write(send)
	} else {
		// Control does not wait for another write of the socket, as Write would.
		err = s.socket.Control(func(fd uintptr) { send(fd) })
	}
	if err == nil && errno != nil {
		err = &net.OpError{Op: "write", Net: "tcp", Err: os.NewSyscallError("sendmsg", errno)}
	}
	return n, err
}
