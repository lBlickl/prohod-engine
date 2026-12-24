//go:build !linux

package listener

import "syscall"

func UDPReceiveBuffer(network, address string, conn syscall.RawConn) error {
	return nil
}
