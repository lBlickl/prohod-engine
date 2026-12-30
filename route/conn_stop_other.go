//go:build !with_quic

package route

import "net"

func stoppedByPeer(net.Conn) bool { return false }
