package dialer

import (
	"context"
	"net"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func testReceiveBuffer(t *testing.T, conn any) (size int) {
	syscallConn, isSyscallConn := conn.(syscall.Conn)
	require.True(t, isSyscallConn, "%T", conn)
	require.NoError(t, control.Conn(syscallConn, func(fd uintptr) (err error) {
		size, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		return
	}))
	return
}

// The sockets of UDP, dialed and listening, get the larger buffer; TCP keeps the system's,
// which grows by itself.
func TestUDPReceiveBuffer(t *testing.T) {
	t.Parallel()
	server, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	system := testReceiveBuffer(t, server)
	dialer, err := NewDefault(context.Background(), option.DialerOptions{})
	require.NoError(t, err)
	destination := M.SocksaddrFromNet(server.LocalAddr())

	conn, err := dialer.udpDialer4.Dial("udp4", destination.String())
	require.NoError(t, err)
	defer conn.Close()
	require.Greater(t, testReceiveBuffer(t, conn), system)

	packetConn, err := dialer.udpListener.ListenPacket(context.Background(), "udp4", "")
	require.NoError(t, err)
	defer packetConn.Close()
	require.Greater(t, testReceiveBuffer(t, packetConn), system)

	tcpServer, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpServer.Close()
	plainTCP, err := net.Dial("tcp4", tcpServer.Addr().String())
	require.NoError(t, err)
	defer plainTCP.Close()
	tcpConn, err := dialer.dialer4.Dialer.Dial("tcp4", tcpServer.Addr().String())
	require.NoError(t, err)
	defer tcpConn.Close()
	require.Equal(t, testReceiveBuffer(t, plainTCP), testReceiveBuffer(t, tcpConn))
}
