package listener

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func testReceiveBuffer(t *testing.T, conn syscall.Conn) (size int) {
	require.NoError(t, control.Conn(conn, func(fd uintptr) (err error) {
		size, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		return
	}))
	return
}

// leastReceiveBuffer is what a process without CAP_NET_ADMIN gets as well.
func leastReceiveBuffer(t *testing.T) int {
	content, err := os.ReadFile("/proc/sys/net/core/rmem_max")
	require.NoError(t, err)
	limit, err := strconv.Atoi(strings.TrimSpace(string(content)))
	require.NoError(t, err)
	return min(udpReceiveBuffer, 2*limit)
}

func TestUDPReceiveBuffer(t *testing.T) {
	t.Parallel()
	plain, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer plain.Close()
	least := leastReceiveBuffer(t)
	require.Less(t, testReceiveBuffer(t, plain.(*net.UDPConn)), least)

	listenAddr := badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	listener := New(Options{
		Context:       context.Background(),
		Logger:        log.NewNOPFactory().NewLogger("test"),
		Network:       []string{N.NetworkUDP},
		Listen:        option.ListenOptions{Listen: &listenAddr},
		PacketHandler: &testPacketHandler{},
	})
	require.NoError(t, listener.Start())
	defer listener.Close()
	require.GreaterOrEqual(t, testReceiveBuffer(t, listener.UDPConn()), least)

	// a buffer that is larger already stays
	raw, err := listener.UDPConn().SyscallConn()
	require.NoError(t, err)
	if unix.Geteuid() == 0 && control.Raw(raw, func(fd uintptr) error {
		return unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, udpReceiveBuffer)
	}) == nil {
		require.NoError(t, UDPReceiveBuffer("udp", "", raw))
		require.Equal(t, 2*udpReceiveBuffer, testReceiveBuffer(t, listener.UDPConn()))
	}
}
