package urltestgroup_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memberTracker keeps, by network and source address, the last outbound of the chain of a connection.
type memberTracker struct {
	adapter.ConnectionTracker
	access  sync.Mutex
	members map[string]string
}

func (r *memberTracker) keep(network string, metadata adapter.InboundContext) {
	r.access.Lock()
	defer r.access.Unlock()
	r.members[network+" "+metadata.Source.AddrString()] = metadata.OutboundChain[len(metadata.OutboundChain)-1].Tag()
}

func (r *memberTracker) member(network string, source string) string {
	r.access.Lock()
	defer r.access.Unlock()
	return r.members[network+" "+source]
}

func (r *memberTracker) RoutedConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) net.Conn {
	r.keep(N.NetworkTCP, metadata)
	return conn
}

func (r *memberTracker) RoutedPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, matchedRule adapter.Rule, matchOutbound adapter.Outbound) N.PacketConn {
	r.keep(N.NetworkUDP, metadata)
	return conn
}

// The balance of a box spreads the devices behind an inbound: the TCP and the UDP of each go by the
// member its address falls on (rendezvous). The tests of the balance alone hand the address in
// themselves (sourceContext) and pass while the router asks the group without it.
func TestBoxBalancesByTheDevice(t *testing.T) {
	loopback, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Skip("the loopback is no /8 here: ", err)
	}
	require.NoError(t, loopback.Close())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	packets, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { packets.Close() })
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	proxy := free.Addr().String()
	require.NoError(t, free.Close())
	instance, err := newGroupBox(t, fmt.Sprintf(`{
		"log": {"disabled": true},
		"inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": %d}],
		"outbounds": [
			{"type": "urltest", "tag": "g", "outbounds": ["a", "b", "c"], "url": %q, "download_url": "", "tolerance": 5000, "mode": "balance", "loss_url": %q},
			{"type": "direct", "tag": "a"},
			{"type": "direct", "tag": "b"},
			{"type": "direct", "tag": "c"}
		],
		"route": {"final": "g"}
	}`, free.Addr().(*net.TCPAddr).Port, server.URL, server.URL))
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	tracker := &memberTracker{members: make(map[string]string)}
	instance.Router().AppendTracker(tracker)
	require.NoError(t, instance.Start())
	var members []adapter.Outbound
	for _, tag := range []string{"a", "b", "c"} {
		member, loaded := instance.Outbound().Outbound(tag)
		require.True(t, loaded)
		members = append(members, member)
	}
	outbound, loaded := instance.Outbound().Outbound("g")
	require.True(t, loaded)
	group := outbound.(*urltestgroup.URLTest)

	dial := func(source string) net.Conn {
		dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		conn, dialErr := dialer.Dial("tcp", proxy)
		require.NoError(t, dialErr, source)
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		return conn
	}
	connect := func(source string) {
		conn := dial(source)
		defer conn.Close()
		target := server.Listener.Addr().String()
		fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		response, readErr := http.ReadResponse(bufio.NewReader(conn), nil)
		require.NoError(t, readErr)
		require.Equal(t, http.StatusOK, response.StatusCode)
	}
	// a packet through the proxy: UDP ASSOCIATE of SOCKS5, then one datagram with the header of it
	send := func(source string) {
		conn := dial(source)
		defer conn.Close()
		_, writeErr := conn.Write([]byte{5, 1, 0})
		require.NoError(t, writeErr)
		_, readErr := io.ReadFull(conn, make([]byte, 2))
		require.NoError(t, readErr)
		_, writeErr = conn.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0})
		require.NoError(t, writeErr)
		reply := make([]byte, 10)
		_, readErr = io.ReadFull(conn, reply)
		require.NoError(t, readErr)
		require.Equal(t, []byte{5, 0, 0, 1}, reply[:4])
		device, listenErr := net.ListenPacket("udp", source+":0")
		require.NoError(t, listenErr)
		defer device.Close()
		target := packets.LocalAddr().(*net.UDPAddr)
		packet := append([]byte{0, 0, 0, 1}, target.IP.To4()...)
		packet = append(binary.BigEndian.AppendUint16(packet, uint16(target.Port)), "device"...)
		_, writeErr = device.WriteTo(packet, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(binary.BigEndian.Uint16(reply[8:]))})
		require.NoError(t, writeErr)
		require.Eventually(t, func() bool { return tracker.member(N.NetworkUDP, source) != "" }, 5*time.Second, 5*time.Millisecond, source)
	}
	// a device of no matter brings the group into use, until its balance has the three
	require.Eventually(t, func() bool {
		connect("127.0.0.200")
		return len(group.Balance()) == 3
	}, 10*time.Second, 50*time.Millisecond)

	used := make(map[string]bool)
	for i := 2; i < 14; i++ {
		source := fmt.Sprint("127.0.0.", i)
		member := urltestgroup.Rendezvous(source, members).Tag()
		used[member] = true
		connect(source)
		// the inbound answers the CONNECT before the connection is routed
		require.Eventually(t, func() bool { return tracker.member(N.NetworkTCP, source) != "" }, 5*time.Second, 5*time.Millisecond, source)
		assert.Equal(t, member, tracker.member(N.NetworkTCP, source), "TCP of %s", source)
		send(source)
		assert.Equal(t, member, tracker.member(N.NetworkUDP, source), "UDP of %s", source)
	}
	require.Len(t, used, 3, "the twelve devices have to fall on all three")
}
