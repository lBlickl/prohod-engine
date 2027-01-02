package xicmp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
)

// stubDialer is the base dialer of the tests: it records what it was asked and returns what
// the test set.
type stubDialer struct {
	access     sync.Mutex
	dialed     []stubDial
	listened   []M.Socksaddr
	conn       net.Conn
	packetConn net.PacketConn
	err        error
}

type stubDial struct {
	network     string
	destination M.Socksaddr
}

func (d *stubDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.access.Lock()
	d.dialed = append(d.dialed, stubDial{network: network, destination: destination})
	d.access.Unlock()
	return d.conn, d.err
}

func (d *stubDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.access.Lock()
	d.listened = append(d.listened, destination)
	d.access.Unlock()
	return d.packetConn, d.err
}

func (d *stubDialer) calls() ([]stubDial, []M.Socksaddr) {
	d.access.Lock()
	defer d.access.Unlock()
	return append([]stubDial(nil), d.dialed...), append([]M.Socksaddr(nil), d.listened...)
}

// stubPacketConn stands in for a successfully opened socket in the open fallback tests; there
// only Close is used on it.
type stubPacketConn struct {
	closed bool
}

func (s *stubPacketConn) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, net.ErrClosed }
func (s *stubPacketConn) WriteTo([]byte, net.Addr) (int, error)  { return 0, net.ErrClosed }
func (s *stubPacketConn) Close() error                           { s.closed = true; return nil }
func (s *stubPacketConn) LocalAddr() net.Addr                    { return &net.UDPAddr{} }
func (s *stubPacketConn) SetDeadline(time.Time) error            { return nil }
func (s *stubPacketConn) SetReadDeadline(time.Time) error        { return nil }
func (s *stubPacketConn) SetWriteDeadline(time.Time) error       { return nil }

type listenCall struct {
	network string
	address string
}

// fakeListen is an icmp.ListenPacket stand-in: it records what was asked and fails or returns
// a socket as the test says.
func fakeListen(calls *[]listenCall, sockets map[string]net.PacketConn, errs map[string]error) listenICMP {
	return func(network, address string) (net.PacketConn, error) {
		*calls = append(*calls, listenCall{network: network, address: address})
		if err := errs[network]; err != nil {
			return nil, err
		}
		if socket, loaded := sockets[network]; loaded {
			return socket, nil
		}
		return nil, errors.New("test: unexpected listen " + network)
	}
}

// A mask without a UDP entry leaves the dialer alone: the TCP fragment mask and an empty UDP
// list do not wrap anything.
func TestWrapDialerWithoutUDPMask(t *testing.T) {
	base := &stubDialer{}
	for _, mask := range []*option.FinalMaskOptions{
		nil,
		{},
		{TCP: []option.FinalMaskTCPOptions{{Type: "fragment", Length: &option.V2RayXHTTPRange{From: 1, To: 2}}}},
		{UDP: []option.FinalMaskUDPOptions{}},
	} {
		wrapped, err := WrapDialer(base, mask)
		require.NoError(t, err)
		require.Same(t, base, wrapped, "mask %+v", mask)
	}
}

// One xicmp entry wraps the dialer; the type is read as the TCP list's types are.
func TestWrapDialerXICMP(t *testing.T) {
	base := &stubDialer{}
	wrapped, err := WrapDialer(base, &option.FinalMaskOptions{UDP: []option.FinalMaskUDPOptions{{
		Type:  " XICMP ",
		Dgram: true,
		IPs:   []string{"203.0.113.7"},
	}}})
	require.NoError(t, err)
	x, ok := wrapped.(*dialer)
	require.True(t, ok, "a UDP mask wraps the dialer")
	require.Same(t, base, x.base)
	require.True(t, x.config.dgram)
	require.Equal(t, []netip.Addr{netip.MustParseAddr("203.0.113.7")}, x.config.ips)
}

// A UDP mask the engine cannot apply is an error, never an unmasked dialer.
func TestWrapDialerRejectsBadConfig(t *testing.T) {
	cases := []struct {
		name string
		udp  []option.FinalMaskUDPOptions
		want string
	}{
		{"unknown type", []option.FinalMaskUDPOptions{{Type: "fragment"}}, "only xicmp"},
		{"empty type", []option.FinalMaskUDPOptions{{}}, "only xicmp"},
		{"invalid ip", []option.FinalMaskUDPOptions{{Type: "xicmp", IPs: []string{"not-an-ip"}}}, "not a literal IP address"},
		{"cidr", []option.FinalMaskUDPOptions{{Type: "xicmp", IPs: []string{"203.0.113.0/24"}}}, "not a literal IP address"},
		{"host name", []option.FinalMaskUDPOptions{{Type: "xicmp", IPs: []string{"example.com"}}}, "not a literal IP address"},
		{"empty ip", []option.FinalMaskUDPOptions{{Type: "xicmp", IPs: []string{"203.0.113.7", "  "}}}, "not a literal IP address"},
		{"unspecified address", []option.FinalMaskUDPOptions{{Type: "xicmp", IPs: []string{"0.0.0.0"}}}, "unspecified address"},
		{"multicast address", []option.FinalMaskUDPOptions{{Type: "xicmp", IPs: []string{"239.1.2.3"}}}, "multicast address"},
		{"two masks", []option.FinalMaskUDPOptions{{Type: "xicmp"}, {Type: "xicmp"}}, "only one UDP mask"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			wrapped, err := WrapDialer(&stubDialer{}, &option.FinalMaskOptions{UDP: test.udp})
			require.Error(t, err)
			require.Nil(t, wrapped)
			require.ErrorContains(t, err, test.want)
			require.Contains(t, err.Error(), "finalmask.udp", "the error names the option")
		})
	}
	// the index of the offending ip is in the error
	_, err := WrapDialer(&stubDialer{}, &option.FinalMaskOptions{UDP: []option.FinalMaskUDPOptions{{
		Type: "xicmp", IPs: []string{"203.0.113.7", "bad"},
	}}})
	require.ErrorContains(t, err, "finalmask.udp[0].ips[1]")
}

// parseConfig keeps the configured ips in order, drops duplicates (including the
// IPv4-in-IPv6 spelling), and keeps a zone of a link-local address.
func TestParseConfig(t *testing.T) {
	parsed, err := parseConfig([]option.FinalMaskUDPOptions{{
		Type:  "xicmp",
		Dgram: true,
		IPs: []string{
			"203.0.113.7",
			"::ffff:203.0.113.7",
			"203.0.113.7",
			" 198.51.100.9 ",
			"2001:db8::7",
			"fe80::1%eth0",
		},
	}})
	require.NoError(t, err)
	require.True(t, parsed.dgram)
	require.Equal(t, []netip.Addr{
		netip.MustParseAddr("203.0.113.7"),
		netip.MustParseAddr("198.51.100.9"),
		netip.MustParseAddr("2001:db8::7"),
		netip.MustParseAddr("fe80::1%eth0"),
	}, parsed.ips)

	parsed, err = parseConfig([]option.FinalMaskUDPOptions{{Type: "xicmp"}})
	require.NoError(t, err)
	require.False(t, parsed.dgram)
	require.Empty(t, parsed.ips)

	_, err = parseConfig(nil)
	require.Error(t, err)
}

// targets: the configured ips in order (the family of the network only), else the literal
// destination IP; a domain destination with no ips is Xray's error.
func TestDialerTargets(t *testing.T) {
	v4a := netip.MustParseAddr("203.0.113.7")
	v4b := netip.MustParseAddr("198.51.100.9")
	v6a := netip.MustParseAddr("2001:db8::7")
	domain := M.ParseSocksaddr("example.com:443")
	literal4 := M.ParseSocksaddr("203.0.113.7:41443")
	literal4Other := M.ParseSocksaddr("198.51.100.1:443")
	literal6 := M.ParseSocksaddr("[2001:db8::7]:41443")
	unspecified := M.ParseSocksaddr("0.0.0.0:1")
	cases := []struct {
		name        string
		ips         []netip.Addr
		network     string
		destination M.Socksaddr
		want        []netip.Addr
		wantErr     string
	}{
		{"configured ips with a domain destination", []netip.Addr{v4a, v4b}, "udp", domain, []netip.Addr{v4a, v4b}, ""},
		{"configured ips win over the destination", []netip.Addr{v4a, v4b}, "udp", literal4Other, []netip.Addr{v4a, v4b}, ""},
		{"destination ip without ips", nil, "udp", literal4, []netip.Addr{v4a}, ""},
		{"ipv6 destination without ips", nil, "udp6", literal6, []netip.Addr{v6a}, ""},
		{"ipv6 destination on udp", nil, "udp", literal6, []netip.Addr{v6a}, ""},
		{"domain without ips", nil, "udp", domain, nil, "is a domain and no ips are configured"},
		{"invalid destination", nil, "udp", M.Socksaddr{}, nil, "invalid destination"},
		{"unspecified destination", nil, "udp", unspecified, nil, "unspecified address"},
		{"ipv4 destination for udp6", nil, "udp6", literal4, nil, "not an address of the family of udp6"},
		{"ipv6 destination for udp4", nil, "udp4", literal6, nil, "not an address of the family of udp4"},
		{"udp4 keeps the ipv4 configured ips", []netip.Addr{v4a, v6a}, "udp4", domain, []netip.Addr{v4a}, ""},
		{"udp6 keeps the ipv6 configured ips", []netip.Addr{v4a, v6a}, "udp6", domain, []netip.Addr{v6a}, ""},
		{"udp4 with only ipv6 configured ips", []netip.Addr{v6a}, "udp4", domain, nil, "no address of the family of udp4"},
		{"udp6 with only ipv4 configured ips", []netip.Addr{v4a}, "udp6", domain, nil, "no address of the family of udp6"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			d := &dialer{base: &stubDialer{}, config: config{ips: test.ips}}
			got, err := d.targets(test.network, test.destination)
			if test.wantErr != "" {
				require.Error(t, err)
				require.ErrorContains(t, err, test.wantErr)
				require.Nil(t, got)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, got)
		})
	}
}

// The wrapper leaves every non-UDP network and ListenPacket to the base dialer: only the
// connected QUIC UDP socket is an echo connection.
func TestDialerPassesOtherNetworksToBase(t *testing.T) {
	baseErr := errors.New("base dialer")
	base := &stubDialer{err: baseErr}
	wrapped, err := WrapDialer(base, &option.FinalMaskOptions{UDP: []option.FinalMaskUDPOptions{{
		Type: "xicmp", IPs: []string{"203.0.113.7"},
	}}})
	require.NoError(t, err)

	_, err = wrapped.DialContext(context.Background(), "tcp", M.ParseSocksaddr("example.com:443"))
	require.ErrorIs(t, err, baseErr)
	_, err = wrapped.DialContext(context.Background(), "tcp4", M.ParseSocksaddr("example.com:443"))
	require.ErrorIs(t, err, baseErr)
	listenDestination := M.SocksaddrFrom(netip.IPv4Unspecified(), 0)
	_, err = wrapped.ListenPacket(context.Background(), listenDestination)
	require.ErrorIs(t, err, baseErr)

	dialed, listened := base.calls()
	require.Equal(t, []stubDial{
		{network: "tcp", destination: M.ParseSocksaddr("example.com:443")},
		{network: "tcp4", destination: M.ParseSocksaddr("example.com:443")},
	}, dialed)
	require.Equal(t, []M.Socksaddr{listenDestination}, listened)
}

// A domain destination with no configured ips cannot be masked by the wrapper (it does not
// resolve names): the dial fails instead of going to the base dialer unmasked.
func TestDialerDomainWithoutIPs(t *testing.T) {
	base := &stubDialer{}
	wrapped, err := WrapDialer(base, &option.FinalMaskOptions{UDP: []option.FinalMaskUDPOptions{{Type: "xicmp"}}})
	require.NoError(t, err)
	_, err = wrapped.DialContext(context.Background(), "udp", M.ParseSocksaddr("example.com:443"))
	require.Error(t, err)
	require.ErrorContains(t, err, "is a domain and no ips are configured")
	dialed, _ := base.calls()
	require.Empty(t, dialed, "the base dialer must not be used: that would bypass the mask")
}

// A cancelled dial context fails before a socket is opened.
func TestDialerCanceledContext(t *testing.T) {
	base := &stubDialer{}
	wrapped, err := WrapDialer(base, &option.FinalMaskOptions{UDP: []option.FinalMaskUDPOptions{{
		Type: "xicmp", IPs: []string{"203.0.113.7"},
	}}})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = wrapped.DialContext(ctx, "udp", M.ParseSocksaddr("203.0.113.7:443"))
	require.ErrorIs(t, err, context.Canceled)
	dialed, _ := base.calls()
	require.Empty(t, dialed)
}

// A UDP dial of a wrapped dialer is an xicmp connection to the configured targets, with
// socket creation deferred to the dial.
func TestDialerDialContextICMP(t *testing.T) {
	base := &stubDialer{}
	v4a := netip.MustParseAddr("203.0.113.7")
	v4b := netip.MustParseAddr("198.51.100.9")
	socket := newFakeEcho(true)
	d := &dialer{
		base:   base,
		config: config{dgram: true, ips: []netip.Addr{v4a, v4b}},
		open:   openerFor(map[addressFamily]*fakeEcho{familyIPv4: socket}),
	}
	connection, err := d.DialContext(context.Background(), "udp", M.ParseSocksaddr("example.com:443"))
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, connection.Close())
	})
	xconn, ok := connection.(*conn)
	require.True(t, ok, "the UDP dial is an xicmp connection")
	require.Equal(t, M.SocksaddrFrom(v4a, 0), xconn.RemoteAddr())

	_, err = connection.Write([]byte{1, 2, 3})
	require.NoError(t, err)
	requests := socket.requests()
	require.Len(t, requests, 1)
	require.Equal(t, v4a, requests[0].target)
	dialed, _ := base.calls()
	require.Empty(t, dialed, "the base dialer opens nothing: the mask is not bypassed")
}

// A refused ping socket falls back to the raw socket of the same family, for dgram: true and
// for each family separately.
func TestOpenICMPSocketFallsBackToRaw(t *testing.T) {
	permissionDenied := errors.New("socket: permission denied")
	for _, test := range []struct {
		name        string
		family      addressFamily
		pingNetwork string
		rawNetwork  string
		pingAddress string
		rawAddress  string
	}{
		{"ipv4", familyIPv4, "udp4", "ip4:icmp", "0.0.0.0", "0.0.0.0"},
		{"ipv6", familyIPv6, "udp6", "ip6:ipv6-icmp", "::", "::"},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls []listenCall
			rawSocket := &stubPacketConn{}
			listen := fakeListen(&calls,
				map[string]net.PacketConn{test.rawNetwork: rawSocket},
				map[string]error{test.pingNetwork: permissionDenied})
			socket, err := openICMPSocketWith(listen, test.family, true)
			require.NoError(t, err, "a refused ping socket must fall back to raw")
			require.Equal(t, []listenCall{
				{network: test.pingNetwork, address: test.pingAddress},
				{network: test.rawNetwork, address: test.rawAddress},
			}, calls)
			require.True(t, socket.raw(), "the fallback socket is raw: replies are filtered by echo id")
			require.NoError(t, socket.close())
			require.True(t, rawSocket.closed)
		})
	}
}

// When the ping socket works it is the one used; the raw socket is not opened.
func TestOpenICMPSocketPing(t *testing.T) {
	var calls []listenCall
	pingSocket := &stubPacketConn{}
	listen := fakeListen(&calls, map[string]net.PacketConn{"udp4": pingSocket}, nil)
	socket, err := openICMPSocketWith(listen, familyIPv4, true)
	require.NoError(t, err)
	require.Equal(t, []listenCall{{network: "udp4", address: "0.0.0.0"}}, calls)
	require.False(t, socket.raw(), "a ping socket is not raw: the kernel matches its echo id")
	require.NoError(t, socket.close())
	require.True(t, pingSocket.closed)
}

// dgram: false opens the raw socket only, as Xray does.
func TestOpenICMPSocketRawOnly(t *testing.T) {
	var calls []listenCall
	rawSocket := &stubPacketConn{}
	listen := fakeListen(&calls, map[string]net.PacketConn{"ip4:icmp": rawSocket}, nil)
	socket, err := openICMPSocketWith(listen, familyIPv4, false)
	require.NoError(t, err)
	require.Equal(t, []listenCall{{network: "ip4:icmp", address: "0.0.0.0"}}, calls)
	require.True(t, socket.raw())
	require.NoError(t, socket.close())
}

// Both sockets refused is the only error, and it says what was refused and why.
func TestOpenICMPSocketBothFail(t *testing.T) {
	permissionDenied := errors.New("socket: permission denied")
	rawDenied := errors.New("operation not permitted")
	var calls []listenCall
	listen := fakeListen(&calls, nil, map[string]error{"udp4": permissionDenied, "ip4:icmp": rawDenied})
	socket, err := openICMPSocketWith(listen, familyIPv4, true)
	require.Nil(t, socket)
	require.Error(t, err)
	require.ErrorIs(t, err, permissionDenied)
	require.ErrorIs(t, err, rawDenied)
	require.ErrorContains(t, err, "ping socket udp4")
	require.ErrorContains(t, err, "raw socket ip4:icmp")
	require.Len(t, calls, 2)
}

// The fallback is per family: a family whose ping socket is refused gets raw while the other
// keeps its ping socket, and the connection opens both.
func TestNewConnFallsBackPerFamily(t *testing.T) {
	denied := errors.New("socket: permission denied")
	rawSocket := &stubPacketConn{}
	pingSocket := &stubPacketConn{}
	var calls []listenCall
	listen := fakeListen(&calls,
		map[string]net.PacketConn{"ip4:icmp": rawSocket, "udp6": pingSocket},
		map[string]error{"udp4": denied})
	open := func(family addressFamily, dgram bool) (echoSocket, error) {
		return openICMPSocketWith(listen, family, dgram)
	}
	v4 := netip.MustParseAddr("203.0.113.7")
	v6 := netip.MustParseAddr("2001:db8::7")
	c, err := newConnWith(open, []netip.Addr{v4, v6}, true, testClientID(), 1)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, c.Close())
	})
	require.True(t, c.v4.raw(), "IPv4 ping was refused: its socket is the raw fallback")
	require.False(t, c.v6.raw(), "IPv6 ping worked: it keeps its ping socket")
	require.Equal(t, []listenCall{
		{network: "udp4", address: "0.0.0.0"},
		{network: "ip4:icmp", address: "0.0.0.0"},
		{network: "udp6", address: "::"},
	}, calls)
}
