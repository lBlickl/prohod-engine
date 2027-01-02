package xicmp

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// fakeEcho is an echoSocket that records what a connection sends and delivers the ICMP
// messages a test injects into a connection's reader, as a socket would.
type fakeEcho struct {
	rawSocket bool
	local     net.Addr

	access        sync.Mutex
	writeDeadline time.Time
	sent          []fakeRequest

	incoming  chan fakePacket
	readErr   chan error
	closed    chan struct{}
	closeOnce sync.Once
}

type fakeRequest struct {
	message []byte
	target  netip.Addr
}

type fakePacket struct {
	message []byte
	source  net.Addr
}

func newFakeEcho(raw bool) *fakeEcho {
	return &fakeEcho{
		rawSocket: raw,
		local:     &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 5000},
		incoming:  make(chan fakePacket, 64),
		readErr:   make(chan error, 1),
		closed:    make(chan struct{}),
	}
}

func (f *fakeEcho) raw() bool { return f.rawSocket }

func (f *fakeEcho) writeEcho(message []byte, target netip.Addr) error {
	f.access.Lock()
	f.sent = append(f.sent, fakeRequest{message: append([]byte(nil), message...), target: target})
	deadline := f.writeDeadline
	f.access.Unlock()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		return os.ErrDeadlineExceeded
	}
	select {
	case <-f.closed:
		return net.ErrClosed
	default:
		return nil
	}
}

func (f *fakeEcho) readEcho(message []byte) (int, net.Addr, error) {
	select {
	case err := <-f.readErr:
		return 0, nil, err
	case packet := <-f.incoming:
		return copy(message, packet.message), packet.source, nil
	case <-f.closed:
		return 0, nil, net.ErrClosed
	}
}

func (f *fakeEcho) setWriteDeadline(t time.Time) error {
	f.access.Lock()
	f.writeDeadline = t
	f.access.Unlock()
	return nil
}

func (f *fakeEcho) close() error {
	f.closeOnce.Do(func() { close(f.closed) })
	return nil
}

func (f *fakeEcho) localAddr() net.Addr { return f.local }

func (f *fakeEcho) requests() []fakeRequest {
	f.access.Lock()
	defer f.access.Unlock()
	return append([]fakeRequest(nil), f.sent...)
}

func (f *fakeEcho) deadline() time.Time {
	f.access.Lock()
	defer f.access.Unlock()
	return f.writeDeadline
}

func (f *fakeEcho) push(message []byte, source net.Addr) {
	f.incoming <- fakePacket{message: message, source: source}
}

func (f *fakeEcho) fail(err error) {
	f.readErr <- err
}

// openerFor turns fake sockets into the socketOpener newConnWith takes.
func openerFor(sockets map[addressFamily]*fakeEcho) socketOpener {
	return func(family addressFamily, dgram bool) (echoSocket, error) {
		socket, loaded := sockets[family]
		if !loaded {
			return nil, E.New("test: no socket for ", family)
		}
		return socket, nil
	}
}

// newTestConn builds a connection over fake sockets, one per family of the targets.
func newTestConn(t *testing.T, targets []netip.Addr, raw bool, clientID [clientIDSize]byte, id int) (*conn, map[addressFamily]*fakeEcho) {
	t.Helper()
	sockets := make(map[addressFamily]*fakeEcho)
	for _, target := range targets {
		family := familyOf(target)
		if _, loaded := sockets[family]; !loaded {
			sockets[family] = newFakeEcho(raw)
		}
	}
	c, err := newConnWith(openerFor(sockets), targets, false, clientID, id)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, c.Close())
	})
	return c, sockets
}

// sourceFor is the address a reply of a family comes from: a raw socket reports *net.IPAddr,
// a ping socket *net.UDPAddr.
func sourceFor(address netip.Addr, dgram bool) net.Addr {
	if dgram {
		return &net.UDPAddr{IP: net.IP(address.AsSlice())}
	}
	return &net.IPAddr{IP: net.IP(address.AsSlice())}
}

// readOne reads one datagram with a test deadline, so a connection that does not answer fails
// the test instead of hanging it.
func readOne(t *testing.T, c *conn, size int) ([]byte, error) {
	t.Helper()
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	buffer := make([]byte, size)
	n, err := c.Read(buffer)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buffer[:n]...), nil
}

// TestConnWriteRead is the whole path: Write puts [client id][datagram] in an Echo Request of
// the target's family, the server answers with an Echo Reply that carries the datagram alone,
// and Read gives the datagram back. A raw socket's reply carries this connection's echo id; a
// ping socket's the kernel's, which is not compared.
func TestConnWriteRead(t *testing.T) {
	clientID := testClientID()
	const id = 0x1234
	for _, test := range []struct {
		name   string
		target string
		isIPv4 bool
		raw    bool
	}{
		{"ipv4 raw", "203.0.113.7", true, true},
		{"ipv4 dgram", "203.0.113.7", true, false},
		{"ipv6 raw", "2001:db8::7", false, true},
		{"ipv6 dgram", "2001:db8::7", false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			target := netip.MustParseAddr(test.target)
			c, sockets := newTestConn(t, []netip.Addr{target}, test.raw, clientID, id)
			socket := sockets[familyOf(target)]

			payload := []byte("hello-xicmp")
			n, err := c.Write(payload)
			require.NoError(t, err)
			require.Equal(t, len(payload), n)

			sent := socket.requests()
			require.Len(t, sent, 1)
			require.Equal(t, target, sent[0].target)

			// what went on the wire is what the Xray server parses
			protocol := protocolICMPv6
			var requestType icmp.Type = ipv6.ICMPTypeEchoRequest
			if test.isIPv4 {
				protocol = protocolICMPv4
				requestType = ipv4.ICMPTypeEcho
			}
			request, err := icmp.ParseMessage(protocol, sent[0].message)
			require.NoError(t, err)
			require.Equal(t, requestType, request.Type)
			echo, ok := request.Body.(*icmp.Echo)
			require.True(t, ok)
			require.Equal(t, id, echo.ID)
			require.Equal(t, 1, echo.Seq)
			require.Equal(t, append(append([]byte(nil), clientID[:]...), payload...), echo.Data)
			if test.isIPv4 {
				require.True(t, checksumValid(sent[0].message), "the ICMPv4 checksum of the request")
			}

			// the server answers with the datagram alone and the echo id it got: the
			// kernel's id for a ping socket
			replyID := id
			if !test.raw {
				replyID = 0x7777
			}
			socket.push(testReply(t, test.isIPv4, replyID, 1, []byte("world")), sourceFor(target, !test.raw))

			got, err := readOne(t, c, 64)
			require.NoError(t, err)
			require.Equal(t, []byte("world"), got)
			require.Equal(t, M.SocksaddrFrom(target, 0), c.RemoteAddr(), "the target, port 0")
			require.Equal(t, socket.local, c.LocalAddr())
		})
	}
}

// TestReplyPayload is the reply filter against every kind of message a socket can show.
func TestReplyPayload(t *testing.T) {
	clientID := testClientID()
	const id = 0x1234
	v4 := netip.MustParseAddr("203.0.113.7")
	v4Other := netip.MustParseAddr("198.51.100.9")
	v6 := netip.MustParseAddr("2001:db8::7")
	v6Other := netip.MustParseAddr("2001:db8::9")
	c := &conn{
		clientID: clientID,
		id:       id,
		targetSet: map[netip.Addr]struct{}{
			normalizeTarget(v4): {},
			normalizeTarget(v6): {},
		},
	}
	echoed := append(append([]byte(nil), clientID[:]...), "echoed"...)
	cases := []struct {
		name    string
		isIPv4  bool
		raw     bool
		message []byte
		source  net.Addr
		want    []byte
		wantOK  bool
	}{
		{"raw reply", true, true, testReply(t, true, id, 1, []byte("hello")), sourceFor(v4, false), []byte("hello"), true},
		{"raw reply of another echo id", true, true, testReply(t, true, id+1, 1, []byte("hello")), sourceFor(v4, false), nil, false},
		{"dgram reply with the kernel's echo id", true, false, testReply(t, true, 0x4321, 1, []byte("hello")), sourceFor(v4, true), []byte("hello"), true},
		{"reply from another host", true, true, testReply(t, true, id, 1, []byte("hello")), sourceFor(v4Other, false), nil, false},
		{"reply from another host, dgram", true, false, testReply(t, true, id, 1, []byte("hello")), sourceFor(v4Other, true), nil, false},
		{"plain echo of the request", true, false, testReply(t, true, id, 1, echoed), sourceFor(v4, true), nil, false},
		{"the request itself", true, false, testMessage(t, true, ipv4.ICMPTypeEcho, id, 1, echoed), sourceFor(v4, true), nil, false},
		{"a datagram that is exactly the client id", true, false, testReply(t, true, id, 1, clientID[:]), sourceFor(v4, true), clientID[:], true},
		{"ipv6 reply", false, true, testReply(t, false, id, 1, []byte("hello6")), sourceFor(v6, false), []byte("hello6"), true},
		{"ipv6 reply from another host", false, true, testReply(t, false, id, 1, []byte("hello6")), sourceFor(v6Other, false), nil, false},
		{"ipv6 reply of another echo id", false, true, testReply(t, false, id+1, 1, []byte("hello6")), sourceFor(v6, false), nil, false},
		{"ipv6 dgram reply with the kernel's echo id", false, false, testReply(t, false, 0x4321, 1, []byte("hello6")), sourceFor(v6, true), []byte("hello6"), true},
		{"truncated message", true, true, []byte{byte(ipv4.ICMPTypeEchoReply)}, sourceFor(v4, false), nil, false},
		{"no source address", true, true, testReply(t, true, id, 1, []byte("hello")), nil, nil, false},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			got, ok := c.replyPayload(test.isIPv4, test.raw, test.message, test.source)
			require.Equal(t, test.wantOK, ok)
			require.Equal(t, test.want, got)
		})
	}
}

// TestConnReadSkipsUnrelatedReplies is the filter through the readers: Read returns the one
// reply that answers this connection and none of the other traffic the socket showed.
func TestConnReadSkipsUnrelatedReplies(t *testing.T) {
	clientID := testClientID()
	const id = 0x1234
	target := netip.MustParseAddr("203.0.113.7")
	other := netip.MustParseAddr("198.51.100.9")
	request := append(append([]byte(nil), clientID[:]...), "own-request"...)
	echoed := append(append([]byte(nil), clientID[:]...), "echoed-request"...)

	t.Run("raw", func(t *testing.T) {
		c, sockets := newTestConn(t, []netip.Addr{target}, true, clientID, id)
		socket := sockets[familyIPv4]
		socket.push(testReply(t, true, id, 1, []byte("from-another-host")), sourceFor(other, false))
		socket.push(testReply(t, true, id+1, 1, []byte("another-echo-id")), sourceFor(target, false))
		socket.push(testReply(t, true, id, 1, echoed), sourceFor(target, false))
		socket.push(testMessage(t, true, ipv4.ICMPTypeEcho, id, 1, request), sourceFor(target, false))
		socket.push(testReply(t, true, id, 1, []byte("the-real-answer")), sourceFor(target, false))
		got, err := readOne(t, c, 64)
		require.NoError(t, err)
		require.Equal(t, []byte("the-real-answer"), got)
	})
	t.Run("dgram", func(t *testing.T) {
		c, sockets := newTestConn(t, []netip.Addr{target}, false, clientID, id)
		socket := sockets[familyIPv4]
		socket.push(testReply(t, true, id, 1, []byte("from-another-host")), sourceFor(other, true))
		socket.push(testReply(t, true, id, 1, echoed), sourceFor(target, true))
		socket.push(testReply(t, true, 0x4321, 1, []byte("kernel-id")), sourceFor(target, true))
		got, err := readOne(t, c, 64)
		require.NoError(t, err)
		require.Equal(t, []byte("kernel-id"), got)
	})
}

// TestConnReadDeadline: a deadline that has passed fails a Read, a deadline set while a Read
// is blocked wakes it (quic-go's transport closes by setting the read deadline to now), and
// clearing it lets the next Read through. The error must be a temporary net.Error, which
// quic-go's read loop skips while the connection is closing.
func TestConnReadDeadline(t *testing.T) {
	clientID := testClientID()
	target := netip.MustParseAddr("203.0.113.7")
	c, sockets := newTestConn(t, []netip.Addr{target}, true, clientID, 7)
	socket := sockets[familyIPv4]
	buffer := make([]byte, 64)

	require.NoError(t, c.SetReadDeadline(time.Now().Add(-time.Second)))
	_, err := c.Read(buffer)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	var netErr net.Error
	require.ErrorAs(t, err, &netErr)
	require.True(t, netErr.Timeout())
	require.True(t, netErr.Temporary(), "quic-go's read loop skips a temporary error while closing")
	require.False(t, c.isClosed(), "a deadline does not close the connection")

	require.NoError(t, c.SetReadDeadline(time.Time{}))
	blocked := make(chan error, 1)
	go func() {
		_, readErr := c.Read(buffer)
		blocked <- readErr
	}()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, c.SetReadDeadline(time.Now()))
	select {
	case err := <-blocked:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(2 * time.Second):
		t.Fatal("a Read blocked before the deadline was set did not wake")
	}

	require.NoError(t, c.SetReadDeadline(time.Time{}))
	socket.push(testReply(t, true, 7, 0, []byte("after-deadline")), sourceFor(target, false))
	got, err := readOne(t, c, 64)
	require.NoError(t, err)
	require.Equal(t, []byte("after-deadline"), got)
}

// TestConnWriteDeadline: an expired write deadline fails a Write before anything is sent,
// the deadline reaches the sockets, and clearing it lets writes through.
func TestConnWriteDeadline(t *testing.T) {
	clientID := testClientID()
	target := netip.MustParseAddr("203.0.113.7")
	c, sockets := newTestConn(t, []netip.Addr{target}, true, clientID, 7)
	socket := sockets[familyIPv4]

	future := time.Now().Add(time.Hour)
	require.NoError(t, c.SetWriteDeadline(future))
	require.True(t, socket.deadline().Equal(future), "the deadline is put on the socket")

	require.NoError(t, c.SetWriteDeadline(time.Now().Add(-time.Second)))
	n, err := c.Write([]byte("late"))
	require.Zero(t, n)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.Empty(t, socket.requests(), "nothing is sent past the deadline")

	require.NoError(t, c.SetWriteDeadline(time.Time{}))
	n, err = c.Write([]byte("now"))
	require.NoError(t, err)
	require.Equal(t, 3, n)
	require.Len(t, socket.requests(), 1)
	require.Equal(t, "now", string(socket.requests()[0].message[echoHeaderSize+clientIDSize:]))

	// SetDeadline sets both; an expired one fails a Read and a Write
	require.NoError(t, c.SetDeadline(time.Now().Add(-time.Second)))
	_, err = c.Write([]byte("late-again"))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	_, err = c.Read(make([]byte, 8))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, c.SetDeadline(time.Time{}))
}

// TestConnOversizedWrite: a datagram too large for an echo request is an error, not a silent
// drop; the largest one an IPv4 packet can carry goes.
func TestConnOversizedWrite(t *testing.T) {
	clientID := testClientID()
	target := netip.MustParseAddr("203.0.113.7")
	c, sockets := newTestConn(t, []netip.Addr{target}, true, clientID, 7)
	socket := sockets[familyIPv4]

	n, err := c.Write(make([]byte, maxPayload+1))
	require.Zero(t, n)
	require.Error(t, err)
	require.ErrorContains(t, err, "does not fit an ICMP echo request")
	require.Contains(t, err.Error(), "65500")
	require.Empty(t, socket.requests())

	n, err = c.Write(make([]byte, maxPayload))
	require.NoError(t, err)
	require.Equal(t, maxPayload, n)
	requests := socket.requests()
	require.Len(t, requests, 1)
	require.Len(t, requests[0].message, echoHeaderSize+clientIDSize+maxPayload)
	require.True(t, checksumValid(requests[0].message))
}

// TestConnRoundRobin: targets are taken in turn, each through the socket of its family, and
// a reply from any of them is accepted.
func TestConnRoundRobin(t *testing.T) {
	clientID := testClientID()
	const id = 0x55
	v4a := netip.MustParseAddr("203.0.113.7")
	v4b := netip.MustParseAddr("198.51.100.9")
	v6 := netip.MustParseAddr("2001:db8::7")
	c, sockets := newTestConn(t, []netip.Addr{v4a, v6, v4b}, true, clientID, id)

	for index := 0; index < 6; index++ {
		_, err := c.Write([]byte{byte(index)})
		require.NoError(t, err)
	}
	require.Equal(t, []netip.Addr{v4a, v4b, v4a, v4b}, requestTargets(sockets[familyIPv4]))
	require.Equal(t, []netip.Addr{v6, v6}, requestTargets(sockets[familyIPv6]))
	require.Equal(t, byte(ipv4.ICMPTypeEcho), sockets[familyIPv4].requests()[0].message[0])
	require.Equal(t, byte(ipv6.ICMPTypeEchoRequest), sockets[familyIPv6].requests()[0].message[0])
	require.Equal(t, M.SocksaddrFrom(v4a, 0), c.RemoteAddr(), "the first target")

	sockets[familyIPv4].push(testReply(t, true, id, 0, []byte("from-the-second-target")), sourceFor(v4b, false))
	got, err := readOne(t, c, 64)
	require.NoError(t, err)
	require.Equal(t, []byte("from-the-second-target"), got)

	sockets[familyIPv6].push(testReply(t, false, id, 0, []byte("from-ipv6")), sourceFor(v6, false))
	got, err = readOne(t, c, 64)
	require.NoError(t, err)
	require.Equal(t, []byte("from-ipv6"), got)
}

func requestTargets(socket *fakeEcho) []netip.Addr {
	targets := make([]netip.Addr, 0, len(socket.requests()))
	for _, request := range socket.requests() {
		targets = append(targets, request.target)
	}
	return targets
}

// TestConnConcurrentWrites: QUIC writes from its own goroutines; every Write takes its own
// sequence number and targets stay in round-robin balance.
func TestConnConcurrentWrites(t *testing.T) {
	clientID := testClientID()
	v4a := netip.MustParseAddr("203.0.113.7")
	v4b := netip.MustParseAddr("198.51.100.9")
	c, sockets := newTestConn(t, []netip.Addr{v4a, v4b}, true, clientID, 9)

	const writers = 8
	const each = 20
	var wait sync.WaitGroup
	for writer := 0; writer < writers; writer++ {
		wait.Add(1)
		go func(writer int) {
			defer wait.Done()
			for index := 0; index < each; index++ {
				if _, err := c.Write([]byte{byte(writer), byte(index)}); err != nil {
					t.Errorf("Write: %v", err)
				}
			}
		}(writer)
	}
	wait.Wait()

	requests := sockets[familyIPv4].requests()
	require.Len(t, requests, writers*each)
	sequences := make(map[int]struct{}, len(requests))
	perTarget := make(map[netip.Addr]int, 2)
	for _, request := range requests {
		message, err := icmp.ParseMessage(protocolICMPv4, request.message)
		require.NoError(t, err)
		echo, ok := message.Body.(*icmp.Echo)
		require.True(t, ok)
		_, duplicate := sequences[echo.Seq]
		require.False(t, duplicate, "sequence %d was sent twice", echo.Seq)
		sequences[echo.Seq] = struct{}{}
		perTarget[request.target]++
	}
	require.Len(t, sequences, writers*each)
	require.Equal(t, writers*each/2, perTarget[v4a])
	require.Equal(t, writers*each/2, perTarget[v4b])
}

// TestConnClose: Close unblocks a read, closes the sockets and stops the readers; a closed
// connection refuses Read, Write and deadlines.
func TestConnClose(t *testing.T) {
	clientID := testClientID()
	target := netip.MustParseAddr("203.0.113.7")
	c, sockets := newTestConn(t, []netip.Addr{target}, true, clientID, 7)
	socket := sockets[familyIPv4]

	blocked := make(chan error, 1)
	go func() {
		_, err := c.Read(make([]byte, 64))
		blocked <- err
	}()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, c.Close())
	select {
	case err := <-blocked:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock the Read")
	}
	// Close waits for the readers, which end with the socket
	select {
	case <-socket.closed:
	default:
		t.Fatal("Close did not close the ICMP socket")
	}
	_, err := c.Write([]byte("after-close"))
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = c.Read(make([]byte, 8))
	require.ErrorIs(t, err, net.ErrClosed)
	require.ErrorIs(t, c.SetReadDeadline(time.Time{}), net.ErrClosed)
	require.ErrorIs(t, c.SetWriteDeadline(time.Time{}), net.ErrClosed)
	require.ErrorIs(t, c.SetDeadline(time.Time{}), net.ErrClosed)
	require.NoError(t, c.Close(), "Close is idempotent")
}

// TestConnReadError: the error that ends a socket reaches Read, with the family in it.
func TestConnReadError(t *testing.T) {
	clientID := testClientID()
	target := netip.MustParseAddr("203.0.113.7")
	c, sockets := newTestConn(t, []netip.Addr{target}, true, clientID, 7)
	sockets[familyIPv4].fail(errors.New("the ICMP socket broke"))
	_, err := readOne(t, c, 64)
	require.Error(t, err)
	require.ErrorContains(t, err, "the ICMP socket broke")
	require.ErrorContains(t, err, "ICMPv4")
}

// TestNewConnClosesOpenedOnFailure: when the socket of a later family cannot be opened, the
// ones opened before it are closed again.
func TestNewConnClosesOpenedOnFailure(t *testing.T) {
	v4 := netip.MustParseAddr("203.0.113.7")
	v6 := netip.MustParseAddr("2001:db8::7")
	four := newFakeEcho(true)
	open := func(family addressFamily, dgram bool) (echoSocket, error) {
		if family == familyIPv4 {
			return four, nil
		}
		return nil, errors.New("no IPv6 here")
	}
	_, err := newConnWith(open, []netip.Addr{v4, v6}, false, testClientID(), 1)
	require.Error(t, err)
	require.ErrorContains(t, err, "open ICMPv6 socket")
	require.ErrorContains(t, err, "no IPv6 here")
	select {
	case <-four.closed:
	default:
		t.Fatal("the ICMPv4 socket opened before the ICMPv6 failure was not closed")
	}
	_, err = newConnWith(open, nil, false, testClientID(), 1)
	require.ErrorContains(t, err, "no target IP addresses")
}
