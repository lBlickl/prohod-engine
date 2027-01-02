package xicmp

import (
	"bytes"
	cryptorand "crypto/rand"
	"errors"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// conn is the net.Conn the xicmp mask returns: a connected, packet-oriented connection whose
// datagrams are ICMP echo requests and replies. Write sends one Echo Request carrying
// [client id][payload] to the next target; Read returns the payload of one Echo Reply. QUIC
// reads and writes from two goroutines, so the connection is safe for concurrent use as
// net.Conn requires; deadlines are per direction and Close wakes both.
type conn struct {
	clientID  [clientIDSize]byte
	id        int
	targets   []netip.Addr
	targetSet map[netip.Addr]struct{}
	// next is the round-robin cursor over targets; seq is the echo sequence number sent.
	next atomic.Uint64
	seq  atomic.Uint32

	v4 echoSocket
	v6 echoSocket

	readCh    chan readResult
	closeCh   chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup

	readDeadline  *deadlineState
	writeDeadline *deadlineState
}

var _ net.Conn = (*conn)(nil)

// readResult is one item Read takes from the readers: a payload of a reply or the error that
// ended a socket.
type readResult struct {
	payload []byte
	err     error
}

// deadlineState is one deadline of the connection. changed is closed and replaced whenever the
// deadline is set, so a blocked Read can wake at once: quic-go's transport closes a connection
// by setting the read deadline to now and waiting for the read loop to return.
type deadlineState struct {
	access  sync.Mutex
	time    time.Time
	changed chan struct{}
}

func newDeadlineState() *deadlineState {
	return &deadlineState{changed: make(chan struct{})}
}

func (d *deadlineState) set(t time.Time) {
	d.access.Lock()
	d.time = t
	close(d.changed)
	d.changed = make(chan struct{})
	d.access.Unlock()
}

func (d *deadlineState) get() (time.Time, <-chan struct{}) {
	d.access.Lock()
	defer d.access.Unlock()
	return d.time, d.changed
}

// newClientID draws the random client id that starts every echo request of a connection. It is
// the value that tells this connection's requests from every other echo on the wire.
func newClientID() ([clientIDSize]byte, error) {
	var clientID [clientIDSize]byte
	if _, err := cryptorand.Read(clientID[:]); err != nil {
		return clientID, err
	}
	return clientID, nil
}

// newEchoID draws the random echo id the requests of a raw socket carry, as Xray's client
// draws its id.
func newEchoID() int {
	return mrand.IntN(1 << 16)
}

// newConnWith opens the ICMP sockets of the target families and starts their readers. open is
// openICMPSocket in the engine and a fake in the tests.
func newConnWith(open socketOpener, targets []netip.Addr, dgram bool, clientID [clientIDSize]byte, id int) (*conn, error) {
	if len(targets) == 0 {
		return nil, E.New("xicmp: no target IP addresses")
	}
	c := &conn{
		clientID:      clientID,
		id:            id,
		targets:       targets,
		targetSet:     make(map[netip.Addr]struct{}, len(targets)),
		readCh:        make(chan readResult),
		closeCh:       make(chan struct{}),
		readDeadline:  newDeadlineState(),
		writeDeadline: newDeadlineState(),
	}
	var need4, need6 bool
	for _, target := range targets {
		c.targetSet[normalizeTarget(target)] = struct{}{}
		if target.Is4() {
			need4 = true
		} else {
			need6 = true
		}
	}
	// Each family of the targets gets its own socket. A family whose socket cannot be opened
	// fails the dial; a ping socket that cannot be opened is already the opener's fallback
	// to raw, per family.
	if need4 {
		socket, err := open(familyIPv4, dgram)
		if err != nil {
			return nil, E.Cause(err, "xicmp: open ICMPv4 socket")
		}
		c.v4 = socket
	}
	if need6 {
		socket, err := open(familyIPv6, dgram)
		if err != nil {
			c.closeSockets()
			return nil, E.Cause(err, "xicmp: open ICMPv6 socket")
		}
		c.v6 = socket
	}
	if c.v4 != nil {
		c.wg.Add(1)
		go c.readLoop(c.v4, familyIPv4)
	}
	if c.v6 != nil {
		c.wg.Add(1)
		go c.readLoop(c.v6, familyIPv6)
	}
	return c, nil
}

// normalizeTarget is the key under which a target and a reply's source are compared: the
// address without its zone and without the IPv4-in-IPv6 mapping.
func normalizeTarget(ip netip.Addr) netip.Addr {
	return ip.Unmap().WithZone("")
}

func (c *conn) isClosed() bool {
	select {
	case <-c.closeCh:
		return true
	default:
		return false
	}
}

// closeSockets closes the opened sockets; Close waits for the readers after it.
func (c *conn) closeSockets() {
	if c.v4 != nil {
		_ = c.v4.close()
	}
	if c.v6 != nil {
		_ = c.v6.close()
	}
}

// readLoop reads the messages of one socket and keeps the replies that answer this
// connection's requests: unrelated echo traffic is dropped here, so Read never sees it.
func (c *conn) readLoop(socket echoSocket, family addressFamily) {
	defer c.wg.Done()
	isIPv4 := family == familyIPv4
	raw := socket.raw()
	message := make([]byte, maxICMPMessage)
	for {
		n, source, err := socket.readEcho(message)
		if err != nil {
			if c.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			// The socket is gone. Hand the error to Read and stop; the other family's
			// socket, if any, keeps its reader.
			c.reportError(E.Cause(err, "xicmp: read ", family, " socket"))
			return
		}
		payload, ok := c.replyPayload(isIPv4, raw, message[:n], source)
		if !ok {
			continue
		}
		select {
		case c.readCh <- readResult{payload: payload}:
		case <-c.closeCh:
			return
		}
	}
}

// replyPayload turns one received ICMP message into the datagram of a reply, or says that the
// message is not an answer to this connection's requests:
//
//   - only an Echo Reply is a reply; an Echo Request is not (a raw socket can show this
//     connection's own request, and a plain echo server sends the request data back);
//   - a reply whose data starts with the client id is a plain echo of a request, not an
//     answer of the Xray server, which answers with the datagram alone; it is dropped;
//   - on a raw socket the echo id must be the one sent (Xray's check); the replies of a ping
//     socket carry the kernel's id for the socket instead, so the id is not compared there;
//   - the reply must come from one of the target IPs: the server answers from the target it
//     was asked at, and a reply from anywhere else is not ours.
func (c *conn) replyPayload(isIPv4 bool, raw bool, message []byte, source net.Addr) ([]byte, bool) {
	echo, ok := parseEchoReply(isIPv4, message)
	if !ok {
		return nil, false
	}
	if len(echo.Data) > clientIDSize && bytes.Equal(echo.Data[:clientIDSize], c.clientID[:]) {
		return nil, false
	}
	if raw && echo.ID != c.id {
		return nil, false
	}
	sourceIP, ok := sourceIP(source)
	if !ok {
		return nil, false
	}
	if _, isTarget := c.targetSet[normalizeTarget(sourceIP)]; !isTarget {
		return nil, false
	}
	payload := make([]byte, len(echo.Data))
	copy(payload, echo.Data)
	return payload, true
}

// sourceIP is the IP address of an address from icmp.PacketConn.ReadFrom: *net.IPAddr for a raw
// socket and *net.UDPAddr for a ping socket (M.Socksaddr is taken too, for the tests).
func sourceIP(address net.Addr) (netip.Addr, bool) {
	switch address := address.(type) {
	case *net.IPAddr:
		ip, ok := netip.AddrFromSlice(address.IP)
		return ip.Unmap(), ok
	case *net.UDPAddr:
		ip, ok := netip.AddrFromSlice(address.IP)
		return ip.Unmap(), ok
	case M.Socksaddr:
		return address.Addr.Unmap(), address.Addr.IsValid()
	default:
		return netip.Addr{}, false
	}
}

// reportError hands an error of a reader to Read.
func (c *conn) reportError(err error) {
	select {
	case c.readCh <- readResult{err: err}:
	case <-c.closeCh:
	}
}

// Read returns one complete UDP datagram of a reply. Datagrams that do not answer this
// connection are skipped inside the readers. A deadline that expires returns
// os.ErrDeadlineExceeded (a net.Error with Timeout and Temporary true, which quic-go's read
// loop skips while the connection is closing); Close returns net.ErrClosed. The deadline is
// observed even when it is set while Read is already blocked.
func (c *conn) Read(p []byte) (int, error) {
	for {
		select {
		case <-c.closeCh:
			return 0, net.ErrClosed
		default:
		}
		deadline, changed := c.readDeadline.get()
		// A datagram that is already here is returned even if the deadline has just passed;
		// the deadline only ends a Read that would wait.
		select {
		case result := <-c.readCh:
			return c.result(p, result)
		default:
		}
		var (
			timer  *time.Timer
			timerC <-chan time.Time
		)
		if !deadline.IsZero() {
			wait := time.Until(deadline)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timerC = timer.C
		}
		select {
		case result := <-c.readCh:
			stopTimer(timer)
			return c.result(p, result)
		case <-changed:
			stopTimer(timer)
		case <-c.closeCh:
			stopTimer(timer)
			return 0, net.ErrClosed
		case <-timerC:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *conn) result(p []byte, result readResult) (int, error) {
	if result.err != nil {
		return 0, result.err
	}
	// A datagram longer than p is cut short, as a UDP Read cuts it short.
	return copy(p, result.payload), nil
}

func stopTimer(timer *time.Timer) {
	if timer != nil {
		timer.Stop()
	}
}

// Write sends one Echo Request carrying [client id][p] to the next target (round-robin) and
// returns len(p). A datagram too large for an echo request is an error, not a silent drop.
func (c *conn) Write(p []byte) (int, error) {
	if len(p) > maxPayload {
		return 0, E.New("xicmp: datagram of ", len(p), " bytes does not fit an ICMP echo request (at most ", maxPayload, " bytes)")
	}
	if c.isClosed() {
		return 0, net.ErrClosed
	}
	if deadline, _ := c.writeDeadline.get(); !deadline.IsZero() && !time.Now().Before(deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	target, socket := c.pickTarget()
	sequence := c.seq.Add(1)
	message := marshalEcho(target.Is4(), c.id, int(sequence), c.clientID, p)
	if err := socket.writeEcho(message, target); err != nil {
		return 0, E.Cause(err, "xicmp: write echo request to ", target)
	}
	return len(p), nil
}

// pickTarget takes the next target round-robin and the socket of its family.
func (c *conn) pickTarget() (netip.Addr, echoSocket) {
	index := c.next.Add(1) - 1
	target := c.targets[index%uint64(len(c.targets))]
	return target, c.socketFor(target)
}

func (c *conn) socketFor(target netip.Addr) echoSocket {
	if target.Is4() {
		return c.v4
	}
	return c.v6
}

// Close closes the ICMP sockets and wakes a blocked Read or Write. A Read returns net.ErrClosed.
func (c *conn) Close() error {
	c.closeOnce.Do(func() {
		close(c.closeCh)
		c.closeSockets()
	})
	c.wg.Wait()
	return nil
}

// LocalAddr is the local address of the socket of the first target's family (the ping socket
// carries the kernel's port; a raw socket has none).
func (c *conn) LocalAddr() net.Addr {
	if socket := c.socketFor(c.targets[0]); socket != nil {
		if local := socket.localAddr(); local != nil {
			return local
		}
	}
	return M.Socksaddr{}
}

// RemoteAddr is the first target with port 0: ICMP has no ports.
func (c *conn) RemoteAddr() net.Addr {
	return M.SocksaddrFrom(c.targets[0], 0)
}

// SetDeadline sets both deadlines.
func (c *conn) SetDeadline(t time.Time) error {
	readErr := c.SetReadDeadline(t)
	writeErr := c.SetWriteDeadline(t)
	if readErr != nil {
		return readErr
	}
	return writeErr
}

// SetReadDeadline sets the deadline of reads; the zero time means no deadline. It wakes a Read
// that is already blocked.
func (c *conn) SetReadDeadline(t time.Time) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	c.readDeadline.set(t)
	return nil
}

// SetWriteDeadline sets the deadline of writes; the zero time means no deadline. It is put on
// the sockets too, so a write that would block fails at the deadline.
func (c *conn) SetWriteDeadline(t time.Time) error {
	if c.isClosed() {
		return net.ErrClosed
	}
	c.writeDeadline.set(t)
	var firstErr error
	for _, socket := range []echoSocket{c.v4, c.v6} {
		if socket == nil {
			continue
		}
		if err := socket.setWriteDeadline(t); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return E.Cause(firstErr, "xicmp: set write deadline")
	}
	return nil
}
