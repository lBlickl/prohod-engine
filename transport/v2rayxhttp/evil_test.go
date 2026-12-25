//go:build linux

package v2rayxhttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/sys/unix"
)

// A server that breaks the rules of HTTP/2, in memory and in the time of synctest: whatever waits forever is
// found at once, and the time at which each session learns of its end can be compared.
//
// The same script of frames goes to the client twice. With waits the connection below can wait for data without
// a buffer, as TLS can, and the data of a download is taken out of the connection; without, everything goes
// through the client of the library. Both have to give the same data and the same kind of end at the same time.

// evilConn is the client's end of the connection.
type evilConn struct {
	access  sync.Mutex
	cond    sync.Cond
	records [][]byte // for the client
	ending  error    // behind them
	sent    []byte   // by the client, not read by the server
	refuses error    // of writes
	stalls  bool     // writes wait
	closed  bool
}

func newEvilConn() *evilConn {
	c := &evilConn{}
	c.cond.L = &c.access
	return c
}

func (c *evilConn) wait() error {
	for len(c.records) == 0 {
		switch {
		case c.closed:
			return net.ErrClosed
		case c.ending != nil:
			return c.ending
		}
		c.cond.Wait()
	}
	if c.closed {
		return net.ErrClosed
	}
	return nil
}

func (c *evilConn) take(b []byte) int {
	n := copy(b, c.records[0])
	c.records[0] = c.records[0][n:]
	if len(c.records[0]) == 0 {
		c.records = c.records[1:]
	}
	return n
}

func (c *evilConn) Read(b []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if err := c.wait(); err != nil {
		return 0, err
	}
	return c.take(b), nil
}

func (c *evilConn) Write(b []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	for c.stalls && !c.closed {
		c.cond.Wait()
	}
	if c.closed {
		return 0, net.ErrClosed
	}
	if c.refuses != nil {
		return 0, c.refuses
	}
	c.sent = append(c.sent, b...)
	c.cond.Broadcast()
	return len(b), nil
}

func (c *evilConn) set(change func()) {
	c.access.Lock()
	change()
	c.access.Unlock()
	c.cond.Broadcast()
}

func (c *evilConn) Close() error {
	c.set(func() { c.closed = true })
	return nil
}

func (c *evilConn) LocalAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.0.0.1:1"))
}

func (c *evilConn) RemoteAddr() net.Addr {
	return net.TCPAddrFromAddrPort(netip.MustParseAddrPort("10.0.0.2:2"))
}

func (c *evilConn) SetDeadline(time.Time) error                  { return nil }
func (c *evilConn) SetReadDeadline(time.Time) error              { return nil }
func (c *evilConn) SetWriteDeadline(time.Time) error             { return nil }
func (c *evilConn) NetConn() net.Conn                            { return nil }
func (c *evilConn) HandshakeContext(context.Context) error       { return nil }
func (c *evilConn) ConnectionState() (state tls.ConnectionState) { return }

// evilWaitConn waits without a buffer and gives all the records that fit, as common/badtls does.
type evilWaitConn struct {
	*evilConn
	options N.ReadWaitOptions
}

func (c *evilWaitConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.options = options
	return false
}

func (c *evilWaitConn) WaitReadBuffer() (*buf.Buffer, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if err := c.wait(); err != nil {
		return nil, err
	}
	buffer := c.options.NewBuffer()
	for len(c.records) > 0 && !buffer.IsFull() {
		buffer.Truncate(buffer.Len() + c.take(buffer.FreeBytes()))
	}
	c.options.PostReturn(buffer)
	return buffer, nil
}

// serverReader reads what the client sends.
type serverReader struct{ *evilConn }

func (r serverReader) Read(b []byte) (int, error) {
	r.access.Lock()
	defer r.access.Unlock()
	for len(r.sent) == 0 {
		if r.closed {
			return 0, io.EOF
		}
		r.cond.Wait()
	}
	n := copy(b, r.sent)
	r.sent = r.sent[n:]
	return n, nil
}

type evilStream struct {
	id       uint32
	window   int
	reset    bool   // by the client
	upload   []byte // what the client sent
	uploaded bool   // to its end
}

type evilServer struct {
	conn *evilConn

	access     sync.Mutex
	cond       sync.Cond
	streams    []*evilStream
	window     int // of the connection
	initial    int
	taken      int // of the window of the connection
	returned   int // to it
	goAway     bool
	resets     int
	pings      int
	silent     bool                            // answers no pings
	autoAnswer func(stream *evilStream) []byte // for requests behind the first ones
	expected   int
}

func newEvilServer(conn *evilConn, expected int, autoAnswer func(stream *evilStream) []byte) *evilServer {
	s := &evilServer{conn: conn, window: 65535, initial: 65535, expected: expected, autoAnswer: autoAnswer}
	s.cond.L = &s.access
	go s.read()
	return s
}

func (s *evilServer) stream(id uint32) *evilStream {
	for _, stream := range s.streams {
		if stream.id == id {
			return stream
		}
	}
	return nil
}

func (s *evilServer) read() {
	reader := serverReader{s.conn}
	preface := make([]byte, len(http2.ClientPreface))
	if _, err := io.ReadFull(reader, preface); err != nil {
		return
	}
	framer := http2.NewFramer(nil, reader)
	framer.SetMaxReadFrameSize(1<<24 - 1)
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			s.access.Lock()
			s.goAway = true
			s.access.Unlock()
			s.cond.Broadcast()
			return
		}
		s.access.Lock()
		var answer []byte
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if window, loaded := frame.Value(http2.SettingInitialWindowSize); loaded {
				s.initial = int(window)
			}
		case *http2.WindowUpdateFrame:
			if frame.StreamID == 0 {
				s.window += int(frame.Increment)
				s.returned += int(frame.Increment)
			} else if stream := s.stream(frame.StreamID); stream != nil {
				stream.window += int(frame.Increment)
			}
		case *http2.HeadersFrame:
			if s.stream(frame.StreamID) == nil {
				stream := &evilStream{id: frame.StreamID, window: s.initial}
				s.streams = append(s.streams, stream)
				if len(s.streams) > s.expected && s.autoAnswer != nil {
					answer = s.autoAnswer(stream)
				}
			}
		case *http2.DataFrame:
			if stream := s.stream(frame.StreamID); stream != nil {
				stream.upload = append(stream.upload, frame.Data()...)
				stream.uploaded = frame.StreamEnded()
			}
		case *http2.RSTStreamFrame:
			if stream := s.stream(frame.StreamID); stream != nil {
				stream.reset = true
				s.resets++
			}
		case *http2.PingFrame:
			if !frame.IsAck() {
				s.pings++
			}
			if !frame.IsAck() && !s.silent {
				answer = append(evilFrame(nil, 0x6, 0x1, 0, nil), frame.Data[:]...)
				answer[2] = 8
			}
		case *http2.GoAwayFrame:
			s.goAway = true
		}
		s.access.Unlock()
		s.cond.Broadcast()
		if answer != nil {
			s.conn.set(func() { s.conn.records = append(s.conn.records, answer) })
		}
	}
}

// waitRequests waits for the request with the number count.
func (s *evilServer) waitRequests(count int) {
	s.access.Lock()
	defer s.access.Unlock()
	for len(s.streams) < count && !s.goAway {
		s.cond.Wait()
	}
}

// evilStep is a frame, or an event of the connection.
type evilStep struct {
	name   string
	frame  []byte
	stream int // its index, -1 if it is of none
	flow   int // what it takes from the windows
	ending error
	pause  time.Duration
}

func (s *evilServer) play(random *rand.Rand, steps []evilStep) {
	var pending []byte
	flush := func() {
		data := pending
		pending = nil
		s.conn.set(func() {
			for len(data) > 0 {
				size := min(len(data), []int{1, 5, 9, 200, 4096, 8192, 16384, 16384, 16384}[random.Intn(9)])
				s.conn.records = append(s.conn.records, data[:size])
				data = data[size:]
			}
		})
	}
	for _, step := range steps {
		if step.flow > 0 {
			s.access.Lock()
			stream := s.streams[step.stream]
			for !stream.reset && !s.goAway && (stream.window < step.flow || s.window < step.flow) {
				s.access.Unlock()
				flush()
				s.access.Lock()
				if stream.reset || s.goAway || stream.window >= step.flow && s.window >= step.flow {
					break
				}
				s.cond.Wait()
			}
			if stream.reset {
				s.access.Unlock()
				continue
			}
			stream.window -= step.flow
			s.window -= step.flow
			s.taken += step.flow
			s.access.Unlock()
		}
		pending = append(pending, step.frame...)
		if step.pause > 0 || step.ending != nil || len(pending) > 100000 {
			flush()
			time.Sleep(step.pause)
		}
		if step.ending != nil {
			s.conn.set(func() { s.conn.ending = step.ending })
			return
		}
	}
	flush()
}

func evilFrame(b []byte, kind, flags byte, id uint32, payload []byte) []byte {
	b = append(b, byte(len(payload)>>16), byte(len(payload)>>8), byte(len(payload)), kind, flags)
	b = binary.BigEndian.AppendUint32(b, id)
	return append(b, payload...)
}

// evilHeaders encodes without a table, so that the blocks can be sent in any order.
func evilHeaders(fields ...string) (block []byte) {
	for i := 0; i < len(fields); i += 2 {
		block = append(block, 0, byte(len(fields[i])))
		block = append(block, fields[i]...)
		block = append(block, 0x7f)
		for rest := len(fields[i+1]) - 127; ; {
			if rest < 0 { // short: no extension
				block[len(block)-1] = byte(len(fields[i+1]))
				break
			}
			for ; rest >= 128; rest >>= 7 {
				block = append(block, byte(rest)|0x80)
			}
			block = append(block, byte(rest))
			break
		}
		block = append(block, fields[i+1]...)
	}
	return
}

func evilAnswer(stream *evilStream) []byte {
	b := evilFrame(nil, 0x1, 0x4, stream.id, evilHeaders(":status", "200"))
	return evilFrame(b, 0x0, 0x1, stream.id, []byte("the answer to a request that was sent again"))
}

type evilScript struct {
	seed     int64
	sessions int
	window   int
	oneMode  []bool // stream-one
	content  [][]byte
	steps    []evilStep
	fatal    string
	exceeds  bool // an answer has more data than its Content-Length, which the direct way does not look at
}

func pad(random *rand.Rand, flags byte, data []byte) (byte, []byte) {
	if random.Intn(4) > 0 {
		return flags, data
	}
	padding := []int{0, 1, 20, 255}[random.Intn(4)]
	b := append([]byte{byte(padding)}, data...)
	return flags | 0x8, append(b, make([]byte, padding)...)
}

// newEvilScript makes frames from a seed: mostly a server that keeps to the rules in unusual forms, then maybe one that does not.
func newEvilScript(seed int64) *evilScript {
	random := rand.New(rand.NewSource(seed))
	s := &evilScript{seed: seed, sessions: 1 + random.Intn(8), window: []int{70000, 200000, 1 << 20}[random.Intn(3)]}
	add := func(name string, stream int, frame []byte) *evilStep {
		s.steps = append(s.steps, evilStep{name: name, frame: frame, stream: stream})
		return &s.steps[len(s.steps)-1]
	}
	type state struct {
		id      uint32
		phase   int // 0 before the answer, 1 data, 2 over
		content []byte
		length  int // what is said to come, -1 unknown
		sent    int
	}
	var streams []*state
	for i := range s.sessions {
		s.oneMode = append(s.oneMode, random.Intn(2) == 0)
		streams = append(streams, &state{id: uint32(2*i + 1)})
		s.content = append(s.content, nil)
	}
	headers := func(i int, name string, end bool, block []byte) {
		id := streams[i].id
		var flags byte
		if end {
			flags = 1
		}
		if random.Intn(4) == 0 && len(block) > 4 { // in several frames, which nothing may come between
			at := 1 + random.Intn(len(block)-2)
			frame := evilFrame(nil, 0x1, flags, id, block[:at])
			if random.Intn(2) == 0 {
				frame = evilFrame(frame, 0x9, 0, id, nil)
			}
			add(name+" in parts", i, evilFrame(frame, 0x9, 0x4, id, block[at:]))
			return
		}
		payload := block
		if random.Intn(4) == 0 {
			flags |= 0x20
			payload = append([]byte{0, 0, 0, 0, 16}, payload...)
		}
		flags, payload = pad(random, flags, payload)
		add(name, i, evilFrame(nil, 0x1, flags|0x4, id, payload))
	}
	data := func(i int, end bool, size int) {
		stream := streams[i]
		b := make([]byte, size)
		random.Read(b)
		if stream.content != nil {
			b = stream.content[:min(size, len(stream.content))]
			stream.content = stream.content[len(b):]
		}
		s.content[i] = append(s.content[i], b...)
		stream.sent += len(b)
		if stream.length >= 0 && stream.sent > stream.length {
			s.exceeds = true
		}
		var flags byte
		if end {
			flags = 1
		}
		room := 16384 - len(b)
		if room >= 256 {
			flags, b = pad(random, flags, b)
		}
		add("data", i, evilFrame(nil, 0x0, flags, stream.id, b)).flow = len(b)
	}
	sizes := []int{0, 1, 100, 1000, 4000, 8192, 16128, 16384}
	count := 5 + random.Intn(200)
	open := s.sessions
	for range count {
		if open == 0 {
			break
		}
		i := random.Intn(s.sessions)
		stream := streams[i]
		switch what := random.Intn(100); {
		case what < 4:
			add("ping", -1, evilFrame(nil, 0x6, 0, 0, []byte("12345678")))
		case what < 6:
			add("priority", -1, evilFrame(nil, 0x2, 0, stream.id, []byte{0, 0, 0, 0, 1}))
		case what < 9:
			kind := byte(0x0a + random.Intn(200))
			if kind == 0x10 { // PRIORITY_UPDATE, an error for a client
				kind++
			}
			add("unknown frame", -1, evilFrame(nil, kind, byte(random.Intn(256)), stream.id*uint32(random.Intn(2)), make([]byte, random.Intn(300))))
		case what < 11:
			add("settings", -1, evilFrame(nil, 0x4, 0, 0, []byte{0, 4, 0, 2, 0, 0, 0, 5, 0, 0x10, 0, 0, 0, 3, 0, 0, 0, 200}))
		case what < 13:
			add("window", -1, evilFrame(nil, 0x8, 0, stream.id*uint32(random.Intn(2)), []byte{0, 0, 1, 0}))
		case what < 30:
			if len(s.steps) == 0 {
				continue
			}
			s.steps[len(s.steps)-1].pause = time.Duration(1+random.Intn(20)) * time.Millisecond
		case stream.phase == 0:
			for random.Intn(5) == 0 {
				headers(i, "early hints", false, evilHeaders(":status", "103", "link", "x"))
			}
			fields := []string{":status", "200", "x-long", strings.Repeat("v", random.Intn(400))}
			stream.length = -1
			switch random.Intn(10) {
			case 0: // packed
				content := make([]byte, random.Intn(50000))
				random.Read(content)
				var b bytes.Buffer
				w := gzip.NewWriter(&b)
				w.Write(content)
				w.Close()
				stream.content = b.Bytes()
				fields = append(fields, "content-encoding", "gzip")
			case 1:
				stream.length = random.Intn(40000)
				fields = append(fields, "content-length", strconv.Itoa(stream.length))
			case 2:
				fields[1] = []string{"404", "502", "204", "206"}[random.Intn(4)]
			case 3:
				if random.Intn(4) == 0 {
					headers(i, "answer without data", true, evilHeaders(fields...))
					stream.phase = 2
					open--
					continue
				}
			}
			headers(i, "answer "+fields[1], false, evilHeaders(fields...))
			stream.phase = 1
		case stream.phase == 1 && what < 90:
			size := sizes[random.Intn(len(sizes))]
			if stream.length >= 0 && random.Intn(100) > 0 {
				size = min(size, stream.length-stream.sent)
			}
			data(i, false, max(0, size))
		case stream.phase == 1:
			if stream.length > stream.sent && random.Intn(3) > 0 { // keep the promise
				for stream.sent < stream.length {
					data(i, false, min(16384, stream.length-stream.sent))
				}
			}
			for len(stream.content) > 0 && random.Intn(20) > 0 {
				data(i, false, 1+random.Intn(16384))
			}
			switch random.Intn(5) {
			case 0:
				headers(i, "trailers", true, evilHeaders("x-end", "1"))
			case 1:
				code := []byte{0, 1, 2, 7, 8}[random.Intn(5)]
				add("reset "+strconv.Itoa(int(code)), i, evilFrame(nil, 0x3, 0, stream.id, []byte{0, 0, 0, code}))
			case 2:
				add("end", i, evilFrame(nil, 0x0, 1, stream.id, nil))
			default:
				size := sizes[random.Intn(len(sizes))]
				if stream.length >= 0 || stream.content != nil {
					size = 0
				}
				data(i, true, size)
			}
			stream.phase = 2
			open--
		}
	}
	i := random.Intn(s.sessions)
	stream := streams[i]
	switch what := random.Intn(24); what {
	case 0:
		s.fatal = "a promise"
		add(s.fatal, -1, evilFrame(nil, 0x5, 0x4, stream.id, append([]byte{0, 0, 0, 2}, evilHeaders(":status", "200")...)))
	case 1:
		s.fatal = "data for a stream that was never opened"
		add(s.fatal, -1, evilFrame(nil, 0x0, 0, 4001, []byte("data")))
	case 2:
		s.fatal = "too long a frame"
		add(s.fatal, -1, evilFrame(nil, 0x0, 0, stream.id, make([]byte, 16385)))
	case 3:
		s.fatal = "more padding than the frame is long"
		add(s.fatal, -1, evilFrame(nil, 0x0, 0x8, stream.id, []byte("\x101234")))
	case 4:
		s.fatal = "a continuation of nothing"
		add(s.fatal, -1, evilFrame(nil, 0x9, 0x4, stream.id, nil))
	case 5:
		s.fatal = "data inside of headers"
		add(s.fatal, -1, evilFrame(evilFrame(nil, 0x1, 0, stream.id, evilHeaders(":status", "200")), 0x0, 0, stream.id, []byte("data")))
	case 6:
		s.fatal = "an acknowledgement of nothing"
		add(s.fatal, -1, evilFrame(evilFrame(nil, 0x4, 1, 0, nil), 0x4, 1, 0, nil))
	case 7:
		s.fatal = "settings of a wrong length"
		add(s.fatal, -1, evilFrame(nil, 0x4, 0, 0, []byte("1234567")))
	case 8:
		s.fatal = "a block of headers that is none"
		add(s.fatal, -1, evilFrame(nil, 0x1, 0x4, stream.id, []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}))
	case 9:
		s.fatal = "a reset of the connection's own stream"
		add(s.fatal, -1, evilFrame(nil, 0x3, 0, 0, []byte{0, 0, 0, 8}))
	case 10:
		s.fatal = "the end of the connection inside of a frame"
		add(s.fatal, -1, evilFrame(nil, 0x0, 0, stream.id, make([]byte, 100))[:9+random.Intn(100)]).ending = io.EOF
	case 11:
		s.fatal = "the end of the connection inside of a header"
		add(s.fatal, -1, evilFrame(nil, 0x0, 0, stream.id, nil)[:1+random.Intn(8)]).ending = io.EOF
	case 12:
		s.fatal = "a connection reset"
		add(s.fatal, -1, nil).ending = &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	case 13:
		s.fatal = "a goodbye and the end"
		add(s.fatal, -1, evilFrame(nil, 0x7, 0, 0, []byte{0, 0, 0, byte(stream.id), 0, 0, 0, byte(random.Intn(3)), 'b', 'y', 'e'})).ending = io.EOF
	case 14:
		s.fatal = "a goodbye"
		add(s.fatal, -1, evilFrame(nil, 0x7, 0, 0, []byte{0, 0, 0, byte(stream.id), 0, 0, 0, byte(random.Intn(3)), 'b', 'y', 'e'}))
	case 15:
		s.fatal = "data behind an end"
		add(s.fatal, -1, evilFrame(evilFrame(nil, 0x0, 1, stream.id, nil), 0x0, 0, stream.id, []byte("data")))
	case 16:
		s.fatal = "a second block of headers without an end"
		add(s.fatal, -1, evilFrame(evilFrame(nil, 0x1, 0x4, stream.id, evilHeaders(":status", "200")), 0x1, 0x4, stream.id, evilHeaders("x", "y")))
	case 17:
		s.fatal = "a window of the upload that is too large"
		add(s.fatal, -1, evilFrame(nil, 0x8, 0, stream.id*uint32(random.Intn(2)), []byte{0x7f, 0xff, 0xff, 0xff}))
	case 18:
		s.fatal = "a window update of nothing"
		add(s.fatal, -1, evilFrame(nil, 0x8, 0, stream.id*uint32(random.Intn(2)), []byte{0, 0, 0, 0}))
	case 19:
		s.fatal = "an answer without a status"
		add(s.fatal, -1, evilFrame(nil, 0x1, 0x4, stream.id, evilHeaders("x", "y")))
	default: // the connection ends in good order, later
	}
	return s
}

type evilResult struct {
	size int
	hash uint32
	data []byte
	err  string
	at   time.Duration // since the server has said everything
	bad  string        // what is wrong with it by itself
}

func (r evilResult) String() string {
	return fmt.Sprintf("%d bytes %08x, %q, %v%s", r.size, r.hash, r.err, r.at, r.bad)
}

type evilDialer struct {
	N.Dialer
	dial func() tls.Conn
}

func (d *evilDialer) DialTLSContext(context.Context, M.Socksaddr) (tls.Conn, error) {
	return d.dial(), nil
}

// evilRawConn gives a socket that never blocks to whoever wants to write, in the time of synctest.
type evilRawConn struct{ fd int }

func (c evilRawConn) Control(f func(fd uintptr)) error { f(uintptr(c.fd)); return nil }
func (c evilRawConn) Read(func(fd uintptr) bool) error { panic("not used") }
func (c evilRawConn) Write(f func(fd uintptr) bool) error {
	for !f(uintptr(c.fd)) {
		time.Sleep(time.Millisecond)
	}
	return nil
}

type evilRelay interface {
	CanRelay() bool
	RelayTo(socket syscall.RawConn, moved func(n int)) error
}

// evilRead reads a session to its end in one of several ways.
func evilRead(random *rand.Rand, how int, conn net.Conn) (data []byte, bad string, err error) {
	switch how {
	case 1: // the copy loop
		waiter, _ := conn.(N.ReadWaitCreator).CreateReadWaiter()
		options := N.ReadWaitOptions{FrontHeadroom: 30 * random.Intn(2), RearHeadroom: 16 * random.Intn(2)}
		waiter.InitializeReadWaiter(options)
		for {
			var buffer *buf.Buffer
			buffer, err = waiter.WaitReadBuffer()
			if err != nil {
				return
			}
			if buffer.IsEmpty() || buffer.Start() < options.FrontHeadroom || buffer.FreeLen() < options.RearHeadroom {
				bad = " NO DATA OR HEADROOM"
			}
			data = append(data, buffer.Bytes()...)
			buffer.Release()
		}
	case 2: // later
		time.Sleep(time.Duration(random.Intn(30)) * time.Second)
	case 3: // to a socket
		relay, isRelay := conn.(evilRelay)
		if !isRelay || !relay.CanRelay() {
			break
		}
		pair, pairErr := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
		if pairErr != nil {
			return nil, "SOCKETPAIR", pairErr
		}
		defer unix.Close(pair[1])
		unix.SetsockoptInt(pair[0], unix.SOL_SOCKET, unix.SO_SNDBUF, 4096)
		received := make(chan []byte)
		slow := rand.New(rand.NewSource(int64(random.Intn(1000))))
		go func() {
			var all []byte
			b := make([]byte, 30000)
			for {
				n, readErr := unix.Read(pair[1], b[:1+slow.Intn(len(b))])
				if n > 0 {
					all = append(all, b[:n]...)
					if slow.Intn(10) == 0 {
						time.Sleep(time.Millisecond)
					}
				} else if readErr == unix.EAGAIN {
					time.Sleep(time.Millisecond)
				} else if readErr != unix.EINTR {
					received <- all
					return
				}
			}
		}()
		moved := 0
		relayErr := relay.RelayTo(evilRawConn{pair[0]}, func(n int) { moved += n })
		unix.Close(pair[0])
		data = <-received
		if relayErr != nil || moved != len(data) {
			bad = fmt.Sprintf(" RELAY %v, %d told, %d came", relayErr, moved, len(data))
		}
	}
	for {
		b := make([]byte, 1+random.Intn(40000))
		var n int
		n, err = conn.Read(b)
		data = append(data, b[:n]...)
		if err != nil {
			return
		}
		if how == 4 && random.Intn(3) == 0 {
			time.Sleep(time.Millisecond)
		}
	}
}

// evilTime is when the server ends a connection that it has not ended before.
const evilTime = 100 * time.Second

// run plays the script and tells what each session got.
func (s *evilScript) run(t *testing.T, waits bool) (results []evilResult) {
	synctest.Test(t, func(t *testing.T) {
		random := rand.New(rand.NewSource(s.seed))
		var access sync.Mutex
		var servers []*evilServer
		connection := func() pooledConnection {
			return newHTTP2Connection(&evilDialer{dial: func() tls.Conn {
				access.Lock()
				defer access.Unlock()
				below := newEvilConn()
				expected := s.sessions
				if len(servers) > 0 {
					expected = 0
				}
				servers = append(servers, newEvilServer(below, expected, evilAnswer))
				below.set(func() {
					below.records = append(below.records, evilFrame(evilFrame(nil, 0x4, 0, 0, []byte{0, 4, 0, 1, 0, 0}), 0x8, 0, 0, []byte{0, 1, 0, 0}))
				})
				if waits {
					return &evilWaitConn{evilConn: below}
				}
				return below
			}}, M.Socksaddr{}, 45*time.Second, s.window)
		}
		up, err := newRequestConfig(option.V2RayXHTTPBaseOptions{Host: "example.com"}, modePacketUp)
		require.NoError(t, err)
		ctx, cancel := context.WithCancel(context.Background())
		pool := newPool(ctx, xmuxConfig{}, connection)
		pool.watched = true
		packet := &Client{mode: modePacketUp, up: up, down: up, upScheme: "https", downScheme: "https", upPool: pool, downPool: pool}
		one := *packet
		one.mode = modeStreamOne
		conns := make([]net.Conn, s.sessions)
		for i := range conns {
			client := packet
			if s.oneMode[i] {
				client = &one
			}
			conns[i], err = client.DialContext(ctx)
			require.NoError(t, err)
			servers[0].waitRequests(i + 1)
		}
		results = make([]evilResult, s.sessions)
		var said atomic.Pointer[time.Time]
		var group sync.WaitGroup
		for i, conn := range conns {
			group.Add(1)
			how := random.Intn(5)
			source := rand.New(rand.NewSource(random.Int63()))
			go func() {
				defer group.Done()
				stop := time.AfterFunc(evilTime+100*time.Second, func() {
					results[i].bad += " HANGS"
					conn.Close()
				})
				data, bad, readErr := evilRead(source, how, conn)
				stop.Stop()
				results[i].size, results[i].hash, results[i].data, results[i].err = len(data), crc32.ChecksumIEEE(data), data, readErr.Error()
				results[i].bad += bad
				if since := said.Load(); since != nil {
					results[i].at = time.Since(*since)
				}
				if how == 2 && results[i].at < 30*time.Second {
					results[i].at = 0
				}
				_, again := conn.Read(make([]byte, 10))
				if again == nil {
					results[i].bad += " DATA BEHIND THE END"
				}
			}()
		}
		servers[0].play(random, s.steps)
		now := time.Now()
		said.Store(&now)
		time.Sleep(evilTime)
		access.Lock()
		all := slices.Clone(servers)
		access.Unlock()
		for _, server := range all {
			server.conn.set(func() {
				if server.conn.ending == nil {
					server.conn.ending = io.EOF
				}
			})
		}
		group.Wait()
		for _, conn := range conns {
			conn.Close()
		}
		time.Sleep(10 * time.Second)
		cancel()
		pool.close()
		synctest.Wait()
	})
	return
}

func evilSame(one, other evilResult) bool {
	return one.size == other.size && one.hash == other.hash && one.bad == "" && other.bad == "" &&
		(one.at-other.at).Abs() < time.Second && evilEnd(one.err) == evilEnd(other.err)
}

// evilEnd is the kind of an end: the words for a broken connection differ.
func evilEnd(err string) string {
	return strings.Replace(err, "http2: a frame with more padding than it is long", "connection error: PROTOCOL_ERROR", 1)
}

func evilSeeds(t *testing.T) (from, to int64) {
	from, to = 1, 400
	if seeds := os.Getenv("EVIL_SEEDS"); seeds != "" {
		first, last, _ := strings.Cut(seeds, "-")
		from, _ = strconv.ParseInt(first, 10, 64)
		to, _ = strconv.ParseInt(last, 10, 64)
	}
	return
}

func TestEvilServer(t *testing.T) {
	if os.Getenv("GODEBUG") == "" {
		log.SetOutput(io.Discard) // the client of the library writes of every frame it does not know
	}
	defer log.SetOutput(os.Stderr)
	from, to := evilSeeds(t)
	differences := make(map[string]int)
	fatal := make(map[string]int)
	longer, halves, later := 0, 0, 0
	dump := os.Getenv("EVIL_DUMP")
	var lines []string
	for seed := from; seed <= to; seed++ {
		script := newEvilScript(seed)
		fatal[script.fatal]++
		if from == to {
			for _, step := range script.steps {
				t.Logf("%s, session %d, %d, pause %v, %v", step.name, step.stream, step.flow, step.pause, step.ending)
			}
		}
		library := script.run(t, false)
		if dump != "" {
			for i, result := range library {
				lines = append(lines, fmt.Sprintf("%d %d %v", seed, i, result))
			}
		}
		direct := script.run(t, true)
		for i := range library {
			if library[i].bad+direct[i].bad == "" {
				if script.exceeds {
					longer++
					continue
				}
				if script.fatal == "the end of the connection inside of a frame" && library[i].size <= direct[i].size && bytes.HasPrefix(direct[i].data, library[i].data) {
					halves++ // the client of the library waits for the whole frame
					continue
				}
				if script.fatal == "data inside of headers" && library[i].at < time.Second && direct[i].at < 60*time.Second && bytes.HasPrefix(direct[i].data, library[i].data) {
					later++ // the client does not see the data and misses the end of the headers when it pings
					continue
				}
			}
			if !evilSame(library[i], direct[i]) {
				key := script.fatal
				if differences[key] < 3 {
					t.Logf("seed %d, %d sessions, %q, session %d:\n  library %v\n  direct  %v", seed, script.sessions, script.fatal, i, library[i], direct[i])
				}
				differences[key]++
			}
		}
	}
	if dump != "" {
		require.NoError(t, os.WriteFile(dump, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
	}
	t.Log("scripts:", fatal)
	t.Log("sessions in scripts with more data than a Content-Length:", longer, "with a part of the last frame:", halves, "that end later, data inside of headers:", later)
	if len(differences) > 0 {
		t.Errorf("sessions that differ: %v", differences)
	}
}
