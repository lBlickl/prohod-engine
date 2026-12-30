//go:build unix

package route

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/readwait"
	"github.com/sagernet/sing/common"
	singBufio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// pushStream is a stream as quic-go has it: Peek waits, and RelayTo writes what comes to the socket.
type pushStream struct {
	net.Conn
	reader  *bufio.Reader
	off     bool
	fail    error
	relayed atomic.Int64 // bytes written by RelayTo
	calls   int
	most    int64 // RelayTo gives up after so many bytes, as it does for a deadline
}

func (s *pushStream) Read(p []byte) (int, error) { return s.reader.Read(p) }
func (s *pushStream) Peek(p []byte) (int, error) {
	data, err := s.reader.Peek(len(p))
	return copy(p, data), err
}
func (s *pushStream) CanRelay() bool { return !s.off }
func (s *pushStream) RelayTo(socket syscall.RawConn, moved func(n int)) error {
	s.calls++
	if s.fail != nil {
		return s.fail
	}
	buffer := make([]byte, 5000)
	for s.most == 0 || s.relayed.Load() < s.most {
		n, err := s.reader.Read(buffer)
		for data := buffer[:n]; len(data) > 0; {
			var written int
			var writeErr error
			err := socket.Write(func(fd uintptr) bool {
				written, writeErr = syscall.Write(int(fd), data)
				return writeErr != syscall.EAGAIN
			})
			if err = errors.Join(err, writeErr); err != nil {
				return err
			}
			data = data[written:]
			s.relayed.Add(int64(written))
			moved(written)
		}
		if err != nil {
			return nil
		}
	}
	return nil
}

// lateReader can be left out only after the first data, as a connection of the URL test group is.
type lateReader struct {
	net.Conn
	began bool
}

func (c *lateReader) Upstream() any           { return c.Conn }
func (c *lateReader) ReaderReplaceable() bool { return c.began }
func (c *lateReader) WriterReplaceable() bool { return true }
func (c *lateReader) CreateReadWaiter() (N.ReadWaiter, bool) {
	waiter, created := singBufio.CreateReadWaiter(c.Conn)
	return waiter, created && func() bool { c.began = true; return true }()
}

// lateWriter answers before the first data, as an inbound of SOCKS does.
type lateWriter struct {
	net.Conn
	answered bool
}

func (c *lateWriter) Upstream() any               { return c.Conn }
func (c *lateWriter) ReaderReplaceable() bool     { return true }
func (c *lateWriter) WriterReplaceable() bool     { return c.answered }
func (c *lateWriter) NeedHandshakeForWrite() bool { return !c.answered }
func (c *lateWriter) Write(p []byte) (int, error) {
	if c.answered {
		return c.Conn.Write(p)
	}
	c.answered = true
	_, err := c.Conn.Write(append([]byte("answer"), p...))
	return len(p), err
}

func socketPair(t *testing.T) (near, far net.Conn) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	far, err = net.Dial("tcp4", listener.Addr().String())
	require.NoError(t, err)
	near, err = listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { near.Close(); far.Close() })
	return near, far
}

func TestRelayDownload(t *testing.T) {
	content := make([]byte, 3<<20)
	for i := range content {
		content[i] = byte(rand.Uint32())
	}
	group := interrupt.NewGroup()
	for _, c := range []struct {
		name   string
		stream func(*pushStream)
		source func(net.Conn) net.Conn // between the stream and the copy
		client func(near net.Conn) net.Conn
		pipe   bool // the client is no socket
		answer string
		relays bool
	}{
		{name: "plain", relays: true},
		{name: "groups", relays: true, source: func(conn net.Conn) net.Conn {
			return group.NewConn(&lateReader{Conn: group.NewConn(conn, false)}, false)
		}},
		{name: "answering inbound", relays: true, answer: "answer", client: func(near net.Conn) net.Conn { return &lateWriter{Conn: near} }},
		{name: "given up", relays: true, stream: func(s *pushStream) { s.most = 100000 }},
		{name: "switched off", stream: func(s *pushStream) { s.off = true }},
		{name: "converting source", source: func(conn net.Conn) net.Conn {
			return &lateReader{Conn: struct{ net.Conn }{conn}}
		}},
		{name: "client is no socket", pipe: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			remote, server := net.Pipe()
			stream := &pushStream{Conn: remote, reader: bufio.NewReaderSize(remote, 16384)}
			if c.stream != nil {
				c.stream(stream)
			}
			near, far := socketPair(t)
			if c.pipe {
				near, far = net.Pipe()
			}
			source, client := readwait.NewQUICStreamConn(stream), near
			if c.source != nil {
				source = c.source(source)
			}
			if c.client != nil {
				client = c.client(client)
			}
			var read, written atomic.Int64
			source = singBufio.NewInt64CounterConn(source, []*atomic.Int64{&read}, nil)
			client = singBufio.NewInt64CounterConn(client, nil, []*atomic.Int64{&written})
			go func() {
				server.Write(content[:1000]) // the first data
				time.Sleep(10 * time.Millisecond)
				server.Write(content[1000:])
				server.Close()
			}()
			copied := make(chan error, 1)
			go func() {
				_, err := copyConnection(client, source)
				near.Close()
				copied <- err
			}()
			got, err := io.ReadAll(far)
			require.NoError(t, err)
			require.NoError(t, <-copied)
			require.True(t, bytes.Equal(append([]byte(c.answer), content...), got))
			require.EqualValues(t, len(content), read.Load())
			require.EqualValues(t, len(content), written.Load())
			switch {
			case !c.relays:
				require.Zero(t, stream.calls)
			case stream.most > 0:
				require.GreaterOrEqual(t, stream.relayed.Load(), stream.most)
			default:
				require.EqualValues(t, len(content)-1000, stream.relayed.Load())
			}
		})
	}
}

func TestRelayDownloadErrors(t *testing.T) {
	remote, server := net.Pipe()
	stream := &pushStream{Conn: remote, reader: bufio.NewReader(remote), fail: errors.New("socket")}
	near, _ := socketPair(t)
	go server.Write([]byte("first"))
	require.ErrorIs(t, common.Error(copyConnection(near, readwait.NewQUICStreamConn(stream))), stream.fail)

	// a client that is gone before the first data
	near.Close()
	stream.fail = nil
	go server.Write([]byte("first"))
	require.ErrorIs(t, common.Error(copyConnection(near, readwait.NewQUICStreamConn(stream))), net.ErrClosed)

	// a server that ends without data, and one that fails
	near, _ = socketPair(t)
	server.Close()
	stream.calls = 0
	require.NoError(t, common.Error(copyConnection(near, readwait.NewQUICStreamConn(stream))))
	remote.Close()
	require.ErrorIs(t, common.Error(copyConnection(near, readwait.NewQUICStreamConn(stream))), io.ErrClosedPipe)
	require.Zero(t, stream.calls)
}

type streamDialer struct {
	N.Dialer
	conn net.Conn
}

func (d *streamDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return d.conn, nil
}

// The connection manager puts its own counters and guards around both ends: the relay has to see
// through them, and the guard has to see the bytes.
func TestRelayDownloadManaged(t *testing.T) {
	manager := NewConnectionManager(context.Background(), logger.NOP())
	remote, server := net.Pipe()
	stream := &pushStream{Conn: remote, reader: bufio.NewReader(remote)}
	near, far := socketPair(t)
	closed := make(chan error, 1)
	manager.NewConnection(context.Background(), &streamDialer{conn: readwait.NewQUICStreamConn(stream)}, manager.TrackConn(near),
		adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("example.com", 443)}, func(err error) { closed <- err })
	server.Write([]byte("first "))
	manager.guard.access.Lock()
	var record *guardedConn
	for record = range manager.guard.conns {
	}
	manager.guard.access.Unlock()
	record.last.Store(0)
	time.Sleep(20 * time.Millisecond) // the first data has gone
	server.Write([]byte("second"))
	got := make([]byte, 12)
	_, err := io.ReadFull(far, got)
	require.NoError(t, err)
	require.Equal(t, "first second", string(got))
	// the stream counts after it has written: the data may be here before that
	require.Eventually(t, func() bool { return stream.relayed.Load() == 6 }, time.Second, time.Millisecond)
	require.Eventually(t, func() bool { return record.last.Load() == guardClock.Load() }, time.Second, time.Millisecond)

	server.Close() // the end of the server closes one direction, the client has the other
	_, err = far.Read(got)
	require.ErrorIs(t, err, io.EOF)
	far.Close()
	<-closed
	require.Zero(t, manager.guard.count())
}
