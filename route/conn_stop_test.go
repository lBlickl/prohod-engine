//go:build with_quic

package route

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	mathRand "math/rand/v2"
	"net"
	"os"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/readwait"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// stoppedConn is a stream as the protocols over QUIC give it to the connection manager.
type stoppedConn struct {
	*quic.Stream
	early bool        // the stop comes while the first data is written, with the request of the protocol
	late  atomic.Bool // the end is read when the stop is there too, and the upload hears of it last: when the stream is closed
}

func (c *stoppedConn) LocalAddr() net.Addr  { return M.Socksaddr{} }
func (c *stoppedConn) RemoteAddr() net.Addr { return M.Socksaddr{} }
func (c *stoppedConn) NeedHandshake() bool  { return c.early }
func (c *stoppedConn) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if err == io.EOF && c.late.Load() {
		<-c.Context().Done()
	}
	return n, err
}

func (c *stoppedConn) Write(p []byte) (int, error) {
	n, err := c.Stream.Write(p)
	for c.early && err == nil {
		time.Sleep(time.Millisecond)
		n, err = c.Stream.Write(p)
	}
	return n, c.heard(err)
}

func (c *stoppedConn) RelayFrom(socket syscall.RawConn, moved func(n int)) error {
	return c.heard(c.Stream.RelayFrom(socket, moved))
}

func (c *stoppedConn) heard(err error) error {
	for wait := 0; err != nil && wait < 1000 && c.late.Load(); wait++ { // a second at most
		time.Sleep(time.Millisecond)
	}
	return err
}

func (c *stoppedConn) Close() error {
	c.late.Store(false)
	c.CancelRead(0)
	err := c.Stream.Close()
	c.SetWriteDeadline(time.Now())
	return err
}

// stoppedPair is a connection through the manager: what the client has, and the stream of the server.
type stoppedPair struct {
	manager *ConnectionManager
	near    net.Conn
	client  *net.TCPConn
	server  *quic.Stream
	closed  chan error
}

func quicConns(t *testing.T, mode quic.IOMode) (client, server *quic.Conn) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}, NextProtos: []string{"stop"}}, &quic.Config{MaxIncomingStreams: 1000})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	socket, err := net.Dial("udp4", listener.Addr().String())
	require.NoError(t, err)
	client, err = quic.DialConn(t.Context(), socket, &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"stop"}}, &quic.Config{IOMode: mode})
	require.NoError(t, err)
	t.Cleanup(func() { client.CloseWithError(0, ""); socket.Close() })
	server, err = listener.Accept(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { server.CloseWithError(0, "") }) // the packet with the end of the client may be lost
	return client, server
}

func newStoppedPair(t *testing.T, client, server *quic.Conn, early bool, wrap ...func(near, remote net.Conn) (net.Conn, net.Conn)) *stoppedPair {
	stream, err := client.OpenStreamSync(t.Context())
	require.NoError(t, err)
	p := &stoppedPair{manager: NewConnectionManager(t.Context(), logger.NOP()), closed: make(chan error, 1)}
	var far net.Conn
	p.near, far = socketPair(t)
	p.client = far.(*net.TCPConn)
	source, remote := p.near, readwait.NewQUICStreamConn(&stoppedConn{Stream: stream, early: early})
	for _, wrap := range wrap {
		source, remote = wrap(source, remote)
	}
	started := make(chan struct{})
	go func() {
		p.manager.NewConnection(context.Background(), &streamDialer{conn: remote},
			p.manager.TrackConn(source), adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("example.com", 443)}, func(err error) { p.closed <- err })
		close(started)
	}()
	_, err = p.client.Write([]byte("request"))
	require.NoError(t, err)
	p.server, err = server.AcceptStream(t.Context())
	require.NoError(t, err)
	t.Cleanup(func() { <-started })
	return p
}

// ended checks that the manager has nothing of the connection any more.
func (p *stoppedPair) ended(t *testing.T) {
	select {
	case <-p.closed:
	case <-time.After(time.Second):
		require.FailNow(t, "the connection has not ended")
	}
	require.Zero(t, p.manager.guard.count())
	require.Eventually(t, func() bool {
		return p.manager.Count() == 0 && errors.Is(p.near.SetDeadline(time.Time{}), net.ErrClosed)
	}, time.Second, time.Millisecond)
}

func noGoroutineStays(t *testing.T) {
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		for wait := 0; runtime.NumGoroutine() > before; wait++ {
			if wait == 200 {
				stacks := make([]byte, 1<<20)
				require.FailNow(t, "goroutines are left", "%d before\n%s", before, stacks[:runtime.Stack(stacks, true)])
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
}

var stopModes = map[string]quic.IOMode{"off": quic.IOModeOff, "one": quic.IOModeOne, "loop": quic.IOModeLoop, "batch": quic.IOModeBatch}

func TestStoppedUpload(t *testing.T) {
	noGoroutineStays(t)
	block := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	for name, mode := range stopModes {
		t.Run(name, func(t *testing.T) {
			client, server := quicConns(t, mode)
			for _, test := range []struct {
				name   string
				answer int
				early  bool // the stop comes while the first data is being written
				late   bool // it comes after the end of the download
				reads  bool // the client reads while it sends, else after everything was sent
				slow   time.Duration
			}{
				{name: "5 bytes", answer: 5},
				{name: "1000 bytes", answer: 1000},
				{name: "3000 bytes", answer: 3000},
				{name: "10000 bytes", answer: 10000},
				{name: "3 MB", answer: 3 << 20, reads: true},
				{name: "3 MB, reading last", answer: 3 << 20},
				{name: "a long download", answer: 100000, reads: true, slow: 100 * time.Millisecond},
				{name: "first data", answer: 3000, early: true},
				{name: "stop after the answer", answer: 3000, late: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					p := newStoppedPair(t, client, server, test.early)
					answer := make([]byte, test.answer)
					rand.Read(answer)
					go func() {
						if !test.late {
							p.server.CancelRead(0)
							time.Sleep(50 * time.Millisecond) // the upload hears of the stop first
						}
						for rest := answer; len(rest) > 0; {
							n := min(len(rest), 1<<20)
							if test.slow > 0 {
								time.Sleep(test.slow)
								n = min(len(rest), 5000)
							}
							p.server.Write(rest[:n])
							rest = rest[n:]
						}
						p.server.Close()
						if test.late {
							time.Sleep(50 * time.Millisecond)
							p.server.CancelRead(0)
						}
					}()
					got := make(chan []byte, 1)
					read := func() {
						data, err := io.ReadAll(p.client)
						require.NoError(t, err)
						got <- data
					}
					if test.reads {
						go read()
					}
					for range 128 {
						_, err := p.client.Write(block)
						require.NoError(t, err)
					}
					if !test.reads {
						time.Sleep(100 * time.Millisecond)
						read()
					}
					require.True(t, bytes.Equal(answer, <-got))
					p.client.Close()
					p.ended(t)
				})
			}
		})
	}
}

// A stopped upload does not keep the connection when anybody ends it while the server is silent.
func TestStoppedUploadGivenUp(t *testing.T) {
	noGoroutineStays(t)
	for name, mode := range stopModes {
		for reason, end := range map[string]func(p *stoppedPair, client *quic.Conn, server *quic.Conn){
			"client ends":     func(p *stoppedPair, _, _ *quic.Conn) { p.client.Close() },
			"client resets":   func(p *stoppedPair, _, _ *quic.Conn) { p.client.SetLinger(0); p.client.Close() },
			"server resets":   func(p *stoppedPair, _, _ *quic.Conn) { p.server.CancelWrite(1) },
			"connection dies": func(_ *stoppedPair, _, server *quic.Conn) { server.CloseWithError(0, "") },
			"outbound closed": func(_ *stoppedPair, client, _ *quic.Conn) { client.CloseWithError(0, "") },
			"closed by hand":  func(p *stoppedPair, _, _ *quic.Conn) { p.manager.CloseAll() },
		} {
			t.Run(name+", "+reason, func(t *testing.T) {
				client, server := quicConns(t, mode)
				p := newStoppedPair(t, client, server, false)
				p.server.CancelRead(0)
				_, err := p.client.Write(make([]byte, 1<<20))
				require.NoError(t, err)
				select {
				case <-p.closed:
					require.FailNow(t, "the stop has ended the connection")
				case <-time.After(100 * time.Millisecond):
				}
				end(p, client, server)
				p.ended(t)
				select {
				case <-p.server.Context().Done():
				case <-time.After(time.Second):
					require.FailNow(t, "the server has not heard of it")
				}
			})
		}
	}
}

// greetingConn is an inbound connection that writes an answer of its own with the first data.
type greetingConn struct {
	net.Conn
	greeted atomic.Bool
}

func (c *greetingConn) NeedHandshakeForWrite() bool { return !c.greeted.Load() }
func (c *greetingConn) Upstream() any               { return c.Conn }
func (c *greetingConn) ReaderReplaceable() bool     { return true }
func (c *greetingConn) WriterReplaceable() bool     { return c.greeted.Load() }
func (c *greetingConn) Write(p []byte) (int, error) {
	if !c.greeted.Swap(true) {
		if _, err := c.Conn.Write([]byte("200 ")); err != nil {
			return 0, err
		}
	}
	return c.Conn.Write(p)
}

func greets(near, remote net.Conn) (net.Conn, net.Conn) { return &greetingConn{Conn: near}, remote }

// readAheadOne is an outbound that got the first byte of the server with the answer of a proxy.
func readAheadOne(near, remote net.Conn) (net.Conn, net.Conn) {
	return near, bufio.NewCachedConn(remote, buf.As([]byte{'1'}))
}

// writeUntilError is a client that only writes, for two seconds at most.
func (p *stoppedPair) writeUntilError() error {
	block := make([]byte, 65536)
	for began := time.Now(); time.Since(began) < 2*time.Second; {
		if _, err := p.client.Write(block); err != nil {
			return err
		}
	}
	return nil
}

// A stopped upload whose download ends without a byte has no answer to wait for: the client hears of it at
// once, as before.
func TestStoppedUploadUnanswered(t *testing.T) {
	noGoroutineStays(t)
	for name, mode := range stopModes {
		t.Run(name, func(t *testing.T) {
			client, server := quicConns(t, mode)
			for _, test := range []struct {
				name     string
				stop     time.Duration // when the server stops the upload, and ends the download
				end      time.Duration
				early    bool // the stop comes while the first data is being written
				silent   bool // the client sends no more when the end comes
				inbound  func(near, remote net.Conn) (net.Conn, net.Conn)
				greeting string
			}{
				{name: "at once"},
				{name: "the stop first", end: 50 * time.Millisecond},
				{name: "the end first", stop: 50 * time.Millisecond},
				{name: "first data", early: true},
				{name: "first data, the end later", early: true, end: 50 * time.Millisecond},
				{name: "a silent client", end: 200 * time.Millisecond, silent: true},
				{name: "an answer of the inbound", inbound: greets, greeting: "200 "},
			} {
				t.Run(test.name, func(t *testing.T) {
					if test.inbound == nil {
						test.inbound = func(near, remote net.Conn) (net.Conn, net.Conn) { return near, remote }
					}
					p := newStoppedPair(t, client, server, test.early, test.inbound)
					wrote := make(chan error, 1)
					go func() {
						if test.silent {
							_, err := p.client.Write(make([]byte, 2<<20))
							wrote <- err
						} else {
							wrote <- p.writeUntilError()
						}
					}()
					if !test.early {
						_, err := io.CopyN(io.Discard, p.server, 1<<20)
						require.NoError(t, err)
					}
					stopped := time.AfterFunc(test.stop, func() { p.server.CancelRead(0) })
					defer stopped.Stop()
					time.Sleep(test.end)
					p.server.Close()
					time.Sleep(test.stop)
					p.ended(t)
					if err := <-wrote; test.silent {
						require.NoError(t, err)
					} else {
						require.Error(t, err)
					}
					got, _ := io.ReadAll(p.client) // the end or a reset
					require.Contains(t, []string{"", test.greeting}, string(got))
				})
			}
		})
	}
}

// A client that has written everything hears of the stop by a reset, and only if the end of the download has
// not come to it before. So a download must not end by itself when the stop came in the same packet, although
// the upload has not met it yet.
func TestStoppedUploadWritten(t *testing.T) {
	noGoroutineStays(t)
	for name, mode := range stopModes {
		t.Run(name, func(t *testing.T) {
			client, server := quicConns(t, mode)
			for order, end := range map[string]func(server *quic.Stream){
				"the stop first": func(server *quic.Stream) { server.CancelRead(0); server.Close() },
				"the end first":  func(server *quic.Stream) { server.Close(); server.CancelRead(0) },
			} {
				t.Run(order, func(t *testing.T) {
					p := newStoppedPair(t, client, server, false, func(near, remote net.Conn) (net.Conn, net.Conn) {
						remote.(*readwait.QUICStreamConn).Conn.(*stoppedConn).late.Store(true)
						return near, remote
					})
					// The window of the server is 2 MB: the upload waits, the rest is in the sockets.
					_, err := p.client.Write(make([]byte, 3<<20))
					require.NoError(t, err)
					time.Sleep(20 * time.Millisecond)
					end(p.server)
					_, err = p.client.Read(make([]byte, 1))
					require.ErrorIs(t, err, syscall.ECONNRESET)
					p.ended(t)
				})
			}
		})
	}
}

// One byte is an answer, wherever it is read, and an upload that nobody stopped goes on.
func TestUploadNotGivenUp(t *testing.T) {
	noGoroutineStays(t)
	const size = 8 << 20
	for name, mode := range stopModes {
		t.Run(name, func(t *testing.T) {
			client, server := quicConns(t, mode)
			for _, test := range []struct {
				name   string
				wrap   []func(near, remote net.Conn) (net.Conn, net.Conn)
				writes string
				answer string
				reads  bool // the server ends the download at once and reads the upload to its end
			}{
				{name: "one byte", writes: "1", answer: "1"},
				{name: "one byte after an answer of the inbound", wrap: []func(near, remote net.Conn) (net.Conn, net.Conn){greets}, writes: "1", answer: "200 1"},
				{name: "one byte read ahead", wrap: []func(near, remote net.Conn) (net.Conn, net.Conn){readAheadOne}, answer: "1"},
				{name: "one byte with the handshake", wrap: []func(near, remote net.Conn) (net.Conn, net.Conn){greets, readAheadOne}, answer: "200 1"},
				{name: "no stop", reads: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					p := newStoppedPair(t, client, server, false, test.wrap...)
					if !test.reads {
						p.server.CancelRead(0)
						time.Sleep(20 * time.Millisecond)
					}
					_, err := p.server.Write([]byte(test.writes))
					require.NoError(t, err)
					p.server.Close()
					received := make(chan int64, 1)
					if test.reads {
						time.Sleep(20 * time.Millisecond)
						go func() {
							n, _ := io.Copy(io.Discard, p.server)
							received <- n
						}()
					}
					_, err = p.client.Write(make([]byte, size))
					require.NoError(t, err)
					time.Sleep(20 * time.Millisecond)
					_, err = p.client.Write([]byte("rest"))
					require.NoError(t, err)
					got, err := io.ReadAll(p.client)
					require.NoError(t, err)
					require.Equal(t, test.answer, string(got))
					p.client.Close()
					if test.reads {
						require.EqualValues(t, len("request")+size+len("rest"), <-received)
					}
					p.ended(t)
				})
			}
		})
	}
}

// The stop and the end in any order and close together, without an answer and with one byte.
func TestStoppedUploadOrders(t *testing.T) {
	noGoroutineStays(t)
	for name, mode := range stopModes {
		t.Run(name, func(t *testing.T) {
			client, server := quicConns(t, mode)
			for i := range 300 {
				r := mathRand.New(mathRand.NewPCG(uint64(i), 36))
				p := newStoppedPair(t, client, server, false)
				answer := make([]byte, r.IntN(2))
				wrote := make(chan error, 1)
				go func() {
					if len(answer) == 0 {
						wrote <- p.writeUntilError()
					} else {
						_, err := p.client.Write(make([]byte, 300000))
						wrote <- err
					}
				}()
				steps := []func(){func() { p.server.CancelRead(0) }, func() { p.server.Write(answer); p.server.Close() }}
				first := r.IntN(2)
				steps[first]()
				time.Sleep(time.Duration(r.IntN(3)*r.IntN(400)) * time.Microsecond)
				steps[1-first]()
				err := <-wrote
				if len(answer) == 0 {
					require.Error(t, err, "%d", i)
				} else {
					require.NoError(t, err, "%d", i)
					got, err := io.ReadAll(p.client)
					require.NoError(t, err, "%d", i)
					require.Len(t, got, 1, "%d", i)
					p.client.Close()
				}
				p.ended(t)
			}
		})
	}
}

// failingUpload is an outbound connection that takes only its first data and stays silent.
type failingUpload struct {
	net.Conn
	context context.Context
	wrote   bool
	err     error
}

func (c *failingUpload) CancelRead(quic.StreamErrorCode) {}
func (c *failingUpload) Context() context.Context        { return c.context }
func (c *failingUpload) Write(p []byte) (int, error) {
	if c.wrote {
		return 0, c.err
	}
	c.wrote = true
	return len(p), nil
}

// Every other error of an upload ends both directions at once.
func TestFailedUpload(t *testing.T) {
	for _, test := range []struct {
		err      error
		noStream bool
		stopped  bool
	}{
		{err: syscall.ECONNRESET, noStream: true},
		{err: io.ErrClosedPipe},
		{err: os.ErrDeadlineExceeded},
		{err: &quic.StreamError{}}, // reset by the application
		{err: &quic.ApplicationError{Remote: true}},
		{err: &quic.IdleTimeoutError{}},
		{err: &quic.StreamError{Remote: true, ErrorCode: 5}, stopped: true},
	} {
		manager := NewConnectionManager(t.Context(), logger.NOP())
		remote, server := net.Pipe()
		ctx, cancel := context.WithCancelCause(context.Background())
		var conn net.Conn = &failingUpload{Conn: remote, context: ctx, err: test.err}
		if test.noStream {
			conn = struct{ net.Conn }{conn}
		}
		near, far := socketPair(t)
		closed := make(chan error, 1)
		manager.NewConnection(context.Background(), &streamDialer{conn: conn}, near,
			adapter.InboundContext{Destination: M.ParseSocksaddrHostPort("example.com", 443)}, func(err error) { closed <- err })
		far.Write([]byte("request"))
		time.Sleep(10 * time.Millisecond)
		cancel(test.err)
		far.Write([]byte("rest"))
		select {
		case <-closed:
			require.False(t, test.stopped)
		case <-time.After(100 * time.Millisecond):
			require.True(t, test.stopped, "the connection goes on: %v", test.err)
			far.Close()
			<-closed
		}
		_, err := server.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
	}
}

type withoutDeadlines struct{ net.Conn }

func (withoutDeadlines) SetReadDeadline(time.Time) error { return os.ErrInvalid }

func TestDiscardUploadLimits(t *testing.T) {
	for _, test := range []struct {
		name      string
		sends     time.Duration // the client sends that often
		deadlines bool
		ends      bool // the client ends 10 s after the download
		min, max  time.Duration
	}{
		{name: "silent", deadlines: true, min: stoppedUploadSilence, max: 2 * stoppedUploadSilence},
		{name: "sending", sends: time.Second, deadlines: true, min: stoppedUploadTime, max: stoppedUploadTime + 2*time.Second},
		{name: "ending", sends: time.Second, deadlines: true, ends: true, min: 10 * time.Second, max: 10 * time.Second},
		{name: "no deadlines, sending", sends: time.Second, min: stoppedUploadTime, max: stoppedUploadTime + 2*time.Second},
		{name: "no deadlines, ending", ends: true, min: 10 * time.Second, max: 10 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				source, client := net.Pipe()
				defer func() {
					source.Close()
					time.Sleep(2 * test.sends) // for the goroutine that sends
				}()
				if test.sends > 0 {
					go func() {
						for {
							if _, err := client.Write(make([]byte, 3)); err != nil {
								return
							}
							time.Sleep(test.sends)
						}
					}()
				}
				if !test.deadlines {
					source = withoutDeadlines{source}
				}
				var downloaded atomic.Bool
				returned := make(chan struct{})
				go func() {
					discardUpload(source, &downloaded)
					close(returned)
				}()
				time.Sleep(time.Hour + 1700*time.Millisecond) // the download goes on
				select {
				case <-returned:
					require.FailNow(t, "ended before the download")
				default:
				}
				downloaded.Store(true)
				began := time.Now()
				if test.ends {
					time.AfterFunc(10*time.Second, func() { client.Close() })
				}
				<-returned
				require.GreaterOrEqual(t, time.Since(began), test.min)
				require.LessOrEqual(t, time.Since(began), test.max)
			})
		})
	}
}
