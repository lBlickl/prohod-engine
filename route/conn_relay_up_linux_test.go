package route

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/common/readwait"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// pullingConn is a stream that reads the socket itself, as quic-go's Stream.RelayFrom.
type pullingConn struct {
	net.Conn
	able    bool
	stopAt  int   // RelayFrom leaves the rest to the usual copy after so many bytes
	err     error // RelayFrom ends with it instead of the end of the input
	written bytes.Buffer
	pulled  int
}

func (c *pullingConn) Write(p []byte) (int, error) { return c.written.Write(p) }

func (c *pullingConn) CanRelayFrom() bool { return c.able }

func (c *pullingConn) RelayFrom(source syscall.RawConn, moved func(n int)) error {
	b := make([]byte, 1000)
	for {
		var n int
		var err error
		waitErr := source.Read(func(fd uintptr) bool {
			n, err = syscall.Read(int(fd), b)
			return err != syscall.EAGAIN
		})
		if waitErr != nil {
			return waitErr
		} else if err != nil {
			return err
		} else if n == 0 {
			if c.err != nil {
				return c.err
			}
			return io.EOF
		}
		c.written.Write(b[:n])
		c.pulled += n
		moved(n)
		if c.stopAt > 0 && c.pulled >= c.stopAt {
			return nil
		}
	}
}

func (c *pullingConn) Peek(p []byte) (int, error) { select {} }

// watchedWriter counts what is written, as a connection of the URL test group does.
type watchedWriter struct {
	net.Conn
	wrote int64
}

func (c *watchedWriter) UnwrapWriter() (io.Writer, []N.CountFunc) {
	return c.Conn, []N.CountFunc{func(n int64) { c.wrote += n }}
}

func TestRelayUpload(t *testing.T) {
	first, rest := bytes.Repeat([]byte("first"), 60), bytes.Repeat([]byte("the rest"), 5000)
	for _, test := range []struct {
		name     string
		stream   pullingConn
		sniffed  bool
		wrapped  bool // a reader that hides its socket
		watched  bool // the stream is below the connections that the engine puts around it
		done     bool
		pulled   int
		hasError bool
	}{
		{name: "all", stream: pullingConn{able: true}, done: true, pulled: len(first) + len(rest)},
		{name: "sniffed", stream: pullingConn{able: true}, sniffed: true, done: true, pulled: len(rest)},
		{name: "in a group", stream: pullingConn{able: true}, sniffed: true, watched: true, done: true, pulled: len(rest)},
		{name: "off", stream: pullingConn{}, sniffed: true},
		{name: "no socket", stream: pullingConn{able: true}, wrapped: true},
		{name: "no socket, sniffed", stream: pullingConn{able: true}, wrapped: true, sniffed: true},
		{name: "a deadline", stream: pullingConn{able: true, stopAt: 3000}, sniffed: true, pulled: 3000},
		{name: "an error", stream: pullingConn{able: true, err: syscall.ECONNRESET}, done: true, pulled: len(first) + len(rest), hasError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			client, err := net.Dial("tcp4", listener.Addr().String())
			require.NoError(t, err)
			defer client.Close()
			var source net.Conn
			source, err = listener.Accept()
			require.NoError(t, err)
			defer source.Close()
			go func() {
				client.Write(append(bytes.Clone(first), rest...))
				client.Close()
			}()
			if test.wrapped {
				source = struct{ net.Conn }{source}
			}
			if test.sniffed {
				buffer := buf.NewSize(len(first))
				_, err = buffer.ReadFullFrom(source, len(first))
				require.NoError(t, err)
				source = bufio.NewCachedConn(source, buffer)
			}
			var up, down atomic.Int64
			source = bufio.NewInt64CounterConn(source, []*atomic.Int64{&up}, []*atomic.Int64{&down})
			stream := &test.stream
			var inner net.Conn = stream
			watched := &watchedWriter{Conn: readwait.NewQUICStreamConn(stream)}
			if test.watched {
				inner = watched
			}
			destination := bufio.NewInt64CounterConn(inner, []*atomic.Int64{&down}, []*atomic.Int64{&up})
			done, err := relayUpload(destination, source)
			require.Equal(t, test.done, done)
			if test.hasError {
				require.True(t, errors.Is(err, syscall.ECONNRESET), err)
			} else {
				require.NoError(t, err)
			}
			if !done { // as the caller does
				_, err = bufio.Copy(destination, source)
				require.NoError(t, err)
			}
			require.Equal(t, append(bytes.Clone(first), rest...), stream.written.Bytes())
			require.Equal(t, test.pulled, max(stream.pulled, 0))
			require.EqualValues(t, 2*(len(first)+len(rest)), up.Load()) // once as read, once as written
			require.Zero(t, down.Load())
			if test.watched {
				require.EqualValues(t, len(first)+len(rest), watched.wrote)
			}
		})
	}
}
