package v2rayxhttp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

func TestUploadPipe(t *testing.T) {
	pipe := newUploadPipe()
	const total = 3 << 20
	data := randomBytes(total)
	go func() {
		random := rand.New(rand.NewSource(1))
		for rest := data; len(rest) > 0; {
			piece := bytes.Clone(rest[:min(random.Intn(65537), len(rest))])
			n, err := pipe.Write(piece)
			if n != len(piece) || err != nil {
				panic(err)
			}
			clear(piece) // it was read when Write returns
			rest = rest[n:]
		}
		pipe.closeWrite()
	}()
	var received []byte
	random := rand.New(rand.NewSource(2))
	for {
		b := make([]byte, 1+random.Intn(20000))
		n, err := pipe.Read(b)
		received = append(received, b[:n]...)
		if err != nil {
			require.Equal(t, io.EOF, err)
			break
		}
		require.NotZero(t, n)
	}
	require.True(t, bytes.Equal(data, received))
}

// plainDialer stands for TLS: what is written to it are the records.
type plainDialer struct {
	tls.Dialer
	access sync.Mutex
	writes []int
}

type plainConn struct {
	net.Conn
	dialer *plainDialer
}

func (d *plainDialer) DialTLSContext(ctx context.Context, destination M.Socksaddr) (tls.Conn, error) {
	conn, err := net.Dial("tcp", destination.String())
	return &plainConn{conn, d}, err
}

func (c *plainConn) Write(b []byte) (int, error) {
	c.dialer.access.Lock()
	c.dialer.writes = append(c.dialer.writes, len(b))
	c.dialer.access.Unlock()
	return c.Conn.Write(b)
}

func (c *plainConn) NetConn() net.Conn                            { return c.Conn }
func (c *plainConn) HandshakeContext(context.Context) error       { return nil }
func (c *plainConn) ConnectionState() (state tls.ConnectionState) { return }

// A frame of an upload is one record of TLS, whatever kind of request it belongs to.
func TestUploadFrames(t *testing.T) {
	const size = 1 << 20
	data := randomBytes(size)
	received := make(chan []byte, 1)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		server := &http2.Server{MaxReadFrameSize: 1 << 20}
		server.ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			received <- body
		})})
	}()
	dialer := &plainDialer{}
	connection := newHTTP2Connection(dialer, M.ParseSocksaddr(listener.Addr().String()), 0, 0)
	defer connection.close()
	send := func(request *http.Request) {
		response, err := connection.roundTrip(request)
		require.NoError(t, err)
		response.Body.Close()
		require.True(t, bytes.Equal(data, <-received))
	}
	config, err := newRequestConfig(option.V2RayXHTTPBaseOptions{}, modePacketUp)
	require.NoError(t, err)
	var packet uploadData
	packet.append(data)
	// the first request comes before the settings of the server, without its frame size
	send(config.newPacketRequest(context.Background(), "https", "session", "0", packet))
	dialer.access.Lock()
	dialer.writes = nil
	dialer.access.Unlock()
	send(config.newPacketRequest(context.Background(), "https", "session", "1", packet))
	pipe := newUploadPipe()
	go func() {
		pipe.Write(data)
		pipe.closeWrite()
	}()
	send(config.newStreamRequest(context.Background(), "https", "session", pipe))
	dialer.access.Lock()
	defer dialer.access.Unlock()
	full, small := 0, 0
	for _, n := range dialer.writes {
		require.LessOrEqual(t, n, maxWriteFrameSize)
		switch {
		case n == maxWriteFrameSize:
			full++
		case n < 200:
			small++
		}
	}
	require.GreaterOrEqual(t, full, 2*(size/maxWriteFrameSize)-2)
	require.Less(t, small, full/4)
}

// The ends are those of io.Pipe.
func TestUploadPipeEnds(t *testing.T) {
	failure := errors.New("failure")
	type pipe interface {
		Read([]byte) (int, error)
		Write([]byte) (int, error)
	}
	variants := map[string]func() (pipe, func(), func(error)){
		"io.Pipe": func() (pipe, func(), func(error)) {
			reader, writer := io.Pipe()
			return struct {
				io.Reader
				io.Writer
			}{reader, writer}, func() { writer.Close() }, func(err error) { reader.CloseWithError(err) }
		},
		"ours": func() (pipe, func(), func(error)) {
			p := newUploadPipe()
			return p, p.closeWrite, p.closeRead
		},
	}
	for name, open := range variants {
		b := make([]byte, 3)
		type result struct {
			n   int
			err error
		}
		start := func(do func([]byte) (int, error), b []byte) chan result {
			done := make(chan result, 1)
			go func() {
				n, err := do(b)
				done <- result{n, err}
			}()
			time.Sleep(10 * time.Millisecond)
			return done
		}
		p, _, closeRead := open()
		write := start(p.Write, []byte("12345"))
		n, err := p.Read(b)
		require.NoError(t, err, name)
		require.Equal(t, 3, n, name)
		closeRead(failure)
		require.Equal(t, result{3, failure}, <-write, name)
		n, err = p.Write([]byte("1"))
		require.Equal(t, result{0, failure}, result{n, err}, name)
		n, err = p.Read(b)
		require.Equal(t, result{0, io.ErrClosedPipe}, result{n, err}, name)

		p, closeWrite, _ := open()
		write = start(p.Write, []byte("12345"))
		closeWrite()
		require.Equal(t, result{0, io.ErrClosedPipe}, <-write, name)
		n, err = p.Read(b)
		require.Equal(t, result{0, io.EOF}, result{n, err}, name)
		n, err = p.Write([]byte("1"))
		require.Equal(t, result{0, io.ErrClosedPipe}, result{n, err}, name)

		p, closeWrite, _ = open()
		read := start(p.Read, b)
		closeWrite()
		require.Equal(t, result{0, io.EOF}, <-read, name)

		p, _, closeRead = open()
		read = start(p.Read, b)
		closeRead(failure)
		require.Equal(t, result{0, io.ErrClosedPipe}, <-read, name)
	}
}
