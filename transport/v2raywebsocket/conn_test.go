package v2raywebsocket

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	mRand "math/rand"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"

	"github.com/stretchr/testify/require"
)

// frames makes a stream of frames with everything a server or a proxy before it may send: data in
// one frame, in fragments with a ping among them, empty, and a text message, which is not data.
func frames(random *mRand.Rand, count int) (stream []byte, data []byte) {
	add := func(opCode ws.OpCode, fin bool, payload []byte) {
		frame := ws.NewFrame(opCode, fin, payload)
		stream = append(stream, ws.MustCompileFrame(frame)...)
	}
	payload := func() []byte {
		content := make([]byte, []int{0, 1, 125, 126, 1400, 16384, 65535, 65536, 100000}[random.Intn(9)])
		rand.Read(content)
		return content
	}
	for range count {
		switch random.Intn(6) {
		case 0:
			add(ws.OpPing, true, []byte("ping"))
		case 1:
			add(ws.OpText, true, []byte("not data"))
		case 2:
			first, second, third := payload(), payload(), payload()
			add(ws.OpBinary, false, first)
			add(ws.OpPing, true, nil)
			add(ws.OpContinuation, false, second)
			add(ws.OpContinuation, true, third)
			data = append(append(append(data, first...), second...), third...)
		default:
			content := payload()
			add(ws.OpBinary, true, content)
			data = append(data, content...)
		}
	}
	add(ws.OpBinary, true, []byte("end")) // a ping at the end would be answered into a closed pipe
	data = append(data, "end"...)
	return
}

func pairOf(t *testing.T, stream []byte, closes bool) net.Conn {
	client, server := net.Pipe()
	client.SetDeadline(time.Now().Add(10 * time.Second))
	go io.Copy(io.Discard, server) // the answers to the pings
	go func() {
		for len(stream) > 0 {
			n := min(len(stream), 1+mRand.Intn(20000))
			server.Write(stream[:n])
			stream = stream[n:]
		}
		if closes {
			server.Close()
		}
	}()
	t.Cleanup(func() { client.Close(); server.Close() })
	return client
}

func readAll(t *testing.T, waiter N.ReadWaiter) (data []byte, err error) {
	require.False(t, waiter.InitializeReadWaiter(N.ReadWaitOptions{MTU: buf.BufferSize}))
	for {
		var buffer *buf.Buffer
		buffer, err = waiter.WaitReadBuffer()
		if err != nil {
			require.Nil(t, buffer)
			return
		}
		require.False(t, buffer.IsEmpty())
		data = append(data, buffer.Bytes()...)
		buffer.Release()
	}
}

func TestReadWaiter(t *testing.T) {
	for seed := range int64(200) {
		stream, want := frames(mRand.New(mRand.NewSource(seed)), 20)
		conn := NewConn(pairOf(t, stream, true), nil, ws.StateClientSide)
		// The copy loop may take over from a reader, in the middle of a frame.
		first := make([]byte, 1+mRand.Intn(3000))
		n, err := io.ReadFull(conn, first[:min(len(first), len(want))])
		require.NoError(t, err)
		data, err := readAll(t, conn)
		require.ErrorIs(t, err, io.EOF, "seed %d", seed)
		require.True(t, bytes.Equal(want, append(first[:n], data...)), "seed %d", seed)
	}
}

func TestReadWaiterIsUsed(t *testing.T) {
	for _, conn := range []io.Reader{NewConn(nil, nil, ws.StateClientSide), &EarlyWebsocketConn{}} {
		waiter, loaded := bufio.CreateReadWaiter(conn)
		require.True(t, loaded)
		require.Same(t, conn, waiter)
	}
}

// A connection that ends inside of a frame is not a clean end.
func TestReadWaiterCutFrame(t *testing.T) {
	content := make([]byte, 3000)
	rand.Read(content)
	stream := ws.MustCompileFrame(ws.NewBinaryFrame(content))
	data, err := readAll(t, NewConn(pairOf(t, stream[:2000], true), nil, ws.StateClientSide))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	require.Equal(t, content[:1996], data)
}

func TestReadWaiterClose(t *testing.T) {
	stream := ws.MustCompileFrame(ws.NewBinaryFrame([]byte("data")))
	stream = append(stream, ws.MustCompileFrame(ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusNormalClosure, "")))...)
	data, err := readAll(t, NewConn(pairOf(t, stream, false), nil, ws.StateClientSide))
	require.ErrorIs(t, err, io.EOF)
	require.Equal(t, "data", string(data))
}

// The download of a connection with early data is waited for before the first write makes the
// upgrade.
func TestEarlyReadWaiter(t *testing.T) {
	stream, want := frames(mRand.New(mRand.NewSource(1)), 20)
	early := &EarlyWebsocketConn{create: make(chan struct{})}
	time.AfterFunc(20*time.Millisecond, func() {
		early.conn.Store(NewConn(pairOf(t, stream, true), nil, ws.StateClientSide))
		close(early.create)
	})
	data, err := readAll(t, early)
	require.ErrorIs(t, err, io.EOF)
	require.True(t, bytes.Equal(want, data))

	failure := errors.New("no upgrade")
	early = &EarlyWebsocketConn{create: make(chan struct{}), err: failure}
	close(early.create)
	_, err = readAll(t, early)
	require.ErrorIs(t, err, failure)
}
