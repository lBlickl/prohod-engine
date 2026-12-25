package v2rayxhttp

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// piecesConn is the TLS connection below: each read gives one of the pieces, and its read waiter too.
type piecesConn struct {
	net.Conn // nil: nothing else is called
	pieces   chan []byte
	access   sync.Mutex
	written  bytes.Buffer
}

func newPiecesConn(pieces ...[]byte) *piecesConn {
	c := &piecesConn{pieces: make(chan []byte, len(pieces))}
	for _, piece := range pieces {
		c.pieces <- piece
	}
	close(c.pieces)
	return c
}

func (c *piecesConn) Read(b []byte) (int, error) { panic("the read waiter is there") }

func (c *piecesConn) Write(b []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	return c.written.Write(b)
}

func (c *piecesConn) InitializeReadWaiter(N.ReadWaitOptions) bool { return false }

func (c *piecesConn) WaitReadBuffer() (*buf.Buffer, error) {
	piece, more := <-c.pieces
	if !more {
		return nil, io.ErrUnexpectedEOF
	}
	buffer := buf.NewSize(max(len(piece), 32*1024))
	buffer.Write(piece)
	return buffer, nil
}

type testFrame struct {
	kind, flags byte
	id          uint32
	payload     string
}

func (f testFrame) append(b []byte) []byte {
	b = appendFrameHeader(b, len(f.payload), f.kind, f.flags, f.id)
	return append(b, f.payload...)
}

func parseFrames(t *testing.T, b []byte) (frames []testFrame) {
	for len(b) > 0 {
		require.GreaterOrEqual(t, len(b), frameHeaderSize)
		length := frameLength(b)
		require.GreaterOrEqual(t, len(b), frameHeaderSize+length)
		frames = append(frames, testFrame{b[3], b[4], frameStream(b), string(b[frameHeaderSize : frameHeaderSize+length])})
		b = b[frameHeaderSize+length:]
	}
	return
}

func padded(data string, padding int) string {
	return string([]byte{byte(padding)}) + data + string(make([]byte, padding))
}

// newClaimedConn is a connection on which the client has sent the requests
// given, the one of each id in claimed with a download.
func newClaimedConn(below net.Conn, window int, requests []uint32, claimed ...uint32) (*http2Conn, map[uint32]*http2Download) {
	c := newHTTP2Conn(below, window)
	c.gotSettings = true
	c.Write(append(make([]byte, clientPrefaceSize), testFrame{kind: frameSettings}.append(nil)...))
	downloads := make(map[uint32]*http2Download)
	for _, id := range requests {
		c.Write(testFrame{frameHeaders, 0x4, id, "request"}.append(nil))
		for _, claim := range claimed {
			if claim == id {
				var slot atomicDownload
				c.claim(&slot)
				downloads[id] = slot.Load()
			}
		}
	}
	return c, downloads
}

// windowUpdates adds up the WINDOW_UPDATE frames that were sent for each stream.
func windowUpdates(t *testing.T, below *piecesConn) map[uint32]int {
	below.access.Lock()
	defer below.access.Unlock()
	sum := make(map[uint32]int)
	for _, frame := range parseFrames(t, below.written.Bytes()[clientPrefaceSize:]) {
		if frame.kind == frameWindowUpdate {
			sum[frame.id] += int(binary.BigEndian.Uint32([]byte(frame.payload)))
		}
	}
	return sum
}

// readAll reads as the client does, and takes the empty frames out by which it
// knows that the connection is alive.
func readAll(t *testing.T, c *http2Conn, random *rand.Rand) ([]testFrame, error) {
	var (
		received []byte
		err      error
	)
	for err == nil {
		var n int
		b := make([]byte, []int{1, 9, 100, 4096, 20000}[random.Intn(5)])
		n, err = c.Read(b)
		if err == nil && n == 0 {
			require.Fail(t, "a read of nothing")
		}
		received = append(received, b[:n]...)
	}
	var frames []testFrame
	for _, frame := range parseFrames(t, received) {
		if frame.kind != frameData || frame.flags != 0 || frame.payload != "" {
			frames = append(frames, frame)
		}
	}
	return frames, err
}

// Whatever the pieces are that the connection below gives, the data of the
// download comes to it, and everything else to the client.
func TestHTTP2DownloadCutEverywhere(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	data := func(size int) string {
		b := make([]byte, size)
		random.Read(b)
		return string(b)
	}
	frames := []testFrame{
		{frameHeaders, 0x4, 1, "answer"},
		{frameHeaders, 0x4, 3, "another answer"},
		{frameData, 0, 1, data(100)},
		{frameData, flagPadded, 1, padded(data(50), 20)},
		{frameData, 0, 1, data(1)},
		{0x6, 0, 0, "a ping--"},
		{frameData, 0, 3, "of the client"},
		{frameData, 0, 1, data(70)},
		{frameData, flagPadded, 1, padded("", 3)},
		{frameData, flagPadded, 5, padded(data(30), 0)},
		{frameData, flagPadded, 3, padded("of the client", 2)},
		{frameHeaders, 0x4, 5, "answer"},
		{frameData, 0, 5, data(40)},
		{frameData, 0, 1, data(33)},
		{frameWindowUpdate, 0, 0, "\x00\x00\x10\x00"},
		{frameData, flagPadded | flagEndStream, 1, padded(data(44), 7)},
		{frameData, 0, 5, data(10)},
		{frameHeaders, 0x4 | flagEndStream, 5, "trailer"},
		{frameData, 0, 1, "behind the end"},
		{frameReset, 0, 3, "\x00\x00\x00\x08"},
	}
	var (
		stream    []byte
		forClient []testFrame
		want      = make(map[uint32]string)
		size      int
		ended     bool
	)
	for i, frame := range frames {
		stream = frame.append(stream)
		payload := frame.payload
		if frame.kind == frameData && frame.flags&flagPadded != 0 {
			payload = payload[1 : len(payload)-int(payload[0])]
		}
		switch {
		case frame.kind != frameData || frame.id == 3 || ended && frame.id == 1:
			forClient = append(forClient, frame)
		case frame.id == 5 && i < 11: // before the answer: an error, which is for the client to find
			forClient = append(forClient, frame)
		default:
			want[frame.id] += payload
			size += len(frame.payload)
			if frame.flags&flagEndStream != 0 {
				forClient = append(forClient, testFrame{frameData, flagEndStream, frame.id, ""})
				ended = true
			}
		}
	}
	check := func(at ...int) {
		var pieces [][]byte
		last := 0
		for _, place := range append(at, len(stream)) {
			if place > last {
				pieces = append(pieces, bytes.Clone(stream[last:place]))
				last = place
			}
		}
		below := newPiecesConn(pieces...)
		c, downloads := newClaimedConn(below, 1<<20, []uint32{1, 3, 5}, 1, 5)
		got, err := readAll(t, c, random)
		require.ErrorIs(t, err, io.ErrUnexpectedEOF)
		require.Equal(t, forClient, got, "cut at %v", at)
		require.Empty(t, c.streams)
		for id, download := range downloads {
			require.True(t, download.over)
			var data []byte
			for {
				b := make([]byte, 1+random.Intn(90))
				n, hasData := download.read(b)
				if !hasData {
					break
				}
				data = append(data, b[:n]...)
			}
			require.Equal(t, want[id], string(data), "stream %d cut at %v", id, at)
			require.Zero(t, download.used)
		}
		require.EqualValues(t, size, c.heldConn, "every byte of the window of the connection comes back")
	}
	for first := range len(stream) {
		check(first)
		check(first, first+1+random.Intn(60))
	}
	every := make([]int, len(stream))
	for i := range every {
		every[i] = i
	}
	check(every...)
}

func TestHTTP2DownloadErrors(t *testing.T) {
	answer := testFrame{frameHeaders, 0x4, 1, "answer"}
	for name, frames := range map[string][]testFrame{
		"more than the window": {answer, {frameData, 0, 1, string(make([]byte, 16384))}, {frameData, 0, 1, string(make([]byte, 16384))}},
		"padding":              {answer, {frameData, flagPadded, 1, "\x051234"}},
	} {
		var stream []byte
		for _, frame := range frames {
			stream = frame.append(stream)
		}
		c, downloads := newClaimedConn(newPiecesConn(stream), 20000, []uint32{1}, 1)
		_, err := readAll(t, c, rand.New(rand.NewSource(1)))
		require.ErrorContains(t, err, "http2: ", name)
		require.True(t, downloads[1].over, name)
	}
	// Too long a frame is for the client to refuse.
	long := testFrame{frameData, 0, 1, string(make([]byte, 16385))}
	c, _ := newClaimedConn(newPiecesConn(append(answer.append(nil), long.append(nil)...)), 1<<20, []uint32{1}, 1)
	frames, _ := readAll(t, c, rand.New(rand.NewSource(1)))
	require.Equal(t, []testFrame{answer, long}, frames)
}

// The client has read a part of the data already, or the stream is over: no download.
func TestHTTP2ClaimTooLate(t *testing.T) {
	var stream []byte
	stream = testFrame{frameHeaders, 0x4, 1, "answer"}.append(stream)
	stream = testFrame{frameData, 0, 1, "data"}.append(stream)
	c, _ := newClaimedConn(newPiecesConn(stream), 1<<20, []uint32{1})
	readAll(t, c, rand.New(rand.NewSource(1)))
	var slot atomicDownload
	c.claim(&slot)
	require.Nil(t, slot.Load(), "no connection any more")

	c, _ = newClaimedConn(newPiecesConn(stream), 1<<20, []uint32{1})
	c.Read(make([]byte, 1000))
	c.claim(&slot)
	require.Nil(t, slot.Load(), "the client has got data")

	c, _ = newClaimedConn(newPiecesConn(stream), 1<<20, []uint32{1})
	slot.Store(noDownload)
	c.claim(&slot)
	require.Same(t, noDownload, slot.Load(), "the answer was given to the session")
	require.Nil(t, c.streams[1].download)
}

// The server is told of what was read in steps, and has the rest of the window meanwhile.
func TestHTTP2DownloadWindow(t *testing.T) {
	const window = 1 << 20
	const step = window / heldWindowShare
	frame := testFrame{frameData, 0, 1, string(make([]byte, 16384))}
	var stream []byte
	stream = testFrame{frameHeaders, 0x4, 1, "answer"}.append(stream)
	for range window / 16384 {
		stream = frame.append(stream)
	}
	below := newPiecesConn(stream)
	c, downloads := newClaimedConn(below, window, []uint32{1}, 1)
	readAll(t, c, rand.New(rand.NewSource(1)))
	c.streams = map[uint32]*http2Stream{1: {download: downloads[1]}}
	downloads[1].over = false // as if more could come
	require.Empty(t, windowUpdates(t, below), "nothing was read")
	b := make([]byte, 5000)
	for read := 0; read < window; {
		n, _ := downloads[1].read(b)
		read += n
		updates := windowUpdates(t, below)
		require.Less(t, read-updates[1], step)
		require.Equal(t, updates[1], updates[0])
	}
	require.EqualValues(t, 0, downloads[1].used-downloads[1].held)
}

// What the client sends is not touched, whatever the data looks like, but for
// its own WINDOW_UPDATE frames, which are held back.
func TestHTTP2UpdatesAreHeld(t *testing.T) {
	below := newPiecesConn()
	c, _ := newClaimedConn(below, 1<<20, []uint32{1, 3})
	below.written.Reset()
	update := func(connIncrement, streamIncrement uint32) []byte {
		return appendWindowUpdate(appendWindowUpdate(nil, 0, connIncrement), 1, streamIncrement)
	}
	look := update(5, 6)
	for _, piece := range [][]byte{appendFrameHeader(nil, 3*len(look), frameData, 0, 3), look, look[:13], look[13:], look} {
		n, err := c.Write(piece)
		require.NoError(t, err)
		require.Equal(t, len(piece), n)
	}
	require.Equal(t, append(appendFrameHeader(nil, 3*len(look), frameData, 0, 3), bytes.Repeat(look, 3)...), below.written.Bytes())
	below.written.Reset()
	for range 7 {
		n, err := c.Write(update(10000, 9000))
		require.NoError(t, err)
		require.Equal(t, 26, n)
	}
	require.Zero(t, below.written.Len())
	c.Write(update(10000, 9000))
	require.Equal(t, append(appendWindowUpdate(nil, 1, 72000), appendWindowUpdate(nil, 0, 80000)...), below.written.Bytes())
	below.written.Reset()

	// They go behind a frame that was begun, not into it.
	c.Write(appendFrameHeader(nil, 4, frameData, 0, 3))
	require.True(t, c.grant(1, 70000))
	c.sendUpdates()
	c.Write([]byte("12"))
	c.Write([]byte("34"))
	want := append(appendFrameHeader(nil, 4, frameData, 0, 3), "1234"...)
	want = appendWindowUpdate(appendWindowUpdate(want, 1, 70000), 0, 70000)
	require.Equal(t, want, below.written.Bytes())
	below.written.Reset()

	// Nothing for a stream that is over.
	c.Write(testFrame{frameReset, 0, 1, "\x00\x00\x00\x08"}.append(nil))
	below.written.Reset()
	c.Write(update(100000, 100000))
	require.Zero(t, below.written.Len())
}

func tcpPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	a, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	b, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { a.Close(); b.Close() })
	return a.(*net.TCPConn), b.(*net.TCPConn)
}

func rawConn(t *testing.T, conn *net.TCPConn) syscall.RawConn {
	raw, err := conn.SyscallConn()
	require.NoError(t, err)
	return raw
}

// The data goes to the socket in its order, whoever writes it, also to a reader
// that is slower than the server.
func TestHTTP2DownloadRelay(t *testing.T) {
	if !canRelay {
		t.Skip()
	}
	random := rand.New(rand.NewSource(1))
	near, far := tcpPair(t)
	near.SetWriteBuffer(20000)
	far.SetReadBuffer(20000)
	c, downloads := newClaimedConn(newPiecesConn(), 4<<20, []uint32{1}, 1)
	download := downloads[1]
	const total = 30 << 20
	data := make([]byte, total)
	random.Read(data)
	received := make(chan []byte)
	go func() {
		slow := rand.New(rand.NewSource(2))
		var all []byte
		b := make([]byte, 100000)
		for {
			n, err := far.Read(b[:1+slow.Intn(len(b))])
			all = append(all, b[:n]...)
			if err != nil {
				received <- all
				return
			}
			if slow.Intn(20) == 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	var moved int
	done := make(chan error, 1)
	go func() {
		done <- download.relayTo(&socketSink{rawConn(t, near), func(n int) { moved += n }})
		near.Close()
	}()
	for sent := 0; sent < total; {
		size := min(1+random.Intn(65536), total-sent)
		for !download.expect(size) {
			download.access.Lock()
			download.used -= uint32(size)
			download.access.Unlock()
			time.Sleep(100 * time.Microsecond)
		}
		buffer := buf.NewSize(size)
		buffer.Write(data[sent : sent+size])
		download.push(buffer)
		sent += size
	}
	download.end()
	require.NoError(t, <-done)
	require.True(t, bytes.Equal(data, <-received))
	require.Equal(t, total, moved)
	require.EqualValues(t, total, download.size())
	require.Zero(t, download.used)
	_ = c
}

func TestHTTP2DownloadRelayEnds(t *testing.T) {
	if !canRelay {
		t.Skip()
	}
	for name, stop := range map[string]func(download *http2Download, near, far *net.TCPConn){
		"end":   func(download *http2Download, near, far *net.TCPConn) { download.end() },
		"close": func(download *http2Download, near, far *net.TCPConn) { download.close() },
		"client": func(download *http2Download, near, far *net.TCPConn) {
			far.SetLinger(0)
			far.Close()
			for range 5 {
				time.Sleep(10 * time.Millisecond)
				buffer := buf.NewSize(10)
				buffer.WriteString("more")
				download.push(buffer)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			near, far := tcpPair(t)
			_, downloads := newClaimedConn(newPiecesConn(), 4<<20, []uint32{1}, 1)
			done := make(chan error, 1)
			go func() { done <- downloads[1].relayTo(&socketSink{rawConn(t, near), func(int) {}}) }()
			time.Sleep(20 * time.Millisecond)
			stop(downloads[1], near, far)
			select {
			case err := <-done:
				require.Equal(t, name == "client", err != nil, "%v", err)
			case <-time.After(5 * time.Second):
				require.Fail(t, "it still waits")
			}
		})
	}
}

// Small frames for a client that does not read share their buffers.
func TestHTTP2DownloadSmallFrames(t *testing.T) {
	_, downloads := newClaimedConn(newPiecesConn(), 1<<20, []uint32{1}, 1)
	download := downloads[1]
	const count, size = 10000, 100
	for range count {
		download.expect(size)
		buffer := buf.NewSize(32 * 1024)
		buffer.Write(make([]byte, size))
		download.push(buffer)
	}
	held := 0
	for _, buffer := range download.queue {
		held += buffer.Cap()
	}
	require.Less(t, held, 2*count*size)
	download.close()
	require.Empty(t, download.queue)
	require.Zero(t, download.used)
}

// The server mixes the frames of its streams: what one read has for a download comes to it at once.
func TestHTTP2DownloadsMixed(t *testing.T) {
	ids := []uint32{1, 3, 5}
	var piece []byte
	for _, id := range ids {
		piece = testFrame{frameHeaders, 0x4, id, "answer"}.append(piece)
	}
	expected := make(map[uint32]string)
	for i, id := range []uint32{1, 3, 1, 5, 5, 3, 1, 3, 5} {
		payload := strings.Repeat(string(rune('a'+i)), 5000+i)
		piece = testFrame{kind: frameData, id: id, payload: payload}.append(piece)
		if i == 4 { // a frame for the client in between
			piece = testFrame{kind: frameSettings}.append(piece)
		}
		expected[id] += payload
	}
	c, downloads := newClaimedConn(newPiecesConn(piece), 1<<20, ids, ids...)
	b := make([]byte, 1024)
	n, err := c.Read(b)
	require.NoError(t, err)
	require.Len(t, parseFrames(t, b[:n]), len(ids)+1)
	for id, download := range downloads {
		require.Len(t, download.queue, 1, "stream %d", id)
		require.Equal(t, expected[id], string(download.queue[0].Bytes()))
		download.close()
	}
}

// dialClaimed dials a session whose data does not go through the library. That of an answer that
// is faster than http2Conn.claim does, and over the loopback one can be: a server that takes the
// lock before it answers waits for the claim.
func dialClaimed(t *testing.T, client *Client, dialing *sync.RWMutex) net.Conn {
	dialing.RLock()
	defer dialing.RUnlock()
	conn, err := client.DialContext(context.Background())
	if !assertNoError(t, err) {
		return nil
	}
	assert.Eventually(t, func() bool { return conn.(*session).taken.Load() != nil }, 5*time.Second, time.Millisecond, "no claim")
	return conn
}

// Whole transfers through the client of the library, many on one connection.
func TestHTTP2Downloads(t *testing.T) {
	const size = 5 << 20
	content := randomBytes(size)
	packedContent := func() []byte {
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		w.Write(content)
		w.Close()
		return b.Bytes()
	}()
	answers := map[string]func(w http.ResponseWriter, r *http.Request){
		"plain": func(w http.ResponseWriter, r *http.Request) {
			for i := 0; i < size; i += 10000 {
				w.Write(content[i:min(i+10000, size)])
			}
		},
		"with its length": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(size))
			w.Write(content)
		},
		"packed": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Write(packedContent)
		},
		"reset": func(w http.ResponseWriter, r *http.Request) {
			w.Write(content)
			w.(http.Flusher).Flush()
			time.Sleep(300 * time.Millisecond) // a reset overtakes what the server has not sent
			panic(http.ErrAbortHandler)
		},
		"shorter than its length": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(size+1))
			w.Write(content)
		},
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			client, server := newTestPair(t, option.V2RayXHTTPOptions{Mode: modePacketUp}, "h2", nil)
			var remotes sync.Map
			var dialing sync.RWMutex
			server.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				remotes.Store(r.RemoteAddr, true)
				dialing.Lock()
				dialing.Unlock()
				answer(w, r)
			})
			var group sync.WaitGroup
			for i := range 8 {
				group.Go(func() {
					conn := dialClaimed(t, client, &dialing)
					if conn == nil {
						return
					}
					defer conn.Close()
					var received []byte
					var err error
					switch i % 3 {
					case 0:
						received, err = io.ReadAll(conn)
					case 1:
						waiter, _ := conn.(N.ReadWaitCreator).CreateReadWaiter()
						waiter.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 20 * (i % 2)})
						for err == nil {
							var buffer *buf.Buffer
							buffer, err = waiter.WaitReadBuffer()
							if err == nil {
								received = append(received, buffer.Bytes()...)
								buffer.Release()
							}
						}
						if err == io.EOF {
							err = nil
						}
					default:
						if !canRelay {
							return
						}
						near, far := tcpPair(t)
						done := make(chan []byte)
						go func() {
							all, _ := io.ReadAll(far)
							done <- all
						}()
						assertNoError(t, conn.(*session).RelayTo(rawConn(t, near), func(int) {}))
						_, err = io.Copy(near, conn)
						near.Close()
						received = <-done
					}
					if name == "reset" {
						assert.Error(t, err)
						assert.NotErrorIs(t, err, net.ErrClosed)
					} else {
						assertNoError(t, err)
					}
					assert.True(t, bytes.Equal(content, received), "%d bytes", len(received))
					body, isTaken := conn.(*session).download.(*downloadBody)
					if !assert.True(t, isTaken, "the data came through the client") {
						return
					}
					// the error behind it, before the session hides what it is
					_, err = body.Read(make([]byte, 10))
					switch name {
					case "reset":
						assert.ErrorAs(t, err, new(http2.StreamError))
					case "shorter than its length":
						assert.Equal(t, io.ErrUnexpectedEOF, err)
					default:
						assert.Equal(t, io.EOF, err)
					}
				})
			}
			group.Wait()
			connections := 0
			remotes.Range(func(any, any) bool { connections++; return true })
			t.Log(connections, "connections for 8 downloads")
		})
	}
}

// Without that lock few answers are faster than the claim. On a full machine at least 23 of these 47
// claims were in time, and 13 at most when each came a millisecond late. The first request of a
// connection, of which there are three, is left out, a late claim can be in time for it: the
// library takes the settings of the server under the lock that it writes a request with.
func TestHTTP2DownloadClaimInTime(t *testing.T) {
	client, server := newTestPair(t, option.V2RayXHTTPOptions{Mode: modePacketUp}, "h2", nil)
	server.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("data"))
	})
	inTime := 0
	for i := range 50 {
		conn, err := client.DialContext(context.Background())
		require.NoError(t, err)
		download := conn.(*session).directDownload()
		conn.Close()
		if i >= 3 && download != nil {
			inTime++
		}
	}
	require.GreaterOrEqual(t, inTime, 16, "claims in time, of 47")
}

// A session whose client does not read holds the window of its stream and no
// more, and does not hold up the others of its connection.
func TestHTTP2DownloadNobodyReads(t *testing.T) {
	defer func(read func() (uint64, bool)) { systemMemory = read }(systemMemory)
	systemMemory = func() (uint64, bool) { return 32 << 20, true } // a window of 1 MiB
	client, server := newTestPair(t, option.V2RayXHTTPOptions{Mode: modePacketUp}, "h2", nil)
	var dialing sync.RWMutex
	server.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dialing.Lock()
		dialing.Unlock()
		chunk := make([]byte, 10000)
		for r.Context().Err() == nil {
			_, err := w.Write(chunk)
			if err != nil {
				return
			}
		}
	})
	stuck := dialClaimed(t, client, &dialing)
	require.NotNil(t, stuck)
	defer stuck.Close()
	other, err := client.DialContext(context.Background())
	require.NoError(t, err)
	_, err = io.CopyN(io.Discard, other, 50<<20)
	require.NoError(t, err)
	require.NoError(t, other.Close())
	download := stuck.(*session).directDownload()
	require.NotNil(t, download)
	download.access.Lock()
	held, room := 0, 0
	for _, buffer := range download.queue {
		held += buffer.Len()
		room += buffer.Cap()
	}
	download.access.Unlock()
	require.Equal(t, 1<<20, held)
	t.Logf("%d KiB in buffers of %d KiB", held>>10, room>>10)
	require.Less(t, room, 5<<19)
	// it goes on
	_, err = io.CopyN(io.Discard, stuck, 10<<20)
	require.NoError(t, err)
}

// Downloads given up at any moment leave the connection to the others.
func TestHTTP2DownloadsGivenUp(t *testing.T) {
	client, server := newTestPair(t, option.V2RayXHTTPOptions{Mode: modePacketUp}, "h2", nil)
	const size = 300000
	server.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, size))
	})
	var group sync.WaitGroup
	for worker := range 8 {
		group.Go(func() {
			random := rand.New(rand.NewSource(int64(worker)))
			for range 40 {
				conn, err := client.DialContext(context.Background())
				if !assertNoError(t, err) {
					return
				}
				if random.Intn(2) == 0 {
					go func() {
						time.Sleep(time.Duration(random.Intn(1000)) * time.Microsecond)
						conn.Close()
					}()
					_, err = io.Copy(io.Discard, conn)
					if err != nil {
						assertNoError(t, ignore(err, net.ErrClosed))
					}
					continue
				}
				n, err := io.Copy(io.Discard, conn)
				assertNoError(t, err)
				assert.EqualValues(t, size, n)
				conn.Close()
			}
		})
	}
	group.Wait()
}

func ignore(err error, ignored error) error {
	if errors.Is(err, ignored) {
		return nil
	}
	return err
}
