package v2raywebsocket

import (
	"bytes"
	"errors"
	"io"
	mRand "math/rand"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/stretchr/testify/require"
)

// piecesConn is the connection below a WebSocket: each read gives one of the pieces, or the end. It
// has a read waiter, as a TLS connection has, if waits is set.
type piecesConn struct {
	net.Conn // nil: nothing else is called
	pieces   [][]byte
	end      error
	written  [][]byte
	options  N.ReadWaitOptions
	taken    int // the pieces that were read
	onWrite  func()
}

func (c *piecesConn) next() ([]byte, error) {
	if len(c.pieces) == 0 {
		return nil, c.end
	}
	piece := c.pieces[0]
	c.pieces = c.pieces[1:]
	c.taken++
	return piece, nil
}

func (c *piecesConn) Read(b []byte) (int, error) {
	piece, err := c.next()
	if err != nil {
		return 0, err
	}
	n := copy(b, piece)
	if n < len(piece) {
		c.pieces = append([][]byte{piece[n:]}, c.pieces...)
		c.taken--
	}
	return n, nil
}

func (c *piecesConn) Write(b []byte) (int, error) {
	c.written = append(c.written, bytes.Clone(b))
	if c.onWrite != nil {
		c.onWrite()
	}
	return len(b), nil
}

type waitingPiecesConn struct{ *piecesConn }

func (c waitingPiecesConn) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.options = options
	return false
}

func (c waitingPiecesConn) WaitReadBuffer() (*buf.Buffer, error) {
	piece, err := c.next()
	if err != nil {
		return nil, err
	}
	buffer := c.options.NewBufferSize(len(piece))
	buffer.Write(piece)
	c.options.PostReturn(buffer)
	return buffer, nil
}

func cut(stream []byte, at ...int) (pieces [][]byte) {
	start := 0
	for _, end := range append(at, len(stream)) {
		if end > start {
			pieces = append(pieces, bytes.Clone(stream[start:end])) // it is unmasked in place
			start = end
		}
	}
	return
}

// readAlternately reads with a read waiter and with a plain read in turns.
func readAlternately(random *mRand.Rand, conn *WebsocketConn) (data []byte, err error) {
	conn.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 7, RearHeadroom: 9})
	for {
		if random.Intn(2) == 0 {
			var buffer *buf.Buffer
			buffer, err = conn.WaitReadBuffer()
			if err != nil {
				return
			}
			if buffer.IsEmpty() || buffer.Start() < 7 || buffer.FreeLen() < 9 {
				return data, errors.New("a buffer without data or headroom")
			}
			data = append(data, buffer.Bytes()...)
			buffer.Release()
		} else {
			b := make([]byte, 1+random.Intn(300))
			var n int
			n, err = conn.Read(b)
			if err != nil {
				return
			}
			data = append(data, b[:n]...)
		}
	}
}

func masked(random *mRand.Rand, frame ws.Frame) ws.Frame {
	return ws.MaskFrameWith(frame, [4]byte{byte(random.Intn(256)), byte(random.Intn(256)), byte(random.Intn(256)), byte(random.Intn(256))})
}

// everyKind has each kind of a frame once, with each form of the length.
func everyKind(random *mRand.Rand, masks bool) (stream []byte, data []byte) {
	add := func(opCode ws.OpCode, fin bool, payload []byte) {
		frame := ws.NewFrame(opCode, fin, payload)
		if masks {
			frame = masked(random, frame)
		}
		stream = append(stream, ws.MustCompileFrame(frame)...)
	}
	content := func(n int) []byte {
		b := make([]byte, n)
		random.Read(b)
		data = append(data, b...)
		return b
	}
	add(ws.OpBinary, true, content(5))
	add(ws.OpPing, true, []byte("first"))
	add(ws.OpBinary, false, content(130))
	add(ws.OpPing, true, nil)
	add(ws.OpContinuation, false, nil)
	add(ws.OpPong, true, []byte("unasked"))
	add(ws.OpContinuation, true, content(1))
	add(ws.OpText, false, []byte("not data"))
	add(ws.OpPing, true, []byte("second"))
	add(ws.OpContinuation, true, []byte("nor this"))
	add(ws.OpBinary, true, nil)
	add(ws.OpBinary, true, content(300))
	add(ws.OpClose, true, ws.NewCloseFrameBody(ws.StatusNormalClosure, ""))
	add(ws.OpBinary, true, []byte("behind the end"))
	return
}

// answers are the frames that were sent back, unmasked.
func answers(t *testing.T, written [][]byte) (frames []string) {
	reader := bytes.NewReader(bytes.Join(written, nil))
	for reader.Len() > 0 {
		frame, err := ws.ReadFrame(reader)
		require.NoError(t, err)
		if frame.Header.Masked {
			frame = ws.UnmaskFrame(frame)
		}
		frames = append(frames, string(rune('0'+frame.Header.OpCode))+string(frame.Payload))
	}
	return
}

// The pieces of the connection below may end at every place of a frame, whoever reads, on both sides.
func TestFramesCutEverywhere(t *testing.T) {
	random := mRand.New(mRand.NewSource(1))
	for _, state := range []ws.State{ws.StateClientSide, ws.StateServerSide} {
		stream, want := everyKind(random, state == ws.StateServerSide)
		for first := range len(stream) + 1 {
			for _, second := range []int{first, first + 1, first + 3, first + 1 + random.Intn(200)} {
				below := &piecesConn{pieces: cut(stream, first, min(second, len(stream))), end: errors.New("nothing may be read behind the close")}
				var conn net.Conn = below
				if random.Intn(3) > 0 {
					conn = waitingPiecesConn{below}
				}
				tested := NewConn(conn, nil, state)
				data, err := readAlternately(random, tested)
				require.ErrorIs(t, err, io.EOF, "%d %d", first, second)
				require.Equal(t, want, data, "%d %d", first, second)
				require.Equal(t, []string{":first", ":", ":second", "8\x03\xe8"}, answers(t, below.written))
			}
		}
	}
}

// All frames of a read below come out together, those of a message in fragments and without data too;
// what is not there is not waited for.
func TestWaitReadBufferTakesAllFrames(t *testing.T) {
	random := mRand.New(mRand.NewSource(2))
	var stream, want []byte
	for i := range 16 {
		content := make([]byte, 4096)
		random.Read(content)
		stream = append(stream, ws.MustCompileFrame(ws.NewFrame([]ws.OpCode{ws.OpBinary, ws.OpContinuation}[i%2], i%2 == 1, content))...)
		want = append(want, content...)
	}
	for _, last := range []int{0, 1, 4, 100, 5000} { // of the last frames that have not come yet
		below := &piecesConn{pieces: [][]byte{bytes.Clone(stream[:len(stream)-last])}, end: errors.New("it was read once more")}
		conn := NewConn(waitingPiecesConn{below}, nil, ws.StateClientSide)
		conn.InitializeReadWaiter(N.ReadWaitOptions{})
		buffer, err := conn.WaitReadBuffer()
		require.NoError(t, err)
		require.Equal(t, 1, below.taken)
		missing := min(last, 4096) + max(0, last-4100)
		require.True(t, bytes.Equal(want[:len(want)-missing], buffer.Bytes()), "%d", last)
		buffer.Release()
		below.pieces = [][]byte{bytes.Clone(stream[len(stream)-last:])}
		if last > 0 {
			buffer, err = conn.WaitReadBuffer()
			require.NoError(t, err)
			require.True(t, bytes.Equal(want[len(want)-missing:], buffer.Bytes()), "%d", last)
			buffer.Release()
		}
		require.Nil(t, conn.rest)
	}
}

// The answer to a ping may have to wait for the upload: the data before the ping is given out first,
// and what follows the ping is not lost.
func TestAnswerWaitsForData(t *testing.T) {
	var stream []byte
	for _, frame := range []ws.Frame{
		ws.NewBinaryFrame([]byte("before")), ws.NewPingFrame([]byte("1")), ws.NewPingFrame([]byte("2")),
		ws.NewBinaryFrame([]byte("between")), ws.NewPongFrame([]byte("3")), ws.NewBinaryFrame([]byte("after")),
		ws.NewCloseFrame(ws.NewCloseFrameBody(ws.StatusGoingAway, "gone")), ws.NewBinaryFrame([]byte("never")),
	} {
		stream = append(stream, ws.MustCompileFrame(frame)...)
	}
	below := &piecesConn{pieces: [][]byte{stream}, end: errors.New("it was read once more")}
	conn := NewConn(waitingPiecesConn{below}, nil, ws.StateClientSide)
	conn.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 100, RearHeadroom: 50})
	for i, want := range []string{"before", "between", "after"} {
		buffer, err := conn.WaitReadBuffer()
		require.NoError(t, err)
		require.Equal(t, want, string(buffer.Bytes()))
		require.GreaterOrEqual(t, buffer.Start(), 100)
		require.GreaterOrEqual(t, buffer.FreeLen(), 50)
		buffer.Release()
		require.Equal(t, [][]string{nil, {":1", ":2"}, {":1", ":2"}}[i], answers(t, below.written))
	}
	for range 2 { // the end stays the end
		_, err := conn.WaitReadBuffer()
		var closed wsutil.ClosedError
		require.ErrorAs(t, err, &closed)
		require.Equal(t, wsutil.ClosedError{Code: ws.StatusGoingAway, Reason: "gone"}, closed)
	}
	require.Equal(t, []string{":1", ":2", "8\x03\xe9"}, answers(t, below.written))
	require.Nil(t, conn.rest)
	require.Equal(t, 1, below.taken)
}

// What is no frame ends the connection, behind the data before it.
func TestInvalidFrames(t *testing.T) {
	good := ws.MustCompileFrame(ws.NewBinaryFrame([]byte("good")))
	for name, invalid := range map[string]struct {
		stream string
		err    string
	}{
		"length":         {"\x82\x7f\x80\x00\x00\x00\x00\x00\x00\x01", ws.ErrHeaderLengthMSB.Error()},
		"control length": {"\x89\x7e\x00\x7e" + strings.Repeat("x", 126), ws.ErrProtocolControlPayloadOverflow.Error()},
		"control type":   {"\x8b\x00", wsutil.ErrNotControlFrame.Error()},
		"close body":     {"\x88\x01x", ws.ErrProtocolStatusCodeNotInUse.Error()},
	} {
		for _, waits := range []bool{true, false} {
			for _, before := range []string{"", string(good)} {
				below := &piecesConn{pieces: [][]byte{[]byte(before + invalid.stream + string(good))}, end: io.EOF}
				var conn net.Conn = below
				if waits {
					conn = waitingPiecesConn{below}
				}
				data, err := readAll(t, NewConn(conn, nil, ws.StateClientSide))
				require.ErrorContains(t, err, invalid.err, name)
				require.Equal(t, before != "", string(data) == "good", name)
			}
		}
	}
}

// The end of the connection is one only between two messages.
func TestEndInsideOfMessage(t *testing.T) {
	frame := ws.MustCompileFrame(ws.NewBinaryFrame(make([]byte, 200)))
	fragment := ws.MustCompileFrame(ws.NewFrame(ws.OpBinary, false, []byte("abc")))
	for _, stream := range [][]byte{frame[:1], frame[:2], frame[:3], frame[:4], frame[:5], frame[:203], fragment} {
		for _, waits := range []bool{true, false} {
			below := &piecesConn{pieces: [][]byte{bytes.Clone(stream)}, end: io.EOF}
			var conn net.Conn = below
			if waits {
				conn = waitingPiecesConn{below}
			}
			_, err := readAll(t, NewConn(conn, nil, ws.StateClientSide))
			require.ErrorIs(t, err, io.ErrUnexpectedEOF, "%d", len(stream))
		}
	}
	data, err := readAll(t, NewConn(waitingPiecesConn{&piecesConn{pieces: [][]byte{bytes.Clone(frame)}, end: io.EOF}}, nil, ws.StateClientSide))
	require.ErrorIs(t, err, io.EOF)
	require.Len(t, data, 200)
}

// referenceReader reads as the connection did with the reader of the library.
type referenceReader struct {
	reader  *wsutil.Reader
	control wsutil.FrameHandlerFunc
}

func (r *referenceReader) readAll() (data []byte, err error) {
	b := make([]byte, 1000)
	for {
		var n int
		n, err = r.reader.Read(b)
		data = append(data, b[:n]...)
		if n > 0 || err == nil {
			continue
		}
		if !errors.Is(err, io.EOF) && !errors.Is(err, wsutil.ErrNoFrameAdvance) {
			return
		}
		for {
			var header ws.Header
			header, err = r.reader.NextFrame()
			if err != nil {
				return
			}
			if header.OpCode.IsControl() {
				err = r.control(header, r.reader)
				if err != nil {
					return
				}
				continue
			}
			if header.OpCode&ws.OpBinary == 0 {
				err = r.reader.Discard()
				if err != nil {
					return
				}
				continue
			}
			break
		}
	}
}

func hasControlFragment(stream []byte) bool {
	reader := bytes.NewReader(stream)
	for {
		header, err := ws.ReadHeader(reader)
		if err != nil {
			return false
		}
		if header.OpCode.IsControl() && !header.Fin {
			return true
		}
		_, err = io.CopyN(io.Discard, reader, header.Length)
		if err != nil {
			return false
		}
	}
}

// The same data and the same answers as with the reader of the library, for streams of frames with
// faults at random places.
func TestFramesAsLibrary(t *testing.T) {
	for seed := range int64(3000) {
		random := mRand.New(mRand.NewSource(seed))
		state := []ws.State{ws.StateClientSide, ws.StateServerSide}[random.Intn(2)]
		var stream []byte
		for range 1 + random.Intn(12) {
			content := make([]byte, []int{0, 1, 2, 125, 126, 127, 700, 65535, 65536}[random.Intn(9)])
			random.Read(content)
			opCode := []ws.OpCode{ws.OpBinary, ws.OpBinary, ws.OpContinuation, ws.OpText, ws.OpPing, ws.OpPong, ws.OpClose}[random.Intn(7)]
			if opCode.IsControl() {
				content = content[:min(len(content), random.Intn(126))]
			}
			frame := ws.NewFrame(opCode, opCode.IsControl() || random.Intn(3) > 0, content)
			if random.Intn(4) > 0 == (state == ws.StateServerSide) {
				frame = masked(random, frame)
			}
			stream = append(stream, ws.MustCompileFrame(frame)...)
		}
		if random.Intn(3) == 0 {
			stream[random.Intn(len(stream))] ^= 1 << random.Intn(8)
		}
		if random.Intn(3) == 0 {
			stream = stream[:random.Intn(len(stream)+1)]
		}
		if hasControlFragment(stream) {
			continue // not allowed; the library takes what follows for a part of a message
		}
		reference := &piecesConn{pieces: [][]byte{bytes.Clone(stream)}, end: io.EOF}
		control := NewConn(reference, nil, state).frames.control
		want, wantErr := (&referenceReader{&wsutil.Reader{Source: reference, State: state, SkipHeaderCheck: true, OnIntermediate: control}, control}).readAll()

		var at []int
		for place := range len(stream) {
			if random.Intn(1000) == 0 {
				at = append(at, place)
			}
		}
		below := &piecesConn{pieces: cut(stream, at...), end: io.EOF}
		var conn net.Conn = below
		if random.Intn(3) > 0 {
			conn = waitingPiecesConn{below}
		}
		tested := NewConn(conn, nil, state)
		data, err := readAlternately(random, tested)
		require.True(t, bytes.Equal(want, data), "seed %d: %d bytes, not %d", seed, len(data), len(want))
		wantAnswers, gotAnswers := answers(t, reference.written), answers(t, below.written)
		if errors.As(wantErr, new(ws.ProtocolError)) && len(wantAnswers) > 0 {
			// The library masks the text of this answer, but does not say so in its header.
			last := len(wantAnswers) - 1
			require.Len(t, gotAnswers, last+1)
			require.Len(t, gotAnswers[last], len(wantAnswers[last]))
			wantAnswers, gotAnswers = wantAnswers[:last], gotAnswers[:last]
		}
		if frames := &tested.frames; frames.inPayload && frames.frame.OpCode == ws.OpPing && len(wantAnswers) == len(gotAnswers)+1 {
			// The library answers the half of a ping that came before the connection ended.
			require.Len(t, wantAnswers[len(gotAnswers)], 1+frames.contentLength)
			wantAnswers = wantAnswers[:len(gotAnswers)]
		}
		require.Equal(t, strings.Join(wantAnswers, "|"), strings.Join(gotAnswers, "|"), "seed %d: %v, not %v", seed, err, wantErr)
		if errors.Is(wantErr, io.EOF) && err != nil && errors.Is(err, io.ErrUnexpectedEOF) {
			continue // the library takes an end behind the first two bytes of a header for a clean one
		}
		require.Equal(t, wrapWsError(wantErr).Error(), err.Error(), "seed %d", seed)
	}
}

// A connection that waits for the next frame holds no buffer, whatever it has read before.
func TestWaitHoldsNoBuffer(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	below := &pipeWaiter{Conn: client}
	conn := NewConn(below, nil, ws.StateClientSide)
	conn.InitializeReadWaiter(N.ReadWaitOptions{IncreaseBuffer: true})
	require.True(t, below.options.IncreaseBuffer || conn.readWaiter == nil)
	got := make(chan string)
	go func() {
		for {
			buffer, err := conn.WaitReadBuffer()
			if err != nil {
				close(got)
				return
			}
			got <- string(buffer.Bytes())
			buffer.Release()
		}
	}()
	frame := ws.MustCompileFrame(ws.NewBinaryFrame([]byte("0123456789")))
	server.Write(append(frame, frame[:5]...))
	require.Equal(t, "0123456789012", <-got)
	time.Sleep(20 * time.Millisecond)
	require.Nil(t, conn.rest)
	require.True(t, below.options.IncreaseBuffer, "the options of the copy loop reach the connection below")
	server.Write(frame[5:])
	require.Equal(t, "3456789", <-got)
	client.Close()
	<-got
}

type pipeWaiter struct {
	net.Conn
	options N.ReadWaitOptions
}

func (c *pipeWaiter) InitializeReadWaiter(options N.ReadWaitOptions) bool {
	c.options = options
	return false
}

func (c *pipeWaiter) WaitReadBuffer() (*buf.Buffer, error) {
	buffer := c.options.NewBuffer()
	n, err := c.Conn.Read(buffer.FreeBytes())
	if err != nil {
		buffer.Release()
		return nil, err
	}
	buffer.Truncate(n)
	return buffer, nil
}
