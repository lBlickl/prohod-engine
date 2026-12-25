package v2raywebsocket

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"

	"github.com/stretchr/testify/require"
)

// libraryConn reads as WebsocketConn did before it took the frames apart itself: with the reader of
// the library.
type libraryConn struct {
	reader  *wsutil.Reader
	control wsutil.FrameHandlerFunc
}

func newLibraryConn(conn net.Conn, state ws.State) *libraryConn {
	handler := wsutil.ControlFrameHandler(conn, state)
	control := func(header ws.Header, reader io.Reader) error {
		if header.Length > ws.MaxControlFramePayloadSize {
			return ws.ErrProtocolControlPayloadOverflow
		}
		return handler(header, reader)
	}
	return &libraryConn{&wsutil.Reader{Source: conn, State: state, SkipHeaderCheck: true, OnIntermediate: control}, control}
}

func (c *libraryConn) Read(b []byte) (n int, err error) {
	for {
		n, err = c.reader.Read(b)
		if n > 0 {
			return n, nil
		}
		if !E.IsMulti(err, io.EOF, wsutil.ErrNoFrameAdvance) {
			return 0, wrapWsError(err)
		}
		for {
			header, nextErr := wrapWsError0(c.reader.NextFrame())
			if nextErr != nil {
				return 0, nextErr
			}
			if header.OpCode.IsControl() {
				err = wrapWsError(c.control(header, c.reader))
			} else if header.OpCode&ws.OpBinary == 0 {
				err = wrapWsError(c.reader.Discard())
			} else {
				break
			}
			if err != nil {
				return 0, err
			}
		}
	}
}

type evilFrames struct {
	// What the library makes something else of, which a server that keeps to the rules never sends:
	// a control frame in fragments, which it takes for the begin of a message.
	fragmentedControl bool
	// The library does not see the end of the connection inside of a frame that it throws away.
	noData bool

	steps  []string
	stream []byte
	end    error
}

func (f *evilFrames) add(random *rand.Rand, name string, first, masks byte, length []byte, payload []byte) {
	f.steps = append(f.steps, name)
	f.stream = append(f.stream, first, masks|length[0])
	f.stream = append(f.stream, length[1:]...)
	if masks != 0 {
		mask := [4]byte{byte(random.Intn(256)), byte(random.Intn(256)), byte(random.Intn(256)), byte(random.Intn(256))}
		f.stream = append(f.stream, mask[:]...)
		payload = bytes.Clone(payload)
		ws.Cipher(payload, mask, 0)
	}
	f.stream = append(f.stream, payload...)
}

func evilLength(random *rand.Rand, n int) []byte {
	form := random.Intn(12)
	switch {
	case n > 0xffff || form == 0: // longer than it has to be
		return binary.BigEndian.AppendUint64([]byte{127}, uint64(n))
	case n > 125 || form == 1:
		return binary.BigEndian.AppendUint16([]byte{126}, uint16(n))
	default:
		return []byte{byte(n)}
	}
}

func newEvilFrames(random *rand.Rand, wild bool) *evilFrames {
	f := &evilFrames{end: io.EOF}
	if random.Intn(3) == 0 {
		f.end = &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)}
	}
	fragmented := false
	for range 1 + random.Intn(30) {
		opCode, fin := ws.OpBinary, random.Intn(3) > 0
		if fragmented {
			opCode = ws.OpContinuation
		} else if random.Intn(6) == 0 {
			opCode = ws.OpText
		}
		size := []int{0, 1, 125, 126, 1000, 65535, 65536, 5, 5, 5}[random.Intn(10)]
		isControl := random.Intn(4) == 0
		if isControl {
			opCode, fin = []ws.OpCode{ws.OpPing, ws.OpPing, ws.OpPong}[random.Intn(3)], true
			size = []int{0, 1, 30, 125}[random.Intn(4)]
		}
		var masks, rsv byte
		if wild {
			if random.Intn(8) == 0 {
				masks = 0x80
			}
			switch random.Intn(60) {
			case 0:
				rsv = byte(1+random.Intn(7)) << 4
			case 1:
				opCode = ws.OpCode(random.Intn(16))
				isControl = opCode.IsControl()
			case 2:
				size = 126 + random.Intn(300)
			case 3:
				fin = !fin
			case 4: // a length that never comes
				f.add(random, "endless", 0x82, 0, binary.BigEndian.AppendUint64([]byte{127}, []uint64{1 << 62, 1<<63 - 1, 1 << 63, 1<<64 - 1, 1 << 32}[random.Intn(5)]), nil)
			}
		}
		payload := make([]byte, size)
		random.Read(payload)
		first := byte(opCode) | rsv
		if fin {
			first |= 0x80
		}
		if !isControl {
			fragmented = !fin
		}
		f.fragmentedControl = f.fragmentedControl || isControl && !fin
		f.noData = f.noData || !isControl && opCode&ws.OpBinary == 0
		f.add(random, fmt.Sprintf("opcode %x fin %v rsv %x mask %x, %d", opCode, fin, rsv>>4, masks, size), first, masks, evilLength(random, size), payload)
	}
	if random.Intn(2) == 0 {
		var reason []byte
		switch random.Intn(5) {
		case 0:
		case 1:
			reason = []byte{3} // half a code
		case 2:
			reason = ws.NewCloseFrameBody(ws.StatusCode([]int{0, 999, 1005, 1006, 1015, 2999, 5000, 65535}[random.Intn(8)]), "")
		case 3:
			reason = ws.NewCloseFrameBody(ws.StatusCode([]int{1001, 1002, 1009, 1011, 3000, 4999}[random.Intn(6)]), "a reason")
		case 4:
			reason = ws.NewCloseFrameBody(ws.StatusNormalClosure, "\xff\xfe no text")
		}
		f.add(random, fmt.Sprintf("close %q", reason), 0x88, 0, []byte{byte(len(reason))}, reason)
		f.add(random, "behind the close", 0x82, 0, []byte{4}, []byte("data"))
	}
	if random.Intn(4) == 0 {
		f.stream = f.stream[:random.Intn(len(f.stream)+1)]
		f.steps = append(f.steps, "cut")
	}
	return f
}

func evilPieces(random *rand.Rand, stream []byte) (pieces [][]byte) {
	most := []int{3, 50, 1500, 16384, 64000}[random.Intn(5)]
	for len(stream) > 0 {
		size := min(len(stream), 1+random.Intn(most))
		pieces = append(pieces, bytes.Clone(stream[:size]))
		stream = stream[size:]
	}
	return
}

func evilError(err error) string {
	for _, one := range []error{io.ErrUnexpectedEOF, io.EOF, syscall.ECONNRESET} {
		if errors.Is(err, one) {
			return one.Error()
		}
	}
	return err.Error()
}

// The new way has to give what the library gives for whatever the other side sends: the data, the
// answers to it and the kind of the end. EVIL_SEEDS=1-4000 runs more scripts: two
// minutes, half an hour with the race detector.
func TestEvilFrames(t *testing.T) {
	from, to := int64(1), int64(300)
	if first, last, isRange := strings.Cut(os.Getenv("EVIL_SEEDS"), "-"); isRange {
		from, _ = strconv.ParseInt(first, 10, 64)
		to, _ = strconv.ParseInt(last, 10, 64)
	}
	differences := make(map[string]int)
	ends := make(map[string]int)
	for seed := from; seed <= to; seed++ {
		random := rand.New(rand.NewSource(seed))
		state := []ws.State{ws.StateClientSide, ws.StateServerSide}[seed&1]
		frames := newEvilFrames(random, seed%4 > 1)

		below := &piecesConn{pieces: evilPieces(random, frames.stream), end: frames.end}
		library := newLibraryConn(below, state)
		var want []byte
		var wantErr error
		b := make([]byte, 40000)
		for wantErr == nil {
			var n int
			n, wantErr = library.Read(b)
			want = append(want, b[:n]...)
		}
		wantAnswers := joined(below.written)
		ends[evilError(wantErr)]++

		for how := range 3 { // read, wait over a waiter, wait over none
			below = &piecesConn{pieces: evilPieces(random, frames.stream), end: frames.end}
			var conn net.Conn = below
			if how == 1 {
				conn = waitingPiecesConn{below}
			}
			tested := NewConn(conn, nil, state)
			options := N.ReadWaitOptions{FrontHeadroom: random.Intn(2) * 9, RearHeadroom: random.Intn(2) * 11}
			tested.InitializeReadWaiter(options)
			var got []byte
			var err error
			for err == nil {
				if how == 0 {
					var n int
					n, err = tested.Read(b[:1+random.Intn(len(b))])
					got = append(got, b[:n]...)
					continue
				}
				if random.Intn(10) == 0 {
					options = N.ReadWaitOptions{FrontHeadroom: random.Intn(2) * 9, RearHeadroom: random.Intn(2) * 11}
					tested.InitializeReadWaiter(options)
				}
				var buffer *buf.Buffer
				buffer, err = tested.WaitReadBuffer()
				if err == nil {
					if buffer.IsEmpty() || buffer.Start() < options.FrontHeadroom || buffer.FreeLen() < options.RearHeadroom {
						differences["a buffer without data or headroom"]++
					}
					got = append(got, buffer.Bytes()...)
					buffer.Release()
				}
			}
			var again error
			if how == 0 {
				_, again = tested.Read(b)
			} else {
				_, again = tested.WaitReadBuffer()
			}
			gotAnswers := joined(below.written)
			key := ""
			switch {
			case frames.fragmentedControl: // that it ends without a panic is enough
			case evilError(wantErr) == "EOF" && frames.noData && evilError(err) == "unexpected EOF" && bytes.Equal(want, got):
			case !bytes.Equal(want, got):
				key = "data"
			case errors.Is(wantErr, io.ErrUnexpectedEOF) && errors.Is(err, io.ErrUnexpectedEOF) && bytes.HasPrefix(wantAnswers, gotAnswers) && bytes.Equal(want, got):
				// The library answers a ping whose end does not come with what has come.
			case len(wantAnswers) != len(gotAnswers), !strings.Contains(err.Error(), "status code") && !strings.Contains(err.Error(), "utf8") && !bytes.Equal(wantAnswers, gotAnswers):
				// The library answers a wrong close with the reason masked and without the mask.
				key = "answers"
			case evilError(wantErr) != evilError(err):
				key = "error " + evilError(wantErr) + " / " + evilError(err)
			case again == nil:
				key = "goes on behind the end"
			}
			if key != "" {
				if differences[key] < 3 {
					t.Logf("seed %d, way %d, %s:\n  library %d bytes, %d bytes of answers, %v\n  own     %d bytes, %d bytes of answers, %v\n  %s", seed, how, key, len(want), len(wantAnswers), wantErr, len(got), len(gotAnswers), err, strings.Join(frames.steps, "\n  "))
				}
				differences[key]++
			}
		}
	}
	t.Log("ends:", ends)
	if len(differences) > 0 {
		t.Error("differences:", differences)
	}
}

// joined is what was written, without the masks, which are random.
func joined(written [][]byte) (all []byte) {
	reader := bytes.NewReader(bytes.Join(written, nil))
	for reader.Len() > 0 {
		frame, err := ws.ReadFrame(reader)
		if err != nil {
			return append(all, "NO FRAME"...)
		}
		if frame.Header.Masked {
			frame = ws.UnmaskFrame(frame)
		}
		frame.Header.Masked, frame.Header.Mask = false, [4]byte{}
		all = append(all, ws.MustCompileFrame(frame)...)
	}
	return
}

// What is left behind a control frame has the headroom of the options that are asked for later.
func TestEvilHeadroomOfRest(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	frames := &evilFrames{}
	for _, opCode := range []ws.OpCode{ws.OpBinary, ws.OpPing, ws.OpBinary} {
		frames.add(random, "", 0x80|byte(opCode), 0, []byte{5}, []byte("12345"))
	}
	below := &piecesConn{pieces: [][]byte{frames.stream}, end: io.EOF}
	conn := NewConn(waitingPiecesConn{below}, nil, ws.StateClientSide)
	conn.InitializeReadWaiter(N.ReadWaitOptions{})
	buffer, err := conn.WaitReadBuffer()
	require.NoError(t, err)
	buffer.Release()
	conn.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 100, RearHeadroom: 50})
	buffer, err = conn.WaitReadBuffer()
	require.NoError(t, err)
	require.Equal(t, "12345", string(buffer.Bytes()))
	require.GreaterOrEqual(t, buffer.Start(), 100)
	require.GreaterOrEqual(t, buffer.FreeLen(), 50)
}

// Many pings at once, with an other side that does not read the answers: the reader has to wait, and
// may not collect them.
func TestEvilPings(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	frames := &evilFrames{}
	for range 100000 {
		frames.add(random, "", 0x89, 0, []byte{0}, nil)
	}
	frames.add(random, "", 0x82, 0, []byte{4}, []byte("data"))
	below := &piecesConn{end: io.EOF}
	for stream := frames.stream; len(stream) > 0; {
		size := min(16384, len(stream))
		below.pieces = append(below.pieces, stream[:size])
		stream = stream[size:]
	}
	conn := NewConn(waitingPiecesConn{below}, nil, ws.StateClientSide)
	started := time.Now()
	buffer, err := conn.WaitReadBuffer()
	require.NoError(t, err)
	require.Equal(t, "data", string(buffer.Bytes()))
	t.Logf("%d answers in %v", len(below.written), time.Since(started))
}
