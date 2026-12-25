package v2rayxhttp

import (
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// maxWriteFrameSize is the largest HTTP/2 DATA frame sent to the server, the
// protocol's initial value and what Chrome sends.
const maxWriteFrameSize = 16 * 1024

const (
	frameHeaderSize = 9

	frameData         = 0x0
	frameHeaders      = 0x1
	frameReset        = 0x3
	frameSettings     = 0x4
	frameWindowUpdate = 0x8

	flagAck       = 0x1 // of SETTINGS
	flagEndStream = 0x1 // of DATA and HEADERS
	flagPadded    = 0x8 // of DATA

	settingMaxFrameSize = 0x5

	windowUpdateSize = frameHeaderSize + 4

	clientPrefaceSize = 24 // "PRI * HTTP/2.0...", before the first frame of a client
)

// http2Conn is what the HTTP/2 client of golang.org/x/net sees of a connection
// (podkop-engine). It follows the frames of both directions, and takes from the
// client what costs most of a transfer and cannot be set there.
//
// The data of a download (http2Download) does not go through the client: its
// DATA frames are taken out here and go to the session, all that TLS has at
// hand at once. The client copies the data of each frame twice, wakes the
// goroutine that reads the body for it, and tells the server of every 4 KiB that
// were read, in practice with a record and a write for each frame. Everything else is
// left to it, all other frames and the state of the stream: it gets the end of
// the stream in an empty frame, and an empty frame for the data of each read,
// by which it knows that the connection is alive.
//
// For all other streams the WINDOW_UPDATE frames of the client are held back
// until there is a windowStep of them; the server has at least the rest of its
// window until then.
//
// The client writes a request body through a buffer as large as the server's
// maximum frame size, up to 512 KiB, held until the body ends. A streamed
// upload (stream-up, stream-one) ends with its session, and Xray's server
// announces 1 MiB: every such session held 512 KiB (lab: 300 idle stream-one
// sessions, 567 KB each). So the SETTINGS_MAX_FRAME_SIZE of the server's first
// SETTINGS frame, with which its preface begins, is lowered to
// maxWriteFrameSize. Smaller frames cost a few more of them on a bulk upload.
// A later SETTINGS frame raising the size again is left alone.
type http2Conn struct {
	net.Conn
	readWaiter N.ReadWaiter // nil if the connection has none: all data goes to the client then
	window     uint32       // of a stream, as the client announces it
	windowStep uint32

	// Of the one goroutine that reads.
	gotSettings bool
	received    int
	chunk       *buf.Buffer // what was read and has not been sorted
	runs        []dataRun   // of the chunk, not given to their downloads yet
	in          frameScanner
	pending     []byte // for the client before anything else
	pendingRoom [frameHeaderSize]byte
	// download is the one that the frame under way has data for, if any.
	download   *http2Download
	padLength  int // of that frame; -1 as long as it has to come
	endsStream bool

	// writeAccess is held while something is written, which may wait: whoever
	// reads never takes it.
	writeAccess sync.Mutex
	out         frameScanner
	writeFailed bool // of the client's: it writes nothing any more then

	access      sync.Mutex
	lastRequest uint32
	streams     map[uint32]*http2Stream // the requests whose answer has not ended
	heldConn    uint32                  // what is held back for the window of the connection
	due         []byte                  // the WINDOW_UPDATE frames to send, but for the one of the connection

	sending atomic.Bool // a goroutine is about to send what is due
}

type http2Stream struct {
	held     uint32 // what is held back for its window, if it is no download
	answered bool   // its HEADERS came
	passed   bool   // the client has got data of it
	download *http2Download
}

const (
	// heldWindowShare is the part of a stream's window that is held back at
	// most. It takes that part off the speed of a download that the window
	// limits, see window.go.
	heldWindowShare = 16
	// heldConnWindow is the same for the window of the connection, of which
	// the client gives 1 GiB.
	heldConnWindow = 1024 * 1024

	// readMoreAfter is when a connection counts as a busy one, as in the copy
	// loop: TLS reads more from the socket at once then.
	readMoreAfter = bufio.DefaultIncreaseBufferAfter

	// maxReadFrameSize is what the client allows the server.
	maxReadFrameSize = 16 * 1024
)

// newHTTP2Conn wraps a new connection; streamWindow is the window its streams
// are given, 0 for the one of the library.
func newHTTP2Conn(conn net.Conn, streamWindow int) *http2Conn {
	if streamWindow <= 0 {
		streamWindow = windowMost
	}
	c := &http2Conn{
		Conn:       conn,
		window:     uint32(streamWindow),
		windowStep: uint32(streamWindow / heldWindowShare),
		out:        frameScanner{left: clientPrefaceSize},
		streams:    make(map[uint32]*http2Stream),
	}
	readWaiter, isReadWaiter := bufio.CreateReadWaiter(conn)
	if isReadWaiter && !readWaiter.InitializeReadWaiter(N.ReadWaitOptions{}) {
		c.readWaiter = readWaiter
	}
	return c
}

func (c *http2Conn) Read(b []byte) (n int, err error) {
	if len(b) == 0 {
		return 0, nil
	}
	if !c.gotSettings {
		err = c.readSettings()
	}
	for n == 0 && err == nil {
		if c.chunk == nil && len(c.pending) == 0 {
			if c.readWaiter == nil {
				n, err = c.Conn.Read(b)
				c.follow(b[:n])
				break
			}
			err = c.readChunk()
			if err != nil {
				break
			}
		}
		n, err = c.sort(b)
	}
	if err != nil {
		if c.chunk != nil {
			c.chunk.Release()
			c.chunk = nil
		}
		c.endAll()
	}
	return n, err
}

// Close is also called by a client that has found an error in what the server
// sent. It does not read any more then, and the requests it gives up it cannot
// reset any more: nobody else would tell the downloads.
func (c *http2Conn) Close() error {
	c.endAll()
	return c.Conn.Close()
}

// readChunk takes everything that TLS has at hand. It waits without a buffer.
func (c *http2Conn) readChunk() (err error) {
	c.chunk, err = c.readWaiter.WaitReadBuffer()
	if err != nil || c.received >= readMoreAfter {
		return err
	}
	c.received += c.chunk.Len()
	if c.received >= readMoreAfter {
		c.readWaiter.InitializeReadWaiter(N.ReadWaitOptions{IncreaseBuffer: true})
	}
	return nil
}

// maxSettingsFrame bounds the first frame read whole: a SETTINGS frame has
// six bytes per setting, and there are few.
const maxSettingsFrame = 1024

// readSettings reads the first frame of the server, or its header if it is not
// the SETTINGS frame that has to come.
func (c *http2Conn) readSettings() error {
	frame := make([]byte, frameHeaderSize, frameHeaderSize+64)
	_, err := io.ReadFull(c.Conn, frame)
	if err != nil {
		return err
	}
	c.gotSettings = true
	length := frameLength(frame)
	if frame[3] == frameSettings && frame[4]&flagAck == 0 && length <= maxSettingsFrame && length%6 == 0 {
		frame = append(frame, make([]byte, length)...)
		payload := frame[frameHeaderSize:]
		_, err = io.ReadFull(c.Conn, payload)
		if err != nil {
			return err
		}
		for i := 0; i+6 <= len(payload); i += 6 {
			if binary.BigEndian.Uint16(payload[i:]) == settingMaxFrameSize && binary.BigEndian.Uint32(payload[i+2:]) > maxWriteFrameSize {
				binary.BigEndian.PutUint32(payload[i+2:], maxWriteFrameSize)
			}
		}
	}
	c.follow(frame)
	c.pending = frame
	return nil
}

// follow is for bytes that go to the client as they are: it looks for the ends of streams there.
func (c *http2Conn) follow(b []byte) {
	for len(b) > 0 {
		var found bool
		b, found = c.in.next(b)
		if found && c.in.endsStream() {
			c.end(c.in.stream())
		}
	}
}

// dataRun is data of one download in the chunk, of one frame or of several that
// follow each other, moved together there.
type dataRun struct {
	owner      *http2Download
	start, end int
}

// sort goes through the chunk until it is empty or b is full. The data of
// downloads goes to them, and everything else to b, for the client.
func (c *http2Conn) sort(b []byte) (n int, err error) {
	if c.chunk == nil {
		return c.takePending(b), nil
	}
	var (
		content = c.chunk.Bytes()
		rest    = content
		alive   uint32
	)
	for err == nil {
		if len(c.pending) > 0 {
			n += c.takePending(b[n:])
			if len(c.pending) > 0 {
				break
			}
		}
		if len(rest) == 0 {
			break
		}
		if c.in.left == 0 {
			var found bool
			rest, found = c.in.next(rest)
			if found {
				err = c.frameBegins()
			}
			continue
		}
		if c.download == nil {
			size := copy(b[n:], rest[:min(len(rest), c.in.left)])
			if size == 0 {
				break
			}
			n += size
			c.in.left -= size
			rest = rest[size:]
			continue
		}
		var size int
		size, err = c.takeData(content, len(content)-len(rest))
		rest = rest[size:]
		alive = c.in.stream()
		if c.in.left == 0 && err == nil {
			c.download = nil
			if c.endsStream {
				c.give(len(rest) == 0)
				c.end(alive)
				c.pending = appendFrameHeader(c.pendingRoom[:0], 0, frameData, flagEndStream, alive)
				alive = 0
			}
		}
	}
	c.give(len(rest) == 0)
	if c.chunk != nil {
		c.chunk.Advance(len(content) - len(rest))
		if c.chunk.IsEmpty() {
			c.chunk.Release()
			c.chunk = nil
		}
	}
	if n == 0 && err == nil && alive != 0 {
		// The client counts on frames to know that the connection is alive, and
		// pings the server without them. The answer to that may take longer than
		// it waits for, behind the data of a slow download.
		c.pending = appendFrameHeader(c.pendingRoom[:0], 0, frameData, 0, alive)
		n = c.takePending(b)
	}
	return n, err
}

func (c *http2Conn) takePending(b []byte) int {
	n := copy(b, c.pending)
	c.pending = c.pending[n:]
	return n
}

// frameBegins decides who gets the frame whose header has come.
func (c *http2Conn) frameBegins() error {
	id, length := c.in.stream(), c.in.left
	c.download = nil
	c.access.Lock()
	stream := c.streams[id]
	if stream != nil {
		switch {
		case c.in.kind() == frameHeaders:
			stream.answered = true
		case c.in.kind() != frameData || length == 0:
		case stream.download != nil && stream.answered && length <= maxReadFrameSize:
			c.download = stream.download
		default:
			stream.passed = true
		}
	}
	c.access.Unlock()
	if c.download != nil {
		c.endsStream = c.in.endsStream()
		c.padLength = 0
		if c.in.flags()&flagPadded != 0 {
			c.padLength = -1
		}
		if !c.download.expect(length) {
			return E.New("http2: the server sent more than the window of the stream")
		}
		return nil
	}
	if c.in.endsStream() {
		c.give(false)
		c.end(id)
	}
	c.pending = append(c.pendingRoom[:0], c.in.header[:]...)
	return nil
}

// takeData takes a part of the frame under way, which begins at at in content,
// and returns its size: data, which it adds to the runs, or padding.
func (c *http2Conn) takeData(content []byte, at int) (size int, err error) {
	if c.padLength < 0 {
		c.padLength = int(content[at])
		c.in.left--
		if c.padLength > c.in.left {
			return 1, E.New("http2: a frame with more padding than it is long")
		}
		c.download.skip(1 + c.padLength)
		return 1, nil
	}
	size = min(len(content)-at, c.in.left-c.padLength)
	if size == 0 {
		size = min(len(content)-at, c.in.left)
		c.padLength -= size
		c.in.left -= size
		return size, nil
	}
	if len(c.runs) == 0 || c.runs[len(c.runs)-1].owner != c.download {
		c.runs = append(c.runs, dataRun{owner: c.download, start: at, end: at})
	}
	run := &c.runs[len(c.runs)-1]
	run.end += copy(content[run.end:], content[at:at+size])
	c.in.left -= size
	return size, nil
}

// give hands the runs on, all that a download has in the chunk at once: the
// frames of several downloads come mixed, and each push may be a write to a
// client. isLast tells that nothing follows them in the chunk.
func (c *http2Conn) give(isLast bool) {
	if len(c.runs) == 0 {
		return
	}
	content := c.chunk.Bytes()
	for i, run := range c.runs {
		if run.owner == nil { // went with an earlier one
			continue
		}
		size := 0
		for _, other := range c.runs[i:] {
			if other.owner == run.owner {
				size += other.end - other.start
			}
		}
		var buffer *buf.Buffer
		if isLast && len(c.runs) == 1 && size >= len(content)/2 {
			buffer, c.chunk = c.chunk, nil
			buffer.Advance(run.start)
			buffer.Truncate(size)
		} else {
			buffer = buf.NewSize(size)
			for j := i; j < len(c.runs); j++ {
				if other := &c.runs[j]; other.owner == run.owner {
					buffer.Write(content[other.start:other.end])
					other.owner = nil
				}
			}
		}
		run.owner.push(buffer)
	}
	clear(c.runs)
	c.runs = c.runs[:0]
}

// end is called when the server has ended a stream, or the client has given it up.
func (c *http2Conn) end(id uint32) {
	c.access.Lock()
	stream := c.streams[id]
	delete(c.streams, id)
	c.access.Unlock()
	if stream != nil && stream.download != nil {
		stream.download.end()
	}
}

// endAll is called when nothing more will be read.
func (c *http2Conn) endAll() {
	c.access.Lock()
	streams := c.streams
	c.streams = nil
	c.access.Unlock()
	for _, stream := range streams {
		if stream.download != nil {
			stream.download.end()
		}
	}
}

// claim makes a download of the request that the client has just written the
// HEADERS of, and stores it in slot if that is empty. The client has to hold its
// write lock: so the last request is the one. It does nothing if there is no
// way to wait for data without a buffer, or if the client has got data already.
//
// The client tells of the HEADERS also after a write has failed, when it has
// written nothing: the last request is another one then.
func (c *http2Conn) claim(slot *atomicDownload) {
	if c.readWaiter == nil || c.writeFailed {
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	stream := c.streams[c.lastRequest]
	if stream == nil || stream.passed {
		return
	}
	download := newHTTP2Download(c, c.lastRequest)
	if slot.CompareAndSwap(nil, download) {
		stream.download = download
	}
}

// Write is called by the client under its write lock.
func (c *http2Conn) Write(b []byte) (n int, err error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	defer func() { c.writeFailed = c.writeFailed || err != nil }()
	if c.out.between() && isWindowUpdates(b) {
		c.holdUpdates(b)
	} else {
		c.followRequests(b)
		n, err = c.Conn.Write(b)
		if err != nil {
			return n, err
		}
	}
	err = c.writeUpdates()
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *http2Conn) followRequests(b []byte) {
	for len(b) > 0 {
		var found bool
		b, found = c.out.next(b)
		if !found {
			return
		}
		id := c.out.stream()
		switch c.out.kind() {
		case frameHeaders:
			c.access.Lock()
			if id > c.lastRequest && c.streams != nil { // not the trailer of a request
				c.lastRequest = id
				c.streams[id] = &http2Stream{}
			}
			c.access.Unlock()
		case frameReset:
			c.end(id)
		}
	}
}

// isWindowUpdates tells that b is whole WINDOW_UPDATE frames and nothing else:
// the client sends them alone, one for the connection and one for a stream.
func isWindowUpdates(b []byte) bool {
	if len(b) == 0 || len(b)%windowUpdateSize != 0 {
		return false
	}
	for ; len(b) > 0; b = b[windowUpdateSize:] {
		if frameLength(b) != windowUpdateSize-frameHeaderSize || b[3] != frameWindowUpdate {
			return false
		}
	}
	return true
}

// holdUpdates adds the updates in b to those that are held back.
func (c *http2Conn) holdUpdates(b []byte) {
	c.access.Lock()
	defer c.access.Unlock()
	for ; len(b) > 0; b = b[windowUpdateSize:] {
		id, increment := frameStream(b), binary.BigEndian.Uint32(b[frameHeaderSize:])
		if id == 0 {
			c.heldConn += increment
			continue
		}
		stream := c.streams[id]
		if stream == nil { // the server has nothing to send there any more
			continue
		}
		stream.held += increment
		if stream.held >= c.windowStep {
			c.due = appendWindowUpdate(c.due, id, stream.held)
			stream.held = 0
		}
	}
}

// grant gives the server increment bytes more of the window of the connection,
// and of a stream unless id is 0. It reports whether there is something to
// write for that: writeUpdates has to follow then.
//
// The window of the connection is large, and an update of it goes with one of
// a stream. As long as nothing can be written it is one number: a server that
// does not read may still send for downloads that were given up.
func (c *http2Conn) grant(id uint32, increment uint32) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if id != 0 {
		c.due = appendWindowUpdate(c.due, id, increment)
	}
	c.heldConn += increment
	return len(c.due) > 0 || c.heldConn >= heldConnWindow
}

// sendUpdates writes what grant has left. An error of the connection is met by the client as well.
func (c *http2Conn) sendUpdates() {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	_ = c.writeUpdates()
}

// sendUpdatesLater is sendUpdates for the goroutine that reads the connection:
// another one writes, because that may have to wait for the server to read. One
// is enough, it sends what is due when its turn comes.
func (c *http2Conn) sendUpdatesLater() {
	if c.sending.Swap(true) {
		return
	}
	go func() {
		c.writeAccess.Lock()
		defer c.writeAccess.Unlock()
		c.sending.Store(false)
		_ = c.writeUpdates()
	}()
}

func (c *http2Conn) writeUpdates() error {
	if !c.out.between() {
		return nil // the client has begun a frame: with the rest of it
	}
	c.access.Lock()
	due := c.due
	c.due = nil
	if c.heldConn >= heldConnWindow || c.heldConn > 0 && len(due) > 0 {
		due = appendWindowUpdate(due, 0, c.heldConn)
		c.heldConn = 0
	}
	c.access.Unlock()
	if len(due) == 0 {
		return nil
	}
	_, err := c.Conn.Write(due)
	return err
}

func (c *http2Conn) Upstream() any {
	return c.Conn
}

func appendFrameHeader(b []byte, length int, kind byte, flags byte, id uint32) []byte {
	b = append(b, byte(length>>16), byte(length>>8), byte(length), kind, flags)
	return binary.BigEndian.AppendUint32(b, id)
}

func appendWindowUpdate(b []byte, id uint32, increment uint32) []byte {
	b = appendFrameHeader(b, windowUpdateSize-frameHeaderSize, frameWindowUpdate, 0, id)
	return binary.BigEndian.AppendUint32(b, increment)
}

func frameLength(header []byte) int {
	return int(header[0])<<16 | int(header[1])<<8 | int(header[2])
}

func frameStream(header []byte) uint32 {
	return binary.BigEndian.Uint32(header[5:]) & (1<<31 - 1)
}

// frameScanner finds the headers of the frames in a stream of them that comes in pieces.
type frameScanner struct {
	header [frameHeaderSize]byte
	length int // of header, as far as it has come
	left   int // of the payload, or whatever comes before the next header
}

// between tells that a frame has ended and the next one has not begun.
func (s *frameScanner) between() bool {
	return s.left == 0 && (s.length == 0 || s.length == frameHeaderSize)
}

// next goes on in b to the end of the next header and returns what is behind
// it, or finds none in b.
func (s *frameScanner) next(b []byte) (rest []byte, found bool) {
	skipped := min(s.left, len(b))
	s.left -= skipped
	b = b[skipped:]
	if len(b) == 0 {
		return nil, false
	}
	if s.length == frameHeaderSize {
		s.length = 0
	}
	n := copy(s.header[s.length:], b)
	s.length += n
	if s.length < frameHeaderSize {
		return nil, false
	}
	s.left = frameLength(s.header[:])
	return b[n:], true
}

func (s *frameScanner) kind() byte { return s.header[3] }

func (s *frameScanner) flags() byte { return s.header[4] }

func (s *frameScanner) stream() uint32 { return frameStream(s.header[:]) }

// endsStream tells that the server sends nothing on the stream behind this frame.
func (s *frameScanner) endsStream() bool {
	switch s.kind() {
	case frameReset:
		return true
	case frameData, frameHeaders:
		return s.flags()&flagEndStream != 0
	default:
		return false
	}
}
