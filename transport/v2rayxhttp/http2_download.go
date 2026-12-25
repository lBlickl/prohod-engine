package v2rayxhttp

import (
	"compress/gzip"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// http2Download is the data of an answer, taken out of an HTTP/2 connection
// (http2Conn) for the session it belongs to.
//
// The goroutine that reads the connection puts it into a queue, for the one that
// copies the session. Or it writes it to the client's socket itself, while the
// copy sleeps in relayTo: then no goroutine has to be woken for the data of a
// read. It never waits for the socket. When that does not take everything, the
// copy wakes up, writes what is left, and hands over again when nothing is. So
// a client that reads slowly stops its own stream only: the queue has what the
// window of the stream allows, and the server is told of what has been read.
type http2Download struct {
	conn *http2Conn
	id   uint32

	access sync.Mutex
	wake   sync.Cond // for the one goroutine that reads or relays
	queue  []*buf.Buffer
	used   uint32 // of the window
	held   uint32 // the part of used that has been read and the server has not been told of
	total  int64  // what has been read
	over   bool   // nothing more comes, and the HTTP/2 client knows why
	closed bool
	sink   *socketSink // of the relayTo that sleeps
}

type atomicDownload = atomic.Pointer[http2Download]

// noDownload is in the place of the download when the answer has come without one.
var noDownload = new(http2Download)

func newHTTP2Download(conn *http2Conn, id uint32) *http2Download {
	d := &http2Download{conn: conn, id: id}
	d.wake.L = &d.access
	return d
}

// expect is told of the size of each frame, and reports whether the window has room for it.
func (d *http2Download) expect(length int) bool {
	d.access.Lock()
	defer d.access.Unlock()
	d.used += uint32(length)
	return d.used <= d.conn.window
}

// skip counts padding, which nobody reads.
func (d *http2Download) skip(length int) {
	d.access.Lock()
	due := d.haveRead(length)
	d.access.Unlock()
	d.sendUpdates(due)
}

// push is given the data in its order. It never waits.
func (d *http2Download) push(data *buf.Buffer) {
	d.access.Lock()
	var due bool
	if d.sink != nil {
		// An error counts as nothing written: the copy meets it again.
		n, _ := d.sink.write(data.Bytes(), false)
		if n > 0 {
			d.sink.moved(n)
			d.total += int64(n)
			due = d.haveRead(n)
			data.Advance(n)
		}
		if !data.IsEmpty() {
			d.sink = nil
		}
	}
	switch {
	case data.IsEmpty():
		data.Release()
	case d.closed:
		due = d.haveRead(data.Len()) || due
		data.Release()
	default:
		d.append(data)
		d.wake.Signal()
	}
	d.access.Unlock()
	d.sendUpdates(due)
}

// append puts data into the last buffer if there is room: many small frames
// would hold a large buffer each.
func (d *http2Download) append(data *buf.Buffer) {
	if len(d.queue) > 0 {
		last := d.queue[len(d.queue)-1]
		if last.FreeLen() >= data.Len() {
			last.Write(data.Bytes())
			data.Release()
			return
		}
	}
	d.queue = append(d.queue, data)
}

// haveRead counts what has left the window, and reports whether the server has to be told.
func (d *http2Download) haveRead(n int) bool {
	d.held += uint32(n)
	id := d.id
	if d.over || d.closed {
		id = 0 // only the connection goes on
	} else if d.held < d.conn.windowStep {
		return false
	}
	held := d.held
	d.used -= held
	d.held = 0
	return d.conn.grant(id, held)
}

func (d *http2Download) sendUpdates(due bool) {
	if due {
		d.conn.sendUpdatesLater()
	}
}

// end is called when nothing more comes: the HTTP/2 client knows how it ended.
func (d *http2Download) end() {
	d.access.Lock()
	d.over = true
	d.wake.Signal()
	d.access.Unlock()
}

// close gives up what has not been read.
func (d *http2Download) close() {
	d.access.Lock()
	var due bool
	if !d.closed {
		d.closed = true
		d.sink = nil
		size := 0
		for _, data := range d.queue {
			size += data.Len()
			data.Release()
		}
		d.queue = nil
		due = d.haveRead(size)
		d.wake.Signal()
	}
	d.access.Unlock()
	d.sendUpdates(due)
}

// wait waits for data with the lock. Without any left it returns false.
func (d *http2Download) wait() bool {
	for len(d.queue) == 0 && !d.over && !d.closed {
		d.wake.Wait()
	}
	return len(d.queue) > 0
}

// take moves data from the queue to b.
func (d *http2Download) take(b []byte) (n int) {
	for n < len(b) && len(d.queue) > 0 {
		first := d.queue[0]
		size := copy(b[n:], first.Bytes())
		first.Advance(size)
		n += size
		if first.IsEmpty() {
			first.Release()
			d.queue[0] = nil
			d.queue = d.queue[1:]
		}
	}
	d.total += int64(n)
	return n
}

// read waits for data also when b is empty.
func (d *http2Download) read(b []byte) (n int, hasData bool) {
	d.access.Lock()
	if !d.wait() {
		d.access.Unlock()
		return 0, false
	}
	n = d.take(b)
	due := d.haveRead(n)
	d.access.Unlock()
	if due {
		d.conn.sendUpdates()
	}
	return n, true
}

// size is how much has been read.
func (d *http2Download) size() int64 {
	d.access.Lock()
	defer d.access.Unlock()
	return d.total
}

// waitReadBuffer waits for data without a buffer. It returns nil when none is left.
func (d *http2Download) waitReadBuffer(options N.ReadWaitOptions) *buf.Buffer {
	d.access.Lock()
	if !d.wait() {
		d.access.Unlock()
		return nil
	}
	var buffer *buf.Buffer
	if len(d.queue) == 1 && options.FrontHeadroom == 0 && options.RearHeadroom == 0 && options.MTU == 0 {
		buffer = d.queue[0]
		d.queue[0] = nil
		d.queue = d.queue[:0]
		d.total += int64(buffer.Len())
	} else {
		buffer = options.NewBuffer()
		buffer.Truncate(d.take(buffer.FreeBytes()))
		options.PostReturn(buffer)
	}
	due := d.haveRead(buffer.Len())
	d.access.Unlock()
	if due {
		d.conn.sendUpdates()
	}
	return buffer
}

// socketSink is the socket that relayTo writes to.
type socketSink struct {
	socket syscall.RawConn
	moved  func(n int)
}

// relayTo writes the data to a socket until none is left, and returns nil then,
// or an error of the socket. moved is called for all data written, also by the
// goroutine that reads the connection: it must not wait.
func (d *http2Download) relayTo(sink *socketSink) error {
	d.access.Lock()
	defer d.access.Unlock()
	for {
		if len(d.queue) == 0 {
			if d.over || d.closed {
				return nil
			}
			d.sink = sink
			d.wake.Wait()
			d.sink = nil
			continue
		}
		data := d.queue[0]
		d.queue[0] = nil
		d.queue = d.queue[1:]
		size := data.Len()
		d.total += int64(size)
		due := d.haveRead(size)
		d.access.Unlock()
		if due {
			d.conn.sendUpdates()
		}
		n, err := sink.write(data.Bytes(), true)
		data.Release()
		if n > 0 {
			sink.moved(n)
		}
		d.access.Lock()
		if err != nil {
			return err
		}
	}
}

// downloadBody is the body of an answer whose data goes through a http2Download.
type downloadBody struct {
	download *http2Download
	response *http.Response
	// body is that of the HTTP/2 client: it has no data, only the end.
	body io.ReadCloser
	// unpacked is set for an answer that the server has packed.
	unpacked *gzip.Reader
}

func newDownloadBody(download *http2Download, response *http.Response) *downloadBody {
	return &downloadBody{download: download, response: response, body: response.Body}
}

func (b *downloadBody) Read(p []byte) (n int, err error) {
	if !b.response.Uncompressed {
		return b.read(p)
	}
	if b.unpacked == nil {
		b.unpacked, err = gzip.NewReader(packedBody{b})
		if err != nil {
			return 0, err
		}
	}
	return b.unpacked.Read(p)
}

type packedBody struct{ *downloadBody }

func (b packedBody) Read(p []byte) (int, error) { return b.read(p) }

// read reads the data as it came. A read of nothing waits for data.
func (b *downloadBody) read(p []byte) (int, error) {
	n, hasData := b.download.read(p)
	if hasData {
		return n, nil
	}
	return 0, b.end()
}

// end is what the HTTP/2 client says about the end of the answer. It misses the
// data that was taken out if the server has said how much there is.
func (b *downloadBody) end() error {
	_, err := b.body.Read(make([]byte, 1))
	if err == io.ErrUnexpectedEOF && b.download.size() == b.response.ContentLength {
		return io.EOF
	}
	return err
}

func (b *downloadBody) Close() error {
	b.download.close()
	return b.body.Close()
}
