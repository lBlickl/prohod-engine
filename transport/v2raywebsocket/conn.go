package v2raywebsocket

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

type WebsocketConn struct {
	net.Conn
	*Writer
	state      ws.State
	frames     frameReader
	remoteAddr net.Addr
	// readError was found behind data that had to be given out first. The connection is over with it.
	readError error

	readWaitOptions N.ReadWaitOptions
	// readWaiter is the one of the connection below, nil as long as that has none.
	readWaiter N.ReadWaiter
	// rest is what came behind a control frame that had to wait for the data before it.
	rest *buf.Buffer
}

func NewConn(conn net.Conn, remoteAddr net.Addr, state ws.State) *WebsocketConn {
	defaultControlHandler := wsutil.ControlFrameHandler(conn, state)
	controlHandler := func(header ws.Header, reader io.Reader) error {
		if header.Length > ws.MaxControlFramePayloadSize {
			return ws.ErrProtocolControlPayloadOverflow
		}
		return defaultControlHandler(header, reader)
	}
	return &WebsocketConn{
		Conn:       conn,
		state:      state,
		frames:     frameReader{state: state, control: controlHandler},
		remoteAddr: remoteAddr,
		Writer:     NewWriter(conn, state),
	}
}

func (c *WebsocketConn) Close() error {
	c.Conn.SetWriteDeadline(time.Now().Add(C.TCPTimeout))
	frame := ws.NewCloseFrame(ws.NewCloseFrameBody(
		ws.StatusNormalClosure, "",
	))
	if c.state == ws.StateClientSide {
		frame = ws.MaskFrameInPlace(frame)
	}
	c.Conn.Write(ws.MustCompileFrame(frame))
	c.Conn.Close()
	return nil
}

func (c *WebsocketConn) Read(b []byte) (n int, err error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		err = c.answer()
		if err != nil {
			return 0, err
		}
		var data []byte
		if c.rest != nil {
			data, err = c.takeRest(len(b))
			if len(data) > 0 {
				n = copy(b, data)
				c.releaseRest()
				return n, nil
			}
			c.releaseRest()
		} else {
			// Only what belongs to one frame: what follows it stays below, where it can be waited for.
			n, err = c.Conn.Read(b[:min(int64(len(b)), c.frames.want())])
			if n == 0 {
				if err != nil {
					return 0, c.frames.ended(err)
				}
				continue
			}
			data, _, err = c.frames.take(b[:n], n)
			if len(data) > 0 {
				return len(data), nil
			}
		}
		if err != nil {
			c.readError = err
		}
	}
}

// answer answers the control frame that has come, if one has. A close, or an error, ends the reading.
func (c *WebsocketConn) answer() error {
	if c.readError == nil && c.frames.controlReady {
		c.readError = wrapWsError(c.frames.answer())
	}
	if c.readError != nil && c.rest != nil {
		c.rest.Release()
		c.rest = nil
	}
	return c.readError
}

func (c *WebsocketConn) takeRest(limit int) (data []byte, err error) {
	data, rest, err := c.frames.take(c.rest.Bytes(), limit)
	c.rest.Advance(c.rest.Len() - len(rest))
	return
}

func (c *WebsocketConn) releaseRest() {
	if c.rest.IsEmpty() {
		c.rest.Release()
		c.rest = nil
	}
}

func (c *WebsocketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	if c.rest != nil { // was made for the options before
		c.rest = options.Copy(c.rest)
	}
	if c.readWaiter != nil {
		// Also for the size of the reads: TLS takes more from the socket when the copy loop does.
		c.readWaiter.InitializeReadWaiter(options)
	}
	return false
}

// WaitReadBuffer returns the data of all the frames that the connection below has at hand: a server
// sends frames of a few KiB, and each write to the client costs a walk through the network stack. It
// waits for the first one only, and without a buffer.
func (c *WebsocketConn) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	for {
		err = c.answer()
		if err != nil {
			return nil, err
		}
		if c.rest != nil {
			buffer, c.rest = c.rest, nil
		} else if c.findReadWaiter() {
			buffer, err = c.readWaiter.WaitReadBuffer()
			if err != nil {
				return nil, c.frames.ended(err)
			}
		} else {
			return c.waitReadBuffer()
		}
		err = c.unwrap(buffer)
		if err != nil {
			c.readError = err
		}
		if !buffer.IsEmpty() {
			return buffer, nil
		}
		buffer.Release()
	}
}

// findReadWaiter reports whether the connection below can wait for data without a buffer.
func (c *WebsocketConn) findReadWaiter() bool {
	if c.readWaiter != nil {
		return true
	}
	// Behind the answer to the upgrade there may be data in between, until it has been read.
	readWaiter, isReadWaiter := bufio.CreateReadWaiter(c.Conn)
	if !isReadWaiter || readWaiter.InitializeReadWaiter(c.readWaitOptions) {
		return false
	}
	c.readWaiter = readWaiter
	return true
}

// unwrap makes of the frames in buffer their data, in one piece. An error, or a control frame, waits
// for the data before it to be given out: the answer to it may have to wait.
func (c *WebsocketConn) unwrap(buffer *buf.Buffer) error {
	content := buffer.Bytes()
	rest := content
	var start, end int
	for len(rest) > 0 {
		var (
			data []byte
			err  error
		)
		data, rest, err = c.frames.take(rest, len(rest))
		if err == nil && c.frames.controlReady && end == start {
			err = wrapWsError(c.frames.answer())
		}
		if err != nil {
			buffer.Advance(start)
			buffer.Truncate(end - start)
			return err
		}
		if len(data) > 0 {
			if end == start { // the first data stays where it is
				start = len(content) - len(rest) - len(data)
				end = start
			}
			end += copy(content[end:], data)
		}
		if c.frames.controlReady {
			if len(rest) > 0 {
				c.rest = c.readWaitOptions.NewBufferSize(len(rest))
				c.rest.Write(rest)
				c.readWaitOptions.PostReturn(c.rest)
			}
			break
		}
	}
	buffer.Advance(start)
	buffer.Truncate(end - start)
	return nil
}

// waitReadBuffer is WaitReadBuffer over a connection without a read waiter. It waits for the header of
// a frame without a buffer: a quiet connection would hold the 64 KiB of the copy loop.
func (c *WebsocketConn) waitReadBuffer() (buffer *buf.Buffer, err error) {
	var small [ws.MaxControlFramePayloadSize]byte
	for !c.frames.inData() {
		err = c.answer()
		if err != nil {
			return nil, err
		}
		var n int
		n, err = c.Conn.Read(small[:min(int64(len(small)), c.frames.want())])
		if n == 0 {
			if err != nil {
				return nil, c.frames.ended(err)
			}
			continue
		}
		_, _, err = c.frames.take(small[:n], n)
		if err != nil {
			c.readError = err
		}
	}
	buffer = c.readWaitOptions.NewBuffer()
	n, err := c.Read(buffer.FreeBytes())
	if err != nil {
		buffer.Release()
		return nil, err
	}
	buffer.Truncate(n)
	c.readWaitOptions.PostReturn(buffer)
	return buffer, nil
}

func (c *WebsocketConn) Write(p []byte) (n int, err error) {
	return bufio.WriteBuffer(c, buf.As(p))
}

func (c *WebsocketConn) RemoteAddr() net.Addr {
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

func (c *WebsocketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *WebsocketConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *WebsocketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *WebsocketConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *WebsocketConn) Upstream() any {
	return c.Conn
}

type EarlyWebsocketConn struct {
	*Client
	rawConn net.Conn
	conn    atomic.Pointer[WebsocketConn]
	access  sync.Mutex
	create  chan struct{}
	err     error

	readWaitOptions N.ReadWaitOptions
}

func (c *EarlyWebsocketConn) Read(b []byte) (n int, err error) {
	conn, err := c.waitConn()
	if err != nil {
		return
	}
	return wrapWsError0(conn.Read(b))
}

func (c *EarlyWebsocketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	return false
}

func (c *EarlyWebsocketConn) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	conn, err := c.waitConn()
	if err != nil {
		return
	}
	if conn.readWaitOptions != c.readWaitOptions {
		conn.InitializeReadWaiter(c.readWaitOptions)
	}
	return wrapWsError0(conn.WaitReadBuffer())
}

// waitConn waits for the upgrade, which the first write makes.
func (c *EarlyWebsocketConn) waitConn() (*WebsocketConn, error) {
	conn := c.conn.Load()
	if conn == nil {
		<-c.create
		if c.err != nil {
			return nil, c.err
		}
		conn = c.conn.Load()
	}
	return conn, nil
}

func (c *EarlyWebsocketConn) writeRequest(content []byte) error {
	var (
		earlyData []byte
		lateData  []byte
	)
	if len(content) > int(c.maxEarlyData) {
		earlyData = content[:c.maxEarlyData]
		lateData = content[c.maxEarlyData:]
	} else {
		earlyData = content
	}
	requestURL := c.requestURL
	headers := c.headers
	if len(earlyData) > 0 {
		earlyDataString := base64.RawURLEncoding.EncodeToString(earlyData)
		if c.earlyDataHeaderName == "" {
			requestURL.Path += earlyDataString
		} else {
			headers = headers.Clone()
			headers.Set(c.earlyDataHeaderName, earlyDataString)
		}
	}
	conn, err := c.upgrade(context.Background(), c.rawConn, &requestURL, headers)
	if err != nil {
		return err
	}
	if len(lateData) > 0 {
		_, err = conn.Write(lateData)
		if err != nil {
			conn.Close()
			return err
		}
	}
	c.conn.Store(conn)
	return nil
}

func (c *EarlyWebsocketConn) Write(b []byte) (n int, err error) {
	conn := c.conn.Load()
	if conn != nil {
		return wrapWsError0(conn.Write(b))
	}
	c.access.Lock()
	defer c.access.Unlock()
	conn = c.conn.Load()
	if c.err != nil {
		return 0, c.err
	}
	if conn != nil {
		return wrapWsError0(conn.Write(b))
	}
	err = c.writeRequest(b)
	c.err = err
	close(c.create)
	if err != nil {
		return
	}
	return len(b), nil
}

func (c *EarlyWebsocketConn) WriteBuffer(buffer *buf.Buffer) error {
	conn := c.conn.Load()
	if conn != nil {
		return wrapWsError(conn.WriteBuffer(buffer))
	}
	c.access.Lock()
	defer c.access.Unlock()
	if c.err != nil {
		buffer.Release()
		return c.err
	}
	conn = c.conn.Load()
	if conn != nil {
		return wrapWsError(conn.WriteBuffer(buffer))
	}
	err := c.writeRequest(buffer.Bytes())
	buffer.Release()
	c.err = err
	close(c.create)
	return err
}

func (c *EarlyWebsocketConn) Close() error {
	conn := c.conn.Load()
	if conn != nil {
		return conn.Close()
	}
	c.rawConn.Close()
	c.access.Lock()
	defer c.access.Unlock()
	if c.conn.Load() != nil || c.err != nil {
		return nil
	}
	c.err = net.ErrClosed
	close(c.create)
	return nil
}

func (c *EarlyWebsocketConn) LocalAddr() net.Addr {
	return c.rawConn.LocalAddr()
}

func (c *EarlyWebsocketConn) RemoteAddr() net.Addr {
	return c.rawConn.RemoteAddr()
}

func (c *EarlyWebsocketConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *EarlyWebsocketConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *EarlyWebsocketConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *EarlyWebsocketConn) NeedAdditionalReadDeadline() bool {
	return true
}

func (c *EarlyWebsocketConn) Upstream() any {
	return common.PtrOrNil(c.conn.Load())
}

func (c *EarlyWebsocketConn) FrontHeadroom() int {
	if c.conn.Load() != nil {
		return 0
	}
	return ws.MaxHeaderSize + N.CalculateFrontHeadroom(c.rawConn)
}

func (c *EarlyWebsocketConn) RearHeadroom() int {
	if c.conn.Load() != nil {
		return 0
	}
	return N.CalculateRearHeadroom(c.rawConn)
}

func wrapWsError(err error) error {
	if err == nil {
		return nil
	}
	if closedErr, ok := errors.AsType[wsutil.ClosedError](err); ok {
		if closedErr.Code == ws.StatusNormalClosure || closedErr.Code == ws.StatusNoStatusRcvd {
			err = io.EOF
		}
	}
	return err
}

func wrapWsError0[T any](value T, err error) (T, error) {
	if err == nil {
		return value, nil
	}
	return value, wrapWsError(err)
}

var (
	_ N.ExtendedWriter = (*WebsocketConn)(nil)
	_ N.FrontHeadroom  = (*WebsocketConn)(nil)
	_ N.ReadWaiter     = (*WebsocketConn)(nil)
	_ N.ExtendedWriter = (*EarlyWebsocketConn)(nil)
	_ N.FrontHeadroom  = (*EarlyWebsocketConn)(nil)
	_ N.RearHeadroom   = (*EarlyWebsocketConn)(nil)
	_ N.ReadWaiter     = (*EarlyWebsocketConn)(nil)
)
