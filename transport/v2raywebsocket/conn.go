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
	"github.com/sagernet/sing/common/debug"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

type WebsocketConn struct {
	net.Conn
	*Writer
	state          ws.State
	reader         *wsutil.Reader
	controlHandler wsutil.FrameHandlerFunc
	remoteAddr     net.Addr
	// inFrame tells that the next read is payload. It is false when a header comes next.
	inFrame         bool
	readWaitOptions N.ReadWaitOptions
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
		Conn:  conn,
		state: state,
		reader: &wsutil.Reader{
			Source:          conn,
			State:           state,
			SkipHeaderCheck: !debug.Enabled,
			OnIntermediate:  controlHandler,
		},
		controlHandler: controlHandler,
		remoteAddr:     remoteAddr,
		Writer:         NewWriter(conn, state),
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
	for {
		n, err = c.reader.Read(b)
		if err == io.EOF || err == wsutil.ErrNoFrameAdvance {
			c.inFrame = false
		}
		if n > 0 {
			err = nil
			return
		}
		if !E.IsMulti(err, io.EOF, wsutil.ErrNoFrameAdvance) {
			err = wrapWsError(err)
			return
		}
		err = c.nextData()
		if err != nil {
			return
		}
	}
}

// nextData reads up to the payload of the next frame with data.
func (c *WebsocketConn) nextData() error {
	for {
		header, err := wrapWsError0(c.reader.NextFrame())
		if err != nil {
			return err
		}
		if header.OpCode.IsControl() {
			err = wrapWsError(c.controlHandler(header, c.reader))
			if err != nil {
				return err
			}
			continue
		}
		if header.OpCode&ws.OpBinary == 0 {
			err = wrapWsError(c.reader.Discard())
			if err != nil {
				return err
			}
			continue
		}
		c.inFrame = true
		return nil
	}
}

func (c *WebsocketConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	return false
}

// WaitReadBuffer waits for the header of a frame without a buffer: a quiet connection would hold
// the 64 KiB of the copy loop.
func (c *WebsocketConn) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	if !c.inFrame {
		err = c.nextData()
		if err != nil {
			return
		}
	}
	buffer = c.readWaitOptions.NewBuffer()
	for buffer.IsEmpty() {
		var n int
		n, err = c.Read(buffer.FreeBytes())
		if err != nil {
			buffer.Release()
			return nil, err
		}
		buffer.Truncate(n)
	}
	c.readWaitOptions.PostReturn(buffer)
	return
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
	conn.InitializeReadWaiter(c.readWaitOptions)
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
