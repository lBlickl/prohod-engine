//go:build go1.25 && badlinkname

package badtls

import (
	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/tls"
)

var _ N.ReadWaiter = (*ReadWaitConn)(nil)

type ReadWaitConn struct {
	tls.Conn
	rawConn         *RawConn
	readWaitOptions N.ReadWaitOptions
	readHold        bool
	readError       error // found by drain behind the data that it returned
}

func NewReadWaitConn(conn tls.Conn) (tls.Conn, error) {
	if _, isReadWaitConn := conn.(N.ReadWaiter); isReadWaitConn {
		return conn, nil
	}
	rawConn, err := NewRawConn(conn)
	if err != nil {
		return nil, err
	}
	return &ReadWaitConn{
		Conn:    conn,
		rawConn: rawConn,
	}, nil
}

func (c *ReadWaitConn) InitializeReadWaiter(options N.ReadWaitOptions) (needCopy bool) {
	c.readWaitOptions = options
	if options.IncreaseBuffer {
		// The copy loop has moved 512 kB and takes 64 KiB at once from now on.
		c.rawConn.SetReadAhead(true)
	}
	return false
}

// SetReadHold makes a call take one record at most and leave what is behind it alone (hold), or
// all complete records that are there, as far as they fit (the default). See vless.ReadHolder.
func (c *ReadWaitConn) SetReadHold(hold bool) {
	c.readHold = hold
}

func (c *ReadWaitConn) WaitReadBuffer() (buffer *buf.Buffer, err error) {
	//err = c.HandshakeContext(context.Background())
	//if err != nil {
	//	return
	//}
	c.rawConn.In.Lock()
	defer c.rawConn.In.Unlock()
	if err = c.readError; err != nil {
		c.readError = nil
		return
	}
	for c.rawConn.Input.Len() == 0 {
		err = c.rawConn.ReadRecord()
		if err != nil {
			return
		}
		for c.rawConn.Hand.Len() > 0 {
			err = c.rawConn.HandlePostHandshakeMessage()
			if err != nil {
				return
			}
		}
	}
	buffer = c.readWaitOptions.NewBuffer()
	n, err := c.rawConn.Input.Read(buffer.FreeBytes())
	if err != nil {
		buffer.Release()
		return
	}
	buffer.Truncate(n)
	if c.readHold {
		c.readWaitOptions.PostReturn(buffer)
		return
	}
	c.drain(buffer)
	c.readWaitOptions.PostReturn(buffer)
	return
}

const (
	recordTypeAlert           = 21
	recordTypeApplicationData = 23
	handshakeHeaderLen        = 4
)

// drain adds to buffer the application data of the complete records that are already in the raw
// input, so that the copy loop writes them on in one piece: a server sends records of 8 or 16 KiB,
// and each write to the client costs a walk through the network stack.
//
// It has data in hand, so nothing in it may wait for the socket. What a record of TLS 1.3 brings
// is known only when it is decrypted: one of any length may be empty but for its padding, or be an
// alert to ignore, and ReadRecord goes on to the next one then. ReadBufferedRecord does not. Only
// our copy of uTLS has it: with crypto/tls, whose raw input holds hardly more than two full
// records, a call takes one.
//
// Whatever ends the connection stays in it and ends the next call, behind the data.
func (c *ReadWaitConn) drain(buffer *buf.Buffer) {
	for buffer.FreeLen() > 0 && c.rawConn.Input.Len() == 0 && c.rawConn.RawInput.Len() > 0 {
		switch c.rawConn.RawInput.Bytes()[0] {
		case recordTypeApplicationData, recordTypeAlert:
		default:
			return // a new handshake of TLS 1.2 reads the socket
		}
		handled, err := c.rawConn.ReadBufferedRecord()
		if !handled || err != nil {
			return
		}
		// A session ticket or a key update. Half of a message stays until its other half is here.
		for c.handshakeMessageComplete() {
			c.readError = c.rawConn.HandlePostHandshakeMessage()
			if c.readError != nil {
				return
			}
		}
		n, _ := c.rawConn.Input.Read(buffer.FreeBytes())
		buffer.Truncate(buffer.Len() + n)
	}
}

func (c *ReadWaitConn) handshakeMessageComplete() bool {
	hand := c.rawConn.Hand.Bytes()
	if len(hand) < handshakeHeaderLen {
		return false
	}
	length := int(hand[1])<<16 | int(hand[2])<<8 | int(hand[3])
	return len(hand) >= handshakeHeaderLen+length
}

func (c *ReadWaitConn) Upstream() any {
	return c.Conn
}

func (c *ReadWaitConn) ReaderReplaceable() bool {
	return true
}

func (c *ReadWaitConn) WriterReplaceable() bool {
	return true
}
