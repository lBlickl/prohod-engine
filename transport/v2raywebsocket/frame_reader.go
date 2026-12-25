package v2raywebsocket

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/sagernet/sing/common/debug"
	"github.com/sagernet/ws"
	"github.com/sagernet/ws/wsutil"
)

// frameReader takes the frames that the other side sends apart (podkop-engine).
//
// It is given the bytes as they come, in pieces that may end anywhere, and never reads itself: so the
// connection can take all the frames that are at hand without waiting for one more. It holds what has
// come of a header and of a control frame, and nothing else.
type frameReader struct {
	state   ws.State // with ws.StateFragmented between the first and the last frame of a message
	control wsutil.FrameHandlerFunc

	header       [ws.MaxHeaderSize]byte
	headerLength int

	// The frame whose payload comes next.
	frame     ws.Header
	inPayload bool
	left      int64 // what has not come of the payload
	// What the message is counts for its fragments: they carry no type of their own.
	isData bool

	content       [ws.MaxControlFramePayloadSize]byte // of a control frame
	contentLength int
	// controlReady tells that a control frame is complete. Whoever reads calls answer before it goes on.
	controlReady bool
}

// want is how many bytes can come next that belong together: what is missing of a header, or of a
// payload. It is never 0.
func (r *frameReader) want() int64 {
	if r.inPayload {
		return r.left
	}
	return int64(r.headerSize() - r.headerLength)
}

// headerSize is the size of the header as far as it is known.
func (r *frameReader) headerSize() int {
	size := ws.MinHeaderSize
	if r.headerLength < size {
		return size
	}
	switch r.header[1] & 0x7f {
	case 126:
		size += 2
	case 127:
		size += 8
	}
	if r.header[1]&0x80 != 0 {
		size += 4
	}
	return size
}

// inData tells that the payload of a frame with data comes next.
func (r *frameReader) inData() bool {
	return r.inPayload && r.isData && !r.frame.OpCode.IsControl()
}

// take takes from the front of b until there is data, at most limit bytes of it, or a control frame is
// complete, or nothing is left. The data is a part of b, unmasked in place.
func (r *frameReader) take(b []byte, limit int) (data []byte, rest []byte, err error) {
	for len(b) > 0 && !r.controlReady {
		if !r.inPayload {
			n := copy(r.header[r.headerLength:r.headerSize()], b)
			r.headerLength += n
			b = b[n:]
			if r.headerLength == r.headerSize() { // the first two bytes tell that there is more of it
				err = r.headerDone()
				if err != nil {
					return nil, b, err
				}
			}
			continue
		}
		isData := r.inData()
		size := int(min(r.left, int64(len(b))))
		if isData {
			size = min(size, limit)
		}
		piece := b[:size]
		b = b[size:]
		if r.frame.Masked {
			ws.Cipher(piece, r.frame.Mask, int((r.frame.Length-r.left)&3))
		}
		if r.frame.OpCode.IsControl() {
			r.contentLength += copy(r.content[r.contentLength:], piece)
		}
		r.left -= int64(size)
		if r.left == 0 {
			r.payloadDone()
		}
		if isData {
			return piece, b, nil
		}
	}
	return nil, b, nil
}

func (r *frameReader) headerDone() error {
	r.headerLength = 0
	header := ws.Header{
		Fin:    r.header[0]&0x80 != 0,
		Rsv:    r.header[0] & 0x70 >> 4,
		OpCode: ws.OpCode(r.header[0] & 0x0f),
		Masked: r.header[1]&0x80 != 0,
		Length: int64(r.header[1] & 0x7f),
	}
	extension := r.header[ws.MinHeaderSize:]
	switch header.Length {
	case 126:
		header.Length = int64(binary.BigEndian.Uint16(extension))
		extension = extension[2:]
	case 127:
		if extension[0]&0x80 != 0 {
			return ws.ErrHeaderLengthMSB
		}
		header.Length = int64(binary.BigEndian.Uint64(extension))
		extension = extension[8:]
	}
	if header.Masked {
		copy(header.Mask[:], extension)
	}
	if debug.Enabled {
		err := ws.CheckHeader(header, r.state)
		if err != nil {
			return err
		}
	}
	if header.OpCode.IsControl() {
		if header.Length > ws.MaxControlFramePayloadSize {
			return ws.ErrProtocolControlPayloadOverflow
		}
		r.contentLength = 0
	} else if !r.state.Fragmented() {
		r.isData = header.OpCode&ws.OpBinary != 0
	}
	r.frame, r.left, r.inPayload = header, header.Length, true
	if r.left == 0 {
		r.payloadDone()
	}
	return nil
}

func (r *frameReader) payloadDone() {
	r.inPayload = false
	switch {
	case r.frame.OpCode.IsControl():
		r.controlReady = true
	case r.frame.Fin:
		r.state = r.state.Clear(ws.StateFragmented)
	default:
		r.state = r.state.Set(ws.StateFragmented)
	}
}

// answer hands the control frame that is complete to its handler.
func (r *frameReader) answer() error {
	r.controlReady = false
	return r.control(r.frame, bytes.NewReader(r.content[:r.contentLength]))
}

// ended tells what the end of the connection is: only between two messages it is one.
func (r *frameReader) ended(err error) error {
	if err == io.EOF && (r.inPayload || r.headerLength > 0 || r.state.Fragmented()) {
		return io.ErrUnexpectedEOF
	}
	return err
}
