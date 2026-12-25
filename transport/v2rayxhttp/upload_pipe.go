package v2rayxhttp

import (
	"io"
	"sync"
)

// uploadPipe carries the upload of a session to the client of HTTP that reads
// it as the body of a request (podkop-engine). It behaves as io.Pipe does: a
// Write returns when all of its data has been read, and nothing is copied in
// between. But io.Pipe wakes the writer for every read, and the copy loop
// writes up to 64 KiB of which the HTTP/2 client reads 16 KiB at a time: four
// changes of the goroutine where one will do.
type uploadPipe struct {
	writeAccess sync.Mutex // one Write at a time

	access   sync.Mutex
	readable sync.Cond
	written  sync.Cond
	data     []byte // what the Write under way has left
	readErr  error  // for the reader, once the writer has closed
	writeErr error  // for the writer, once the reader has closed
}

func newUploadPipe() *uploadPipe {
	p := &uploadPipe{}
	p.readable.L = &p.access
	p.written.L = &p.access
	return p
}

func (p *uploadPipe) Read(b []byte) (int, error) {
	p.access.Lock()
	defer p.access.Unlock()
	for {
		switch {
		case p.writeErr != nil:
			return 0, io.ErrClosedPipe
		case p.readErr != nil:
			return 0, p.readErr
		case len(p.data) > 0:
			n := copy(b, p.data)
			p.data = p.data[n:]
			if len(p.data) == 0 {
				p.written.Signal()
			}
			return n, nil
		}
		p.readable.Wait()
	}
}

func (p *uploadPipe) Write(b []byte) (int, error) {
	p.writeAccess.Lock()
	defer p.writeAccess.Unlock()
	p.access.Lock()
	defer p.access.Unlock()
	p.data = b
	if len(b) > 0 {
		p.readable.Signal()
	}
	for len(p.data) > 0 && p.readErr == nil && p.writeErr == nil {
		p.written.Wait()
	}
	n := len(b) - len(p.data)
	p.data = nil
	switch {
	case p.writeErr != nil:
		return n, p.writeErr
	case p.readErr != nil:
		return n, io.ErrClosedPipe
	}
	return n, nil
}

// Close ends the reading: the client of HTTP calls it when it is done with the request.
func (p *uploadPipe) Close() error {
	p.closeRead(io.ErrClosedPipe)
	return nil
}

// closeRead ends the reading: writes return err from now on, the one under way too.
func (p *uploadPipe) closeRead(err error) {
	p.access.Lock()
	if p.writeErr == nil {
		p.writeErr = err
	}
	p.access.Unlock()
	p.wake()
}

// closeWrite ends the upload: the reader gets io.EOF.
func (p *uploadPipe) closeWrite() {
	p.access.Lock()
	if p.readErr == nil {
		p.readErr = io.EOF
	}
	p.access.Unlock()
	p.wake()
}

func (p *uploadPipe) wake() {
	p.readable.Broadcast()
	p.written.Broadcast()
}
