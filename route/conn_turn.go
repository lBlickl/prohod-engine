package route

import (
	"io"
	"net"

	"github.com/sagernet/sing-box/common/copyturn"
	N "github.com/sagernet/sing/common/network"
)

// endsTurns returns what a copy from source to destination has to write to: where Go has one slot for
// goroutines, the copy ends its turn behind each buffer. See copyturn.
func endsTurns(destination net.Conn, source net.Conn) io.Writer {
	if !copyturn.Needed() {
		return destination
	}
	return &turnWriter{destination, source}
}

// turnWriter is a counter for the copy loop, which leaves it out and calls its function for each
// buffer that it has written.
type turnWriter struct {
	net.Conn
	source net.Conn
}

func (w *turnWriter) UnwrapWriter() (io.Writer, []N.CountFunc) {
	spliced := false
	return w.Conn, []N.CountFunc{func(int64) {
		spliced = spliced || w.spliced()
		if !spliced {
			copyturn.End()
		}
	}}
}

// spliced reports whether the kernel moves the data from socket to socket, which it may begin to do in
// the middle of a connection (Vision). That is so little work for each piece that the copy waits for
// the next one by itself.
func (w *turnWriter) spliced() bool {
	reader, _ := N.UnwrapCountReader(w.source, nil)
	writer, _ := N.UnwrapCountWriter(w.Conn, nil)
	return N.SyscallAvailableForRead(reader) && N.SyscallAvailableForWrite(writer)
}
