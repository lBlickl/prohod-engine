package route

import (
	"io"
	"net"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// streamPuller is a stream of a multiplexed connection that can take its data from a socket itself: the
// goroutine that sends the packets of the connection reads the socket (quic-go, stream_pull.go).
type streamPuller interface {
	CanRelayFrom() bool
	RelayFrom(source syscall.RawConn, moved func(n int)) error
}

// relayUpload moves the data of source to destination if that is a streamPuller. If it reports false,
// the usual copy has to go on with what is left, which may be everything.
func relayUpload(destination net.Conn, source net.Conn) (bool, error) {
	writer, writeCounters := N.UnwrapCountWriter(destination, nil)
	puller, isPuller := writer.(streamPuller)
	if !isPuller || !puller.CanRelayFrom() || N.NeedHandshakeForWrite(writer) {
		return false, nil
	}
	reader, readCounters := N.UnwrapCountReader(source, nil)
	if _, isCached := reader.(N.CachedReader); isCached {
		// What a sniffer has read goes first.
		var err error
		reader, readCounters, err = writeCached(writer, reader, readCounters, writeCounters)
		if err != nil {
			return true, err
		}
	}
	if N.NeedHandshakeForRead(reader) || !N.SyscallAvailableForRead(reader) {
		return false, nil
	}
	handler, socket := N.SyscallConnForRead(reader)
	if handler != nil || socket == nil {
		return false, nil
	}
	err := puller.RelayFrom(socket, func(n int) { countMoved(n, readCounters, writeCounters) })
	if err == io.EOF {
		return true, nil
	} else if err != nil {
		return true, E.Cause(err, "relay")
	}
	return false, nil
}

func writeCached(writer io.Writer, reader io.Reader, readCounters []N.CountFunc, writeCounters []N.CountFunc) (io.Reader, []N.CountFunc, error) {
	for {
		cachedReader, isCached := reader.(N.CachedReader)
		if !isCached {
			return reader, readCounters, nil
		}
		buffer := cachedReader.ReadCached()
		if buffer == nil {
			return reader, readCounters, nil
		}
		n := buffer.Len()
		_, err := writer.Write(buffer.Bytes())
		buffer.Release()
		if err != nil {
			return nil, nil, err
		}
		countMoved(n, readCounters, writeCounters)
		reader, readCounters = N.UnwrapCountReader(reader, readCounters)
	}
}
