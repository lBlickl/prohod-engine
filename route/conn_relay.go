package route

import (
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/sagernet/sing-box/common/readwait"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// Copying a connection without a goroutine in between (podkop-engine).
//
// A connection over QUIC is a stream: the goroutine that receives the packets of all streams gives the
// data to the goroutine that copies the stream, which writes it to the client. A quic-go stream can
// save this hand-over (its IOMode one): the goroutine that receives a packet writes the data to the
// client's socket itself, and the copy sleeps for as long as the socket takes everything. A download of
// XHTTP over HTTP/2 does the same with the goroutine that reads the connection.

// streamPusher is a stream of a multiplexed connection that can write its data to a socket itself
// (quic-go, stream_push.go; transport/v2rayxhttp, http2_download.go).
type streamPusher interface {
	CanRelay() bool
	// RelayTo returns nil when the usual copy has to go on, for the end of the stream or an error of
	// it, and an error of the socket. It calls moved for all data written, and moved must not wait.
	RelayTo(socket syscall.RawConn, moved func(n int)) error
}

// copyConnection copies source to destination until source ends. moved reports, for a download only,
// whether that brought any data.
func copyConnection(destination net.Conn, source net.Conn) (moved bool, err error) {
	if done, err := relayDownload(destination, source, &moved); done {
		return moved, err
	}
	if done, err := relayUpload(destination, source); done {
		return true, err
	}
	n, err := bufio.CopyWithIncreateBuffer(endsTurns(destination, source), source, bufio.DefaultIncreaseBufferAfter, bufio.DefaultBatchSize)
	return moved || n > 0, err
}

// relayDownload moves the data of source to destination if source is a streamPusher and destination a
// socket. If it reports false, the usual copy has to go on with what is left, which may be everything.
func relayDownload(destination net.Conn, source net.Conn, moved *bool) (done bool, err error) {
	// The stream may be below connections that cannot be left out yet.
	if stream, isStream := common.Cast[streamPusher](source); !isStream || !stream.CanRelay() {
		return false, nil
	}
	// The first data goes the usual way, and the answers of the protocols on both sides go with it: the
	// response of the server before it, the one of the inbound to the client. The connections that
	// waited for them can be left out from then on.
	reader, readCounters := N.UnwrapCountReader(source, nil)
	readWaiter, isReadWaiter := bufio.CreateReadWaiter(reader)
	if !isReadWaiter || readWaiter.InitializeReadWaiter(N.ReadWaitOptions{}) {
		return false, nil
	}
	buffer, err := readWaiter.WaitReadBuffer()
	if errors.Is(err, io.EOF) {
		return true, nil
	} else if err != nil {
		return true, err
	}
	*moved = true
	writer, writeCounters := N.UnwrapCountWriter(destination, nil)
	n, err := writer.Write(buffer.Bytes())
	buffer.Release()
	countMoved(n, readCounters, writeCounters)
	if err != nil {
		return true, err
	}

	stream, readCounters := unwrapPusher(source)
	if stream == nil {
		return false, nil
	}
	writer, writeCounters = N.UnwrapCountWriter(destination, nil)
	if N.NeedHandshakeForWrite(writer) || !N.SyscallAvailableForWrite(writer) {
		return false, nil
	}
	handler, socket := N.SyscallConnForWrite(writer)
	if handler != nil || socket == nil { // what is written there is not what the client gets
		return false, nil
	}
	err = stream.RelayTo(socket, func(n int) { countMoved(n, readCounters, writeCounters) })
	return err != nil, err
}

// unwrapPusher returns the streamPusher that source is after everything that can be left out, and the
// counters on the way, or nil. N.UnwrapCountReader ends at the first connection that can wait for data
// without a buffer: that is for those who read.
func unwrapPusher(reader io.Reader) (stream streamPusher, counters []N.CountFunc) {
	for {
		reader, counters = N.UnwrapCountReader(reader, counters)
		if pusher, isPusher := reader.(streamPusher); isPusher {
			return pusher, counters
		}
		if waiter, isWaiter := reader.(*readwait.QUICStreamConn); isWaiter {
			reader = waiter.Conn
			continue
		}
		if replaceable, isReplaceable := reader.(N.ReaderWithUpstream); !isReplaceable || !replaceable.ReaderReplaceable() {
			return nil, nil
		}
		next, hasUpstream := reader.(common.WithUpstream)
		if !hasUpstream {
			return nil, nil
		}
		if reader, hasUpstream = next.Upstream().(io.Reader); !hasUpstream {
			return nil, nil
		}
	}
}

func countMoved(n int, counters ...[]N.CountFunc) {
	if n <= 0 {
		return
	}
	for _, list := range counters {
		for _, counter := range list {
			counter(int64(n))
		}
	}
}
