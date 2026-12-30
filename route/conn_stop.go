package route

import (
	"io"
	"net"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/copyturn"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// An upload that the peer stopped (podkop-engine).
//
// A server may answer before it has the whole request, with an HTTP 413 for instance, and take no more
// of it. Where a connection is a stream of QUIC, the peer then stops the upload (STOP_SENDING), often in
// the same packets that bring the answer and its end. Every error of one direction closes both, so the
// client lost the answer whenever the upload met the stop before the answer was written.
//
// Such an upload has lost its reader, no more: the download goes on until its own end. Then both sides are
// closed as after any error, only later: discardUpload stands between. It reads what the client still
// sends and drops it. A client may read only after it has sent everything, and a socket that is closed with
// unread data in it, or gets some later, answers with a reset, which takes with it what the client has not
// got yet (RFC 9112, section 9.6). So servers read on for a while after an answer, and so does this. The
// limits are those of nginx.
//
// Without an answer there is nothing to protect, and a client that only writes has to hear that nobody takes
// its data: a stopped upload and a download that ended without a byte close the connection at once. Each of
// them swaps "unanswered", in any order, and the second one closes: the upload does not begin to discard,
// the download ends as with an error, which wakes the read of discardUpload. A stop that is there while the
// upload has not met it yet counts too, because the download would end first, and a client that has written
// everything takes that end for a success, whatever comes behind it.
const (
	// stoppedUploadSilence is how long the client may send nothing after the download
	// (lingering_timeout). It may be up to twice as long: the wait that the end of the download falls
	// into is not counted.
	stoppedUploadSilence = 5 * time.Second
	// stoppedUploadTime is how long the client may go on sending after the download (lingering_time).
	// Then the reset tells it to stop.
	stoppedUploadTime = 30 * time.Second
)

// discardUpload reads source until the client ends, somebody closes the connection, or the time after the
// download is over. downloaded is true from the end of the download on.
func discardUpload(source net.Conn, downloaded *atomic.Bool) {
	// Without the counters: this is no traffic of the outbound.
	var reader io.Reader
	reader, _ = N.UnwrapCountReader(source, nil)
	buffer := buf.New()
	defer buffer.Release()
	var last time.Time
	for {
		now := time.Now()
		if last.IsZero() && downloaded.Load() {
			last = now.Add(stoppedUploadTime)
		}
		if !last.IsZero() && now.After(last) {
			return
		}
		// Without deadlines a silent client has to end by itself, as after any other download.
		_ = source.SetReadDeadline(now.Add(stoppedUploadSilence))
		buffer.Reset()
		_, err := buffer.ReadOnceFrom(reader)
		if err != nil && (!E.IsTimeout(err) || !last.IsZero()) {
			return
		}
		if copyturn.Needed() {
			copyturn.End()
		}
	}
}

// readAhead reports whether an outbound has read data of source together with the answer of its server, as
// an HTTP proxy does. copyConnection does not tell of it, and it may be with the client before the copy
// (kickWriteHandshake).
func readAhead(source net.Conn) bool {
	_, isCached := common.Cast[N.CachedReader](source)
	return isCached
}
