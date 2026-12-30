//go:build with_quic

package route

import (
	"context"
	"errors"
	"net"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common"
)

// stoppedByPeer reports whether the peer takes no more of an upload to destination. The stream is asked,
// not the error of the copy, because a copy whose first write fails loses it (N.ReportHandshakeFailure).
func stoppedByPeer(destination net.Conn) bool {
	stream, isStream := common.Cast[interface {
		Context() context.Context
		CancelRead(quic.StreamErrorCode)
	}](destination)
	if !isStream {
		return false
	}
	var streamError *quic.StreamError
	return errors.As(context.Cause(stream.Context()), &streamError) && streamError.Remote
}
