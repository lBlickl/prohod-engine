//go:build !linux

package v2rayxhttp

const canRelay = false

func (s *socketSink) write([]byte, bool) (int, error) {
	panic("unreachable")
}
