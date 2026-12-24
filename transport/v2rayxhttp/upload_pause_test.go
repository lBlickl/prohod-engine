package v2rayxhttp

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// Small writes of one session during the pause after a request leave together in
// the next one: not the first of them alone and the others a pause later.
func TestXHTTPPostCollectsDuringThePause(t *testing.T) {
	const interval = 400
	options := option.V2RayXHTTPOptions{Mode: modePacketUp}
	options.ScMinPostsIntervalMs = xrange(interval, interval)
	client, server := newTestPair(t, options, "h2", nil)
	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	start := time.Now()
	_, err = conn.Write([]byte("a"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return server.requestCount("packet") == 1 }, 5*time.Second, time.Millisecond)
	for _, piece := range []string{"b", "c", "d"} {
		_, err = conn.Write([]byte(piece))
		require.NoError(t, err)
		time.Sleep(20 * time.Millisecond)
	}
	received := make([]byte, 4)
	_, err = io.ReadFull(conn, received)
	require.NoError(t, err)
	require.Equal(t, "abcd", string(received))
	require.Equal(t, 2, server.requestCount("packet"))
	require.GreaterOrEqual(t, time.Since(start), interval*time.Millisecond, "the pause between two requests")
}

// Requests keep the pause between them, whenever a write comes.
func TestXHTTPPostPauseIsKept(t *testing.T) {
	const interval = 50
	options := option.V2RayXHTTPOptions{Mode: modePacketUp}
	options.ScMinPostsIntervalMs = xrange(interval, interval)
	client, server := newTestPair(t, options, "h2", nil)
	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	go io.Copy(io.Discard, conn)
	start := time.Now()
	var written int64
	for time.Since(start) < time.Second {
		_, err = conn.Write([]byte("x"))
		require.NoError(t, err)
		written++
		time.Sleep(time.Duration(written%7) * time.Millisecond)
	}
	require.Eventually(t, func() bool { return server.received.Load() == written }, 5*time.Second, time.Millisecond)
	most := int(time.Since(start).Milliseconds()/interval) + 1
	require.LessOrEqual(t, server.requestCount("packet"), most)
}

// A session closed during the pause still sends what was written before.
func TestXHTTPCloseDuringThePause(t *testing.T) {
	options := option.V2RayXHTTPOptions{Mode: modePacketUp}
	options.ScMinPostsIntervalMs = xrange(200, 200)
	client, server := newTestPair(t, options, "h2", nil)
	conn, err := client.DialContext(context.Background())
	require.NoError(t, err)
	_, err = conn.Write([]byte("first"))
	require.NoError(t, err)
	require.Eventually(t, func() bool { return server.received.Load() == 5 }, 5*time.Second, time.Millisecond)
	_, err = conn.Write([]byte("last"))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.Eventually(t, func() bool { return server.received.Load() == 9 }, 5*time.Second, time.Millisecond)
	uploader := conn.(*session).packetUpload
	select {
	case <-uploader.finished:
	case <-time.After(5 * time.Second):
		t.Fatal("the uploader goes on after the end of its session")
	}
}
