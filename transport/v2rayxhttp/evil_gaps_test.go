//go:build linux

package v2rayxhttp

import (
	"bytes"
	"context"
	"io"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// As long as data comes the client asks for no sign of life, whichever way the data takes: a server behind a
// slow line may answer a ping too late. Without data it asks, and gives a silent connection up.
func TestEvilPingsOfClient(t *testing.T) {
	quietLibrary(t)
	for _, waits := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var below *evilConn
			var server *evilServer
			client := evilClient(t, modePacketUp, 1<<20, waits, func(conn *evilConn) {
				below, server = conn, newEvilServer(conn, 1, nil)
				server.silent = true
				conn.say(evilHello)
			})
			conn, err := client.DialContext(context.Background())
			require.NoError(t, err)
			server.waitRequests(1)
			below.say(evilOK(1))
			received := make(chan int64, 1)
			go func() {
				n, _ := io.Copy(io.Discard, conn)
				received <- n
			}()
			const minutes = 10
			for range minutes * 60 {
				time.Sleep(time.Second)
				below.say(evilFrame(nil, 0, 0, 1, []byte("x")))
			}
			synctest.Wait()
			server.access.Lock()
			pings := server.pings
			server.access.Unlock()
			require.Zero(t, pings, "waits %v", waits)
			before := time.Now()
			require.EqualValues(t, minutes*60, <-received)
			require.InDelta(t, 60, time.Since(before).Seconds(), 1.5, "waits %v", waits)
			conn.Close()
		})
	}
}

func evilDownload(t *testing.T) (*http2Conn, *http2Download) {
	c := newHTTP2Conn(&evilWaitConn{evilConn: newEvilConn()}, 1<<20)
	_, err := c.Write(append(make([]byte, clientPrefaceSize), evilFrame(nil, 0x1, 0x4, 1, []byte{0x82})...))
	require.NoError(t, err)
	var slot atomicDownload
	c.claim(&slot)
	require.NotNil(t, slot.Load())
	return c, slot.Load()
}

// What comes for a download that was given up goes back to the window of the connection.
func TestEvilDataForClosedDownload(t *testing.T) {
	c, download := evilDownload(t)
	c.writeAccess.Lock() // nothing can be sent
	download.close()
	const frames, size = 200, 10000
	for range frames {
		require.True(t, download.expect(size))
		download.push(buf.As(make([]byte, size)))
	}
	c.access.Lock()
	held := int(c.heldConn)
	for due := c.due; len(due) > 0; due = due[windowUpdateSize:] {
		require.Zero(t, frameStream(due))
		held += int(uint32(due[9])<<24 | uint32(due[10])<<16 | uint32(due[11])<<8 | uint32(due[12]))
	}
	c.access.Unlock()
	c.writeAccess.Unlock()
	require.Equal(t, frames*size, held)
}

// A socket that takes only a part gets nothing more past that part, although it has room again: the rest is
// before what comes next.
func TestEvilRelayKeepsOrder(t *testing.T) {
	_, download := evilDownload(t)
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(pair[0])
	defer unix.Close(pair[1])
	moved := 0
	download.sink = &socketSink{socket: evilRawConn{pair[0]}, moved: func(n int) { moved += n }} // as if the relay slept
	content := make([]byte, 1000000)
	for i := range content {
		content[i] = byte(i / 1000)
	}
	require.True(t, download.expect(len(content)))
	download.push(buf.As(bytes.Clone(content)))
	require.Less(t, moved, len(content))
	received := make([]byte, 0, 1100000)
	drain := func() {
		for {
			n, readErr := unix.Read(pair[1], received[len(received):cap(received)])
			if n <= 0 || readErr != nil {
				return
			}
			received = received[:len(received)+n]
		}
	}
	drain()
	require.True(t, download.expect(4))
	download.push(buf.As([]byte("last")))
	drain()
	b := make([]byte, 1100000)
	n, hasData := download.read(b)
	require.True(t, hasData)
	require.True(t, bytes.Equal(append(content, "last"...), append(received, b[:n]...)), "the order")
}

// A reset of the client (the network changed) ends all its downloads, with data that nobody has read and without.
func TestEvilResetOfClient(t *testing.T) {
	quietLibrary(t)
	for _, waits := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var below *evilConn
			var server *evilServer
			client := evilClient(t, modePacketUp, 1<<20, waits, func(conn *evilConn) {
				below, server = conn, newEvilServer(conn, 16, nil)
				conn.say(evilHello)
			})
			ends := make(chan error, 16)
			for i := range cap(ends) {
				conn, err := client.DialContext(context.Background())
				require.NoError(t, err)
				defer conn.Close()
				server.waitRequests(i + 1)
				below.say(evilOK(uint32(2*i+1)), evilFrame(nil, 0, 0, uint32(2*i+1), make([]byte, 5000)))
				go func() {
					if i%2 == 0 {
						time.Sleep(10 * time.Second)
					}
					_, err := io.Copy(io.Discard, conn)
					ends <- err
				}()
			}
			synctest.Wait()
			started := time.Now()
			require.NoError(t, client.Close())
			for range cap(ends) {
				require.Error(t, <-ends)
			}
			require.LessOrEqual(t, time.Since(started), 11*time.Second)
		})
	}
}
