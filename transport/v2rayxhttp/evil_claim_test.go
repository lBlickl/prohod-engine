//go:build linux

package v2rayxhttp

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// The library writes nothing any more once a write has failed, and still tells that the headers were
// written. The request that was the last one until then belongs to another session.
func TestEvilClaimOfAnother(t *testing.T) {
	quietLibrary(t)
	hanging := 0
	const rounds = 300
	for round := range rounds {
		synctest.Test(t, func(t *testing.T) {
			var below *evilConn
			var server *evilServer
			client := evilClient(t, modePacketUp, 1<<20, true, func(conn *evilConn) {
				if server == nil {
					below, server = conn, newEvilServer(conn, 2, nil)
				} else {
					newEvilServer(conn, 0, evilAnswer)
				}
				conn.say(evilHello)
			})
			one := *client
			one.mode = modeStreamOne
			uploading, err := one.DialContext(context.Background())
			require.NoError(t, err)
			server.waitRequests(1)
			downloading, err := client.DialContext(context.Background())
			require.NoError(t, err)
			server.waitRequests(2)
			below.say(evilOK(1), evilOK(3))
			synctest.Wait()
			if downloading.(*session).directDownload() == nil { // the answer was faster than the claim
				uploading.Close()
				downloading.Close()
				return
			}
			below.set(func() { below.refuses = errors.New("broken pipe") })
			var group sync.WaitGroup
			for range 1 + round%4 {
				group.Go(func() {
					conn, dialErr := client.DialContext(context.Background())
					if dialErr == nil {
						conn.Close()
					}
				})
			}
			group.Go(func() { uploading.Write([]byte("data")) })
			var over atomic.Bool
			go func() {
				downloading.Read(make([]byte, 1))
				over.Store(true)
			}()
			time.Sleep(time.Hour)
			if !over.Load() {
				hanging++
			}
			group.Wait()
			uploading.Close()
			downloading.Close()
			synctest.Wait()
		})
	}
	t.Logf("%d of %d downloads hang for an hour", hanging, rounds)

	if hanging > 0 {
		t.Error("downloads hang")
	}
}

// The same step by step.
func TestEvilClaimAfterFailedWrite(t *testing.T) {
	below := newEvilConn()
	below.say(evilHello)
	c := newHTTP2Conn(&evilWaitConn{evilConn: below}, 1<<20)
	request := append(make([]byte, clientPrefaceSize), evilFrame(nil, 0x1, 0x4, 1, []byte{0x82})...)
	_, err := c.Write(request)
	require.NoError(t, err)
	var first, second atomicDownload
	c.claim(&first)
	require.NotNil(t, first.Load())
	below.set(func() { below.refuses = errors.New("broken pipe") })
	_, err = c.Write(evilFrame(nil, 0, 0, 1, []byte("data")))
	require.Error(t, err)
	c.claim(&second) // the client tells of the headers of another request, which it has not written
	require.Nil(t, second.Load())
	require.Same(t, first.Load(), c.streams[1].download)
}
