//go:build linux

package v2rayxhttp

import (
	"context"
	"io"
	"log"
	"math/rand"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func quietLibrary(t *testing.T) {
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
}

// evilClient is a client whose connections go to servers in memory.
func evilClient(t *testing.T, mode string, window int, waits bool, server func(below *evilConn)) *Client {
	up, err := newRequestConfig(option.V2RayXHTTPBaseOptions{Host: "example.com"}, modePacketUp)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	pool := newPool(ctx, xmuxConfig{}, func() pooledConnection {
		return newHTTP2Connection(&evilDialer{dial: func() tls.Conn {
			below := newEvilConn()
			server(below)
			if waits {
				return &evilWaitConn{evilConn: below}
			}
			return below
		}}, M.Socksaddr{}, 45*time.Second, window)
	})
	pool.watched = true
	t.Cleanup(func() {
		cancel()
		pool.close()
		if testing.Testing() && t.Name() != "TestEvilGoroutines" {
			time.Sleep(10 * time.Second) // in the time of synctest
		}
	})
	return &Client{mode: mode, up: up, down: up, upScheme: "https", downScheme: "https", upPool: pool, downPool: pool}
}

func (c *evilConn) say(frames ...[]byte) {
	c.set(func() { c.records = append(c.records, frames...) })
}

var evilHello = evilFrame(nil, 0x4, 0, 0, nil)

func evilOK(id uint32) []byte { return evilFrame(nil, 0x1, 0x4, id, evilHeaders(":status", "200")) }

// The client of the library finds an error in what the server says while many downloads are open on the
// connection. Each of them has to end.
func TestEvilEndOfAllDownloads(t *testing.T) {
	quietLibrary(t)
	const sessions = 32
	for _, waits := range []bool{false, true} {
		hanging := 0
		for range 20 {
			synctest.Test(t, func(t *testing.T) {
				var below *evilConn
				var server *evilServer
				client := evilClient(t, modePacketUp, 1<<20, waits, func(conn *evilConn) {
					below, server = conn, newEvilServer(conn, sessions, nil)
					conn.say(evilHello)
				})
				var ended atomic.Int32
				var conns []net.Conn
				for i := range sessions {
					conn, err := client.DialContext(context.Background())
					require.NoError(t, err)
					conns = append(conns, conn)
					server.waitRequests(i + 1)
					below.say(evilOK(uint32(2*i+1)), evilFrame(nil, 0, 0, uint32(2*i+1), []byte("some data")))
					go func() {
						n, readErr := io.Copy(io.Discard, conn)
						if n != 9 || readErr == nil {
							t.Errorf("%d bytes, %v", n, readErr)
						}
						ended.Add(1)
					}()
				}
				synctest.Wait()
				below.say(evilFrame(nil, 0x5, 0x4, 1, []byte{0, 0, 0, 2})) // a promise
				time.Sleep(time.Hour)
				hanging += sessions - int(ended.Load())
				for _, conn := range conns {
					conn.Close()
				}
				synctest.Wait()
			})
		}
		t.Logf("waits %v: %d of %d downloads hang for an hour", waits, hanging, 20*sessions)
		if hanging > 0 {
			t.Errorf("downloads hang")
		}
	}
}

// The client gives up a download while the server does not read, and the server goes on sending small frames:
// what waits to tell it of the window must not grow with them. Not in the time of synctest, for which a wait
// for a mutex is none.
func TestEvilGoroutines(t *testing.T) {
	quietLibrary(t)
	var below *evilConn
	var server *evilServer
	client := evilClient(t, modePacketUp, 1<<20, true, func(conn *evilConn) {
		below, server = conn, newEvilServer(conn, 3, nil)
		conn.say(evilHello, evilFrame(nil, 0x8, 0, 0, []byte{0, 1, 0, 0}))
	})
	one := *client
	one.mode = modeStreamOne
	read := func() { // until the client has read everything
		require.Eventually(t, func() bool {
			below.access.Lock()
			defer below.access.Unlock()
			return len(below.records) == 0
		}, 20*time.Second, 100*time.Microsecond)
	}
	var conns []net.Conn
	for i := range 3 {
		dial := client
		if i == 0 {
			dial = &one
		}
		conn, err := dial.DialContext(context.Background())
		require.NoError(t, err)
		server.waitRequests(i + 1)
		below.say(evilOK(uint32(2*i + 1)))
		conns = append(conns, conn)
	}
	read()
	below.set(func() { below.stalls = true })
	go conns[0].Write(make([]byte, 100))
	time.Sleep(50 * time.Millisecond)
	go io.Copy(io.Discard, conns[2]) // its update waits behind the upload
	for range 1<<20/16384 - 1 {
		below.say(evilFrame(nil, 0, 0, 5, make([]byte, 16384)))
		read()
	}
	go conns[1].Close()
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()
	const frames = 5000
	for range frames {
		below.say(evilFrame(nil, 0, 0, 3, []byte("x")))
		read()
	}
	more := runtime.NumGoroutine() - before
	t.Logf("%d goroutines more after %d frames of one byte", more, frames)
	if more > 10 {
		t.Error("goroutines pile up")
	}
	below.set(func() { below.stalls = false })
	for _, conn := range conns {
		conn.Close()
	}
}

// Everything that a server has sent comes back to the window of the connection, however the downloads end.
func TestEvilWindowComesBack(t *testing.T) {
	quietLibrary(t)
	for _, waits := range []bool{false, true} {
		for seed := range int64(12) {
			synctest.Test(t, func(t *testing.T) {
				var server *evilServer
				window := []int{70000, 300000, 1 << 20}[seed%3]
				client := evilClient(t, modePacketUp, window, waits, func(conn *evilConn) {
					require.Nil(t, server, "a second connection")
					server = newEvilServer(conn, 1<<30, nil)
					conn.say(evilHello)
				})
				random := rand.New(rand.NewSource(seed))
				var group sync.WaitGroup
				sessions := 300
				if set, _ := strconv.Atoi(os.Getenv("EVIL_SESSIONS")); set > 0 {
					sessions = set
				}
				for i := range sessions {
					conn, err := client.DialContext(context.Background())
					require.NoError(t, err)
					server.waitRequests(i + 1)
					ofServer, ofClient := rand.New(rand.NewSource(random.Int63())), rand.New(rand.NewSource(random.Int63()))
					group.Go(func() { // the server sends as fast as it may
						id := uint32(2*i + 1)
						var steps []evilStep
						steps = append(steps, evilStep{frame: evilOK(id)})
						for range ofServer.Intn(150) {
							flags, data := pad(ofServer, 0, make([]byte, ofServer.Intn(16000)))
							steps = append(steps, evilStep{frame: evilFrame(nil, 0, flags, id, data), stream: i, flow: len(data)})
							if ofServer.Intn(10) == 0 {
								steps[len(steps)-1].pause = time.Millisecond
							}
						}
						last := evilFrame(nil, 0, 1, id, nil)
						if ofServer.Intn(3) == 0 {
							last = evilFrame(nil, 3, 0, id, []byte{0, 0, 0, 8})
						}
						server.playStream(append(steps, evilStep{frame: last}))
					})
					group.Go(func() {
						switch ofClient.Intn(4) {
						case 0: // to the end
							io.Copy(io.Discard, conn)
						case 1:
							io.CopyN(io.Discard, conn, int64(ofClient.Intn(500000)))
						case 2: // nothing
							time.Sleep(time.Duration(ofClient.Intn(100)) * time.Millisecond)
						case 3: // given up from elsewhere
							time.AfterFunc(time.Duration(ofClient.Intn(100))*time.Millisecond, func() { conn.Close() })
							io.Copy(io.Discard, conn)
						}
						conn.Close()
					})
					if random.Intn(3) == 0 {
						time.Sleep(time.Duration(random.Intn(20)) * time.Millisecond)
					}
				}
				group.Wait()
				time.Sleep(20 * time.Second)
				server.access.Lock()
				missing := server.taken - (server.returned - 1<<30) // the client adds a GiB at the start
				taken := server.taken
				server.access.Unlock()
				t.Logf("waits %v, window %d: %d bytes sent, %d of them have not come back", waits, window, taken, missing)
				most := 1<<20 + 64<<10
				if !waits {
					// The library forgets the data of an answer that has come when its request is given
					// up before RoundTrip returns. On a busy machine that is some hundred kilobytes here.
					most = 8 << 20
				}
				if missing < 0 || missing >= most {
					t.Errorf("%d bytes of the window of the connection are missing", missing)
				}
			})
		}
	}
}

// playStream sends frames of one stream, whole records, beside those of others.
func (s *evilServer) playStream(steps []evilStep) {
	for _, step := range steps {
		if step.flow > 0 {
			s.access.Lock()
			stream := s.streams[step.stream]
			for !stream.reset && !s.goAway && (stream.window < step.flow || s.window < step.flow) {
				s.cond.Wait()
			}
			if stream.reset || s.goAway {
				s.access.Unlock()
				return
			}
			stream.window -= step.flow
			s.window -= step.flow
			s.taken += step.flow
			s.access.Unlock()
		}
		s.conn.say(step.frame)
		if step.pause > 0 {
			time.Sleep(step.pause)
		}
	}
}

// writesConn counts the writes of a connection.
type writesConn struct {
	net.Conn
	writes *atomic.Int32
}

func (c writesConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(b)
}

type writesDialer struct {
	N.Dialer
	writes atomic.Int32
}

func (d *writesDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return writesConn{conn, &d.writes}, nil
}

// A small packet-up request over HTTP/1.1 leaves in one write, its headers and its data together.
func TestEvilWritesOfHTTP1(t *testing.T) {
	serverConfig, err := newRequestConfig(option.V2RayXHTTPBaseOptions{}, modePacketUp)
	require.NoError(t, err)
	server := newTestServer(t, serverConfig, "h1")
	dialer := &writesDialer{Dialer: N.SystemDialer}
	transport, err := NewClient(context.Background(), dialer, M.ParseSocksaddr(server.server.Listener.Addr().String()), option.V2RayXHTTPOptions{Mode: modePacketUp}, nil)
	require.NoError(t, err)
	defer transport.Close()
	conn, err := transport.DialContext(context.Background())
	require.NoError(t, err)
	defer conn.Close()
	time.Sleep(100 * time.Millisecond)
	before := dialer.writes.Load()
	const requests = 10
	for range requests {
		_, err = conn.Write([]byte("a small question"))
		require.NoError(t, err)
		_, err = io.ReadFull(conn, make([]byte, 16))
		require.NoError(t, err)
		time.Sleep(50 * time.Millisecond)
	}
	writes := dialer.writes.Load() - before
	t.Logf("%d writes for %d requests", writes, requests)
	require.EqualValues(t, requests, writes)
}
