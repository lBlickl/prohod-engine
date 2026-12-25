//go:build linux

package v2rayxhttp

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	boxLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// Uploads that a server slows down, changes the rules of or breaks off. What the server has got is the
// begin of what was written, all of it if nothing was broken off, and each writer learns of the end.
func TestEvilUploads(t *testing.T) {
	quietLibrary(t)
	from, to := evilSeeds(t)
	var lines []string
	kinds := make(map[string]int)
	for seed := from; seed <= to; seed++ {
		synctest.Test(t, func(t *testing.T) {
			random := rand.New(rand.NewSource(seed))
			sessions := 1 + random.Intn(5)
			var below *evilConn
			var server *evilServer
			client := evilClient(t, modeStreamOne, 1<<20, seed%2 == 0, func(conn *evilConn) {
				first := server == nil
				made := newEvilServer(conn, map[bool]int{true: sessions}[first], evilAnswer)
				if first {
					below, server = conn, made
				}
				conn.say(evilFrame(nil, 0x4, 0, 0, []byte{0, 4, 0, 0, byte(random.Intn(256)), 0, 0, 5, 0, []byte{0, 0x40, 0xff}[random.Intn(3)], 0x40, 0}))
			})
			var group sync.WaitGroup
			conns := make([]net.Conn, sessions)
			written := make([][]byte, sessions)
			ends := make([]string, sessions)
			broken := make([]bool, sessions)
			for i := range conns {
				var err error
				conns[i], err = client.DialContext(context.Background())
				require.NoError(t, err)
				server.waitRequests(i + 1)
				source := rand.New(rand.NewSource(random.Int63()))
				group.Go(func() {
					total := source.Intn(300000)
					for total > 0 {
						size := min(total, []int{1, 10, 500, 1400, 9000, 16384, 32768, 65535, 200000}[source.Intn(9)])
						b := make([]byte, size)
						source.Read(b)
						n, err := conns[i].Write(b)
						written[i] = append(written[i], b[:n]...)
						clear(b) // belongs to the writer again
						total -= size
						if err != nil {
							ends[i] = err.Error()
							return
						}
						if source.Intn(5) == 0 {
							time.Sleep(time.Duration(source.Intn(30)) * time.Millisecond)
						}
					}
					time.Sleep(time.Duration(source.Intn(3)) * time.Second)
					conns[i].Close()
					ends[i] = "closed"
				})
			}
			answered := make([]bool, sessions)
			over, breaks := false, random.Intn(2) == 0
			for range 400 {
				if over {
					break
				}
				time.Sleep(time.Duration(random.Intn(20)) * time.Millisecond)
				i := random.Intn(sessions)
				id := uint32(2*i + 1)
				number := func(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
				what := random.Intn(1000)
				if what >= 800 && (!breaks || random.Intn(20) > 0) {
					what = 0
				}
				switch {
				case what < 500: // more window
					below.say(evilFrame(nil, 8, 0, id, number(1+random.Intn(60000))), evilFrame(nil, 8, 0, 0, number(1+random.Intn(100000))))
				case what < 700: // another size of the windows, also smaller than what is under way
					below.say(evilFrame(nil, 4, 0, 0, append([]byte{0, 4}, number([]int{0, 1, 100, 65535, 200000}[random.Intn(5)])...)))
				case what < 750:
					below.say(evilFrame(nil, 4, 0, 0, append([]byte{0, 5}, number([]int{16384, 16385, 100000, 1 << 20}[random.Intn(4)])...)))
				case what < 800 && !answered[i]:
					answered[i] = true
					below.say(evilOK(id))
				case what < 810:
					broken[i] = true
					below.say(evilFrame(nil, 3, 0, id, []byte{0, 0, 0, []byte{0, 1, 2, 7, 8}[random.Intn(5)]}))
				case what < 820 && answered[i]: // the server has enough
					broken[i] = true
					below.say(evilFrame(nil, 0, 1, id, nil))
				case what < 823:
					below.say(evilFrame(nil, 7, 0, 0, []byte{0, 0, 0, byte(id), 0, 0, 0, 0}))
					for j := i + 1; j < sessions; j++ {
						broken[j] = true
					}
				case what < 826:
					for j := range broken {
						broken[j] = true
					}
					over = true
					below.set(func() { below.ending = io.EOF })
				case what < 828: // writes fail
					for j := range broken {
						broken[j] = true
					}
					over = true
					below.set(func() { below.refuses = io.ErrClosedPipe })
				}
			}
			if !over { // everything may go now
				for range 20 {
					time.Sleep(20 * time.Millisecond)
					frames := [][]byte{evilFrame(nil, 4, 0, 0, []byte{0, 4, 0, 1, 0, 0}), evilFrame(nil, 8, 0, 0, []byte{0, 4, 0, 0})}
					for i := range conns {
						frames = append(frames, evilFrame(nil, 8, 0, uint32(2*i+1), []byte{0, 2, 0, 0}))
					}
					below.say(frames...)
				}
			}
			ended := make(chan struct{})
			go func() { group.Wait(); close(ended) }()
			select {
			case <-ended:
			case <-time.After(time.Hour):
				for i := range ends {
					if ends[i] == "" {
						kinds["HANGS"]++
						t.Errorf("seed %d, session %d hangs", seed, i)
					}
				}
			}
			time.Sleep(10 * time.Second)
			for i := range conns {
				server.access.Lock()
				got := server.streams[i].upload
				uploaded := server.streams[i].uploaded
				server.access.Unlock()
				kind := "whole"
				switch {
				case bytes.Equal(got, written[i]) && uploaded:
				case bytes.HasPrefix(written[i], got) || len(got) > len(written[i]) && bytes.HasPrefix(got, written[i]) && ends[i] != "closed":
					kind = "a part, " + ends[i]
					if !broken[i] && ends[i] == "closed" {
						kind = "a part of an upload that nobody broke off"
						t.Errorf("seed %d, session %d: %d of %d bytes", seed, i, len(got), len(written[i]))
					}
				default:
					kind = "WRONG BYTES"
					t.Errorf("seed %d, session %d: wrong bytes", seed, i)
				}
				kinds[kind]++
				lines = append(lines, fmt.Sprintf("%d %d %s", seed, i, kind))
			}
			for _, conn := range conns {
				conn.Close()
			}
			synctest.Wait()
		})
	}
	for kind, count := range kinds {
		t.Log(count, kind)
	}
	if dump := os.Getenv("EVIL_DUMP"); dump != "" {
		require.NoError(t, os.WriteFile(dump, []byte(strings.Join(lines, "\n")+"\n"), 0o644))
	}
}

// Requests of packet-up that fail in several ways, over HTTP/2 and HTTP/1.1: what the server puts together
// by the numbers is what was written, or the session fails.
func TestEvilPosts(t *testing.T) {
	quietLibrary(t)
	for _, version := range []string{"h1", "h2"} {
		for _, fault := range []string{"none", "read a part and close the connection", "status 500", "close idle connections", "answer without reading"} {
			t.Run(version+", "+fault, func(t *testing.T) {
				var access sync.Mutex
				parts := make(map[int][]byte)
				count := 0
				over := make(chan struct{})
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet {
						w.WriteHeader(200)
						w.(http.Flusher).Flush()
						select {
						case <-over:
						case <-r.Context().Done():
						}
						return
					}
					elements := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
					number, err := strconv.Atoi(elements[len(elements)-1])
					if err != nil {
						t.Errorf("no number in %s", r.URL.Path)
					}
					access.Lock()
					count++
					isBad := count%7 == 5
					access.Unlock()
					if isBad {
						switch fault {
						case "read a part and close the connection":
							io.ReadFull(r.Body, make([]byte, 5000))
							panic(http.ErrAbortHandler)
						case "status 500":
							w.WriteHeader(500)
							return
						case "answer without reading":
							w.WriteHeader(200)
							return
						}
					}
					body, err := io.ReadAll(r.Body)
					if err != nil {
						return
					}
					access.Lock()
					if old, isTwice := parts[number]; isTwice && !bytes.Equal(old, body) {
						t.Errorf("part %d came twice, with other data", number)
					}
					parts[number] = body
					access.Unlock()
					if isBad && fault == "close idle connections" {
						w.Header().Set("Connection", "close")
					}
				}))
				server.EnableHTTP2 = version == "h2"
				server.StartTLS()
				defer server.Close()
				defer server.CloseClientConnections()
				tlsConfig := evilTLS(t, version)
				client, err := NewClient(context.Background(), N.SystemDialer, M.ParseSocksaddr(server.Listener.Addr().String()), option.V2RayXHTTPOptions{Mode: modePacketUp}, tlsConfig)
				require.NoError(t, err)
				defer client.Close()
				defer close(over)
				conn, err := client.DialContext(context.Background())
				require.NoError(t, err)
				random := rand.New(rand.NewSource(1))
				var want []byte
				for range 60 {
					b := make([]byte, 1+random.Intn(120000))
					random.Read(b)
					var n int
					n, err = conn.Write(b)
					want = append(want, b[:n]...)
					clear(b)
					if err != nil {
						break
					}
					time.Sleep(time.Duration(random.Intn(5)) * time.Millisecond)
				}
				conn.Close()
				time.Sleep(500 * time.Millisecond)
				access.Lock()
				defer access.Unlock()
				var got []byte
				number := 0
				for ; parts[number] != nil; number++ {
					got = append(got, parts[number]...)
				}
				t.Logf("%d requests, %d parts in a row of %d, %d of %d bytes, write error %v", count, number, len(parts), len(got), len(want), err)
				if fault == "none" || fault == "close idle connections" {
					require.True(t, bytes.Equal(want, got))
				}
				require.True(t, bytes.HasPrefix(want, got), "wrong bytes")
			})
		}
	}
}

func evilTLS(t *testing.T, version string) tls.Config {
	options := option.OutboundTLSOptions{Enabled: true, Insecure: true, ServerName: "example.com"}
	if version == "h1" {
		options.ALPN = badoption.Listable[string]{"http/1.1"}
	}
	config, err := tls.NewClient(context.Background(), boxLog.StdLogger(), "example.com", options)
	require.NoError(t, err)
	return config
}
