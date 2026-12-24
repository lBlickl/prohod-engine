//go:build go1.25 && badlinkname

package badtls

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	_ "unsafe"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// writeRaw puts one record of any type and any padding (TLS 1.3) into the server's stream.
func writeRaw(t *testing.T, server *RawConn, out io.Writer, version uint16, typ byte, content []byte, padding int) {
	header := []byte{typ, 3, 3, 0, 0}
	if version == tls.VersionTLS13 {
		header[0] = 0 // the encryption writes the content, a type and zeros as they are
		content = append(append(append([]byte{}, content...), typ), make([]byte, padding)...)
	}
	header[3], header[4] = byte(len(content)>>8), byte(len(content))
	server.Out.Lock()
	defer server.Out.Unlock()
	record, err := stdEncrypt(server.Out.pointer, header, content, rand.Reader)
	require.NoError(t, err)
	_, err = out.Write(record)
	require.NoError(t, err)
}

// A random stream of everything a server may send, cut at random places, read by a random mixture
// of the calls of the copy loop and Read, with every kind of end. FUZZ is the number of streams for
// each library.
func TestDrainRandom(t *testing.T) {
	rounds, _ := strconv.Atoi(os.Getenv("FUZZ"))
	if rounds == 0 {
		rounds = 30
	}
	forLibraries(t, func(t *testing.T, library library) {
		var total, reads, records int
		for round := range rounds {
			seed := uint64(round)<<8 | uint64(library.version&3)
			r := mrand.New(mrand.NewPCG(seed, 7))
			pair := newDrainPair(t, library, false)
			server, err := NewRawConn(pair.server)
			require.NoError(t, err)
			pair.gate.shut = true
			var want []byte
			tls13 := library.version == tls.VersionTLS13
			useless := 0
			for range 1 + r.IntN(80) {
				records++
				kind := r.IntN(12)
				if useless >= 10 {
					kind = 0
				}
				switch {
				case kind < 6 || !tls13 && kind > 8:
					size := []int{r.IntN(20) + 1, r.IntN(1400) + 1, r.IntN(16384) + 1, 16384, r.IntN(70000) + 1}[r.IntN(5)]
					data := pattern(size)
					want = append(want, data...)
					_, err = pair.server.Write(data)
					require.NoError(t, err)
					useless = 0
				case kind == 6: // empty
					writeRaw(t, server, pair.gate, library.version, recordTypeApplicationData, nil, r.IntN(2)*r.IntN(16000))
					useless++
				case kind == 7 && tls13: // user_canceled
					writeRaw(t, server, pair.gate, library.version, recordTypeAlert, []byte{1, 90}, r.IntN(2)*r.IntN(300))
					useless++
				case kind == 7:
					writeRaw(t, server, pair.gate, library.version, recordTypeAlert, []byte{1, 90}, 0)
					useless++
				case kind == 8 && tls13: // data with padding, the record as large as one may be
					data := pattern(r.IntN(16383) + 1)
					want = append(want, data...)
					writeRaw(t, server, pair.gate, library.version, recordTypeApplicationData, data, r.IntN(16384-len(data)))
					useless = 0
				case kind == 8: // empty and data
					writeRaw(t, server, pair.gate, library.version, recordTypeApplicationData, nil, 0)
					useless++
				case kind == 9:
					sendKeyUpdate(t, pair.server, r.IntN(4) == 0)
					useless++
				default: // a ticket, whole or in two records
					nonce, ticket := pattern(8), pattern(r.IntN(300)+1)
					body := append([]byte{0, 0, 14, 16, 1, 2, 3, 4, 8}, nonce...)
					body = append(append(body, byte(len(ticket)>>8), byte(len(ticket))), ticket...)
					body = append(body, 0, 0)
					message := append([]byte{4, 0, byte(len(body) >> 8), byte(len(body))}, body...)
					if r.IntN(2) == 0 {
						writeRaw(t, server, pair.gate, library.version, 22, message, 0)
					} else {
						cut := 1 + r.IntN(len(message)-1)
						writeRaw(t, server, pair.gate, library.version, 22, message[:cut], r.IntN(2)*r.IntN(300))
						writeRaw(t, server, pair.gate, library.version, 22, message[cut:], 0)
					}
					useless++
				}
			}
			end := r.IntN(4) // 0 the alert and a FIN, 1 a FIN alone, 2 the alert, 3 a FIN in the middle of a record
			if end == 0 || end == 2 {
				require.NoError(t, pair.server.CloseWrite())
				pair.gate.Conn.SetWriteDeadline(time.Time{})
			}
			stream := pair.gate.queued
			if end == 3 {
				last := pattern(5000)
				_, err = pair.server.Write(last)
				require.NoError(t, err)
				stream = pair.gate.queued[:len(pair.gate.queued)-1-r.IntN(5000)]
			}
			style := r.IntN(3)
			go func() {
				w := mrand.New(mrand.NewPCG(seed, 8))
				for len(stream) > 0 {
					n := len(stream)
					switch style {
					case 1:
						n = min(n, 1+w.IntN(3000))
					case 2:
						n = min(n, 1+w.IntN(200_000))
					}
					if _, err := pair.gate.Conn.Write(stream[:n]); err != nil {
						return
					}
					stream = stream[n:]
					if w.IntN(8) == 0 {
						time.Sleep(time.Duration(w.IntN(300)) * time.Microsecond)
					}
				}
				if end != 2 {
					pair.gate.Conn.(*net.TCPConn).CloseWrite()
				}
			}()
			go io.Copy(io.Discard, pair.server)
			var got []byte
			for {
				if r.IntN(20) == 0 {
					pair.client.InitializeReadWaiter(N.ReadWaitOptions{IncreaseBuffer: r.IntN(3) > 0, FrontHeadroom: r.IntN(2) * 80, RearHeadroom: r.IntN(2) * 40})
				}
				if r.IntN(20) == 0 {
					pair.client.SetReadHold(r.IntN(3) == 0)
				}
				if r.IntN(30) == 0 {
					_, err = pair.client.Write([]byte("up"))
					require.NoError(t, err)
				}
				if r.IntN(4) == 0 {
					p := make([]byte, 1+r.IntN(40000))
					var n int
					n, err = pair.client.Read(p)
					got = append(got, p[:n]...)
				} else {
					buffer, waitErr := pair.client.WaitReadBuffer()
					err = waitErr
					if err == nil {
						require.False(t, buffer.IsEmpty(), "seed %d: an empty buffer", seed)
						got = append(got, buffer.Bytes()...)
						buffer.Release()
					}
				}
				reads++
				if err != nil {
					break
				}
			}
			if end == 3 {
				require.True(t, errors.Is(err, io.ErrUnexpectedEOF), "seed %d: %v", seed, err)
				require.True(t, bytes.HasPrefix(got, want) && len(got) < len(want)+5000, "seed %d: %d of %d bytes", seed, len(got), len(want))
			} else {
				require.True(t, errors.Is(err, io.EOF), "seed %d, end %d: %v, %d of %d bytes", seed, end, err, len(got), len(want))
				require.True(t, bytes.Equal(want, got), "seed %d, end %d: %d of %d bytes", seed, end, len(got), len(want))
			}
			total += len(want)
			pair.client.Close()
			pair.gate.Conn.Close()
		}
		t.Logf("%d streams, %d records, %d MB, %d reads", rounds, records, total>>20, reads)
	})
}

//go:linkname readAheadBuffers github.com/metacubex/utls.readAheadBuffers
var readAheadBuffers atomic.Int32

// More connections than there are large buffers: those that nobody reads on keep all sixteen, and
// the others go on with the small one, every byte in its place. When the connections are gone the
// buffers are counted down again.
func TestLargeBuffersAllTaken(t *testing.T) {
	uTLS := libraries[2]
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	before := readAheadBuffers.Load()
	open := func() drainPair {
		pair := newDrainPair(t, uTLS, true)
		go func() {
			block := make([]byte, 1<<20)
			for i := range block {
				block[i] = byte(i * 7)
			}
			for {
				if _, err := pair.server.Write(block); err != nil {
					return
				}
			}
		}()
		return pair
	}
	speed := func(conns int, bytesOfEach int) float64 {
		var wait sync.WaitGroup
		start := time.Now()
		for range conns {
			pair := open()
			wait.Go(func() {
				defer pair.client.Close()
				for got := 0; got < bytesOfEach; {
					buffer, err := pair.client.WaitReadBuffer()
					if err != nil {
						t.Error(err)
						return
					}
					for i, b := range buffer.Bytes() {
						if b != byte(((got+i)&(1<<20-1))*7) {
							t.Errorf("a wrong byte at %d", got+i)
							return
						}
					}
					got += buffer.Len()
					buffer.Release()
				}
			})
		}
		wait.Wait()
		return float64(conns*bytesOfEach) / 1e6 / time.Since(start).Seconds()
	}
	const each = 20 << 20
	free := speed(8, each)
	var stuck []drainPair
	for range 40 {
		pair := open()
		for got := 0; got < 3<<20; { // so far that it has a large buffer, then nobody reads on
			buffer, err := pair.client.WaitReadBuffer()
			require.NoError(t, err)
			got += buffer.Len()
			buffer.Release()
		}
		stuck = append(stuck, pair)
	}
	held := readAheadBuffers.Load()
	taken := speed(8, each)
	t.Logf("large buffers: %d before, %d with 40 stuck; 8 downloads %.0f MB/s before, %.0f with all buffers taken", before, held, free, taken)
	require.LessOrEqual(t, held, int32(16))
	for _, pair := range stuck {
		// a stuck one goes on when it is read again
		buffer, err := pair.client.WaitReadBuffer()
		require.NoError(t, err)
		buffer.Release()
		pair.client.Close()
		pair.gate.Conn.Close()
	}
	clear(stuck) // for the garbage collector
	require.Eventually(t, func() bool { runtime.GC(); return readAheadBuffers.Load() < 16 }, 10*time.Second, 20*time.Millisecond)
	t.Logf("%d after the end of the stuck ones", readAheadBuffers.Load())
}
