//go:build linux && go1.25 && badlinkname

package badtls

import (
	"os"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/copyturn"

	"github.com/stretchr/testify/require"
)

// asks reports whether a turn that ends now ends in the network. Beside other processes none does for a while
// now and then, because what they take of the processor looks like a goroutine that computes. See copyturn.
func asks() bool {
	time.Sleep(2 * time.Millisecond) // no turn has ended for more than an interval
	var ran atomic.Bool              // by a goroutine that runs as soon as this one ends its turn
	go func() { ran.Store(true) }()
	copyturn.End()
	return ran.Load()
}

// With one slot for goroutines a drain of many records, which has all its data in hand and never
// waits, lets a small question run that has come in meanwhile. See copyturn.
func TestDrainEndsTurns(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	const content = 4*16384 - 1024 // four records, which fit in one buffer
	for _, library := range libraries {
		if !library.drains {
			continue
		}
		t.Run(library.name, func(t *testing.T) {
			pair := newDrainPair(t, library, true)
			told, late := 0, 0
			for begin := time.Now(); told < 20 && time.Since(begin) < 20*time.Second; {
				reader, writer, err := os.Pipe()
				require.NoError(t, err)
				came, gone := new(atomic.Bool), make(chan struct{})
				go func() {
					reader.Read(make([]byte, 1))
					came.Store(true)
					close(gone)
				}()
				pair.gate.shut = true
				_, err = pair.server.Write(make([]byte, content))
				require.NoError(t, err)
				require.NoError(t, pair.gate.open())
				pair.gate.queued = nil
				// The question waits, the records are in the socket, and the network was asked just
				// now: the watchdog of the runtime leaves it alone for the next 10 ms.
				time.Sleep(5 * time.Millisecond)

				_, err = writer.Write([]byte{1})
				require.NoError(t, err)
				for begin := time.Now(); time.Since(begin) < 1500*time.Microsecond; {
				}
				early := came.Load()
				buffer, err := pair.client.WaitReadBuffer()
				require.NoError(t, err)
				// On a busy machine the watchdog may have done it, or the records are not all here yet.
				tells, waits := !early && buffer.Len() == content, !came.Load()
				for left := content - buffer.Len(); left > 0; left -= buffer.Len() {
					buffer.Release()
					buffer, err = pair.client.WaitReadBuffer()
					require.NoError(t, err)
				}
				buffer.Release()
				<-gone
				reader.Close()
				writer.Close()
				if tells && asks() {
					told++
					if waits {
						late++
					}
				}
			}
			require.NotZero(t, told)
			require.LessOrEqual(t, late, told/5, "of %d", told)
		})
	}
}

// Small records do not end the turn of a drain: what is in them, perhaps the answer to a small question,
// would wait for all that the others have in hand.
func TestSmallRecordsEndNoTurn(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	const records, content = 8, 100
	for _, library := range libraries {
		if !library.drains {
			continue
		}
		t.Run(library.name, func(t *testing.T) {
			pair := newDrainPair(t, library, true)
			told, late := 0, 0
			for range 20 {
				pair.gate.shut = true
				for range records {
					_, err := pair.server.Write(make([]byte, content))
					require.NoError(t, err)
				}
				require.NoError(t, pair.gate.open())
				pair.gate.queued = nil
				time.Sleep(5 * time.Millisecond) // nobody has asked the network for more than an interval

				var ran atomic.Bool // by a goroutine that runs as soon as this one ends its turn
				go func() { ran.Store(true) }()
				buffer, err := pair.client.WaitReadBuffer()
				require.NoError(t, err)
				if buffer.Len() == records*content {
					told++
					if ran.Load() {
						late++
					}
				}
				for left := records*content - buffer.Len(); left > 0; left -= buffer.Len() {
					buffer.Release()
					buffer, err = pair.client.WaitReadBuffer()
					require.NoError(t, err)
				}
				buffer.Release()
			}
			require.NotZero(t, told)
			// The runtime itself gives the slot away now and then, during a system call that takes long:
			// up to 9 of 20 times on a virtual x86 machine, and as often when no turn is ever ended. A
			// drain that ends its turn behind small records has all 20.
			require.LessOrEqual(t, late, told*3/4, "of %d", told)
		})
	}
}
