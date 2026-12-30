package route

import (
	"io"
	"net"
	"runtime"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/copyturn"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// fullConn has data at every read and takes everything at once: its copy never waits.
type fullConn struct {
	net.Conn
	ended atomic.Bool
	moved atomic.Int64
}

func (c *fullConn) Read(p []byte) (int, error) {
	if c.ended.Load() {
		return 0, io.EOF
	}
	return len(p), nil
}

func (c *fullConn) Write(p []byte) (int, error) {
	c.moved.Add(int64(len(p)))
	return len(p), nil
}

// processTime is a clock that stands still while other processes have the processor.
func processTime(t *testing.T) time.Duration {
	var now unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &now))
	return time.Duration(now.Nano())
}

// With one slot for goroutines a small question over the network is answered beside copies that
// never wait, and long before the watchdog of the runtime asks the network, 10 ms after the last
// time, for the question and again for the answer.
func TestCopyEndsItsTurn(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for _, copies := range []int{1, 4} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		go func() {
			conn, err := listener.Accept()
			if err == nil {
				io.Copy(conn, conn)
				conn.Close()
			}
		}()
		client, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		defer client.Close()

		conn := new(fullConn)
		ended := make(chan error, copies)
		for range copies {
			go func() { ended <- common.Error(copyConnection(conn, conn)) }()
		}
		// Beside other processes the copies stop asking for a while, up to a second each time, because what the
		// others take of the processor looks like a goroutine that computes. Answers in such a while say nothing
		// about the copies, so there may be another try, and it is short, to fit between two of them. Copies that end
		// no turn have no good one: half of the answers take 40 ms.
		var half time.Duration
		for begin := time.Now(); ; {
			var answers []time.Duration
			for range 10 {
				asked := processTime(t)
				_, err = client.Write([]byte{1})
				require.NoError(t, err)
				_, err = io.ReadFull(client, make([]byte, 1))
				require.NoError(t, err)
				answers = append(answers, processTime(t)-asked)
			}
			slices.Sort(answers)
			half = answers[5]
			t.Logf("%d copies: half of the answers within %v, nine of ten within %v, %d MB copied", copies, half, answers[8], conn.moved.Load()/1e6)
			if half < 8*time.Millisecond || time.Since(begin) > 20*time.Second {
				break
			}
		}
		conn.ended.Store(true)
		for range copies {
			require.NoError(t, <-ended)
		}
		require.Less(t, half, 8*time.Millisecond)
	}
}

// With more slots nothing is added to a copy.
func TestCopyWithMoreSlots(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	conn := new(fullConn)
	require.Same(t, conn, endsTurns(conn, conn))
}

// What the kernel moves from socket to socket ends no turn.
func TestSplicedCopyEndsNoTurn(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	require.True(t, copyturn.Needed())
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	socket, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer socket.Close()
	full := new(fullConn)
	for _, test := range []struct {
		name                string
		destination, source net.Conn
		spliced             bool
	}{
		{"both sockets", socket, socket, true},
		{"no socket to write to", full, socket, false},
		{"no socket to read from", socket, full, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, counters := endsTurns(test.destination, test.source).(N.WriteCounter).UnwrapWriter()
			require.Len(t, counters, 1)
			endsTurn := func(f func()) bool {
				time.Sleep(2 * time.Millisecond) // no turn has ended for a while
				var ran atomic.Bool              // by a goroutine that runs as soon as this one ends its turn
				go func() { ran.Store(true) }()
				f()
				return ran.Load()
			}
			// Beside other processes no turn ends for a while now and then (see TestCopyEndsItsTurn): only those
			// rounds count that have a turn that ends before and behind them.
			told, ended := 0, 0
			for begin := time.Now(); told < 20 && time.Since(begin) < 20*time.Second; {
				before := endsTurn(copyturn.End)
				now := endsTurn(func() { counters[0](1) })
				if after := endsTurn(copyturn.End); before && after {
					told++
					if now {
						ended++
					}
				}
			}
			require.Equal(t, 20, told)
			if test.spliced {
				require.LessOrEqual(t, ended, 4)
			} else {
				require.GreaterOrEqual(t, ended, 16)
			}
		})
	}
}
