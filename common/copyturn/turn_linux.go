package copyturn

import (
	"encoding/binary"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// interval is how long the copies go on before one of them asks the network, which costs two system
// calls and three turns of the scheduler.
const interval = time.Millisecond

const (
	// slice is how long the runtime lets a goroutine compute until its watchdog cuts it off
	// (forcePreemptNS). The watchdog asks the network as often if nobody else does.
	slice = 10 * time.Millisecond
	// pause is how long the copies go on without asking beside a goroutine that computes. To find it again
	// costs them up to two slices, so the pause doubles, up to longest, while there is one behind it.
	pause   = 200 * time.Millisecond
	longest = time.Second
	// Copies whose turns are long, uploads on a slow processor, lose little by asking, and what waits beside
	// them is answered sooner: they go on asking if they had a fifth of the slot, or for reason after a pause,
	// when it is too early to say so. What is longer ago than recent counts half, and half again.
	long   = slice / 5
	reason = 4 * slice
	recent = 20 * slice
)

type network struct {
	access sync.Mutex // held by the goroutine that asks
	event  *os.File
	conn   syscall.RawConn // of event
	began  time.Time
	// Times since began.
	next   atomic.Int64 // when the network is asked again
	seen   atomic.Int64 // when a copy was last seen to run
	turn   atomic.Int64 // how long a copy usually has the slot, on average
	found  atomic.Int64 // when a goroutine that computes was last found, or when the pause for it was over
	paused atomic.Int64 // how long that pause was
	away   atomic.Int32 // how many copies wait for the network or let the others run
	// Who had the slot for how long since the last find, while a copy was away.
	own    atomic.Int64 // the copies
	others atomic.Int64
}

var newNetwork = sync.OnceValue(func() *network {
	fd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		return nil
	}
	event := os.NewFile(uintptr(fd), "eventfd")
	conn, err := event.SyscallConn()
	if err != nil {
		event.Close()
		return nil
	}
	return &network{event: event, conn: conn, began: time.Now()}
})

// Needed reports whether copies have to end their turns themselves: Go has one slot.
func Needed() bool {
	return runtime.GOMAXPROCS(0) == 1 && newNetwork() != nil
}

// End ends the turn of the goroutine that calls it, if the network was not asked for a while. It may
// be called only if Needed has said yes.
func End() {
	newNetwork().ask()
}

// ask lets the scheduler ask the network and those run who hear from it.
//
// Beside a goroutine that computes (a large rule set is read) it is of no use: nobody asks before that
// goroutine is cut off, and then the watchdog has asked as well, but the copy has given away two slices
// for each millisecond of its own. So the copies stop asking for a while when look has found one.
func (n *network) ask() {
	start := n.look(true)
	if start < n.next.Load() {
		return
	}
	if !n.access.TryLock() {
		// Another copy asks. The scheduler gets to the network only when this one waits as well. It goes
		// on at once then: with a Gosched here every copy moves a buffer before the next one asks (four
		// uploads on an emulated 24Kc: half of the answers within 53 ms, not 45).
		n.access.Lock()
		n.access.Unlock()
		return
	}
	n.away.Add(1)
	defer n.away.Add(-1)
	asked := false
	n.conn.Read(func(fd uintptr) bool {
		if asked {
			return true
		}
		asked = true
		// The runtime waits for edges: each write is one, whether anybody reads or not.
		_, err := unix.Write(int(fd), binary.NativeEndian.AppendUint64(nil, 1))
		return err != nil
	})
	end := n.look(false)
	computed := end < n.next.Load()
	if !computed {
		n.next.Store(end + int64(interval))
	}
	n.access.Unlock()
	if !computed {
		// The scheduler goes on with what became readable last, which is the eventfd. The others first.
		runtime.Gosched()
		n.look(false)
	}
}

// look is called whenever a copy is seen to run: at the end of its turn, or when it is back from the
// network or from letting the others run. While a copy is away the slot is never idle, so somebody has
// run since the last look. If that took a whole slice, and the turn of the copy that ends now does not
// explain it (64 KiB take most of a slice on a 24Kc), it was a goroutine that computes. If it was the
// second time in a while (a single handshake is no reason), the copies stop asking, unless their turns are
// long and they get their share all the same. look returns the time.
func (n *network) look(turn bool) int64 {
	now := int64(time.Since(n.began))
	took := now - n.seen.Swap(now)
	if n.away.Load() == 0 {
		return now
	}
	limit := int64(slice)
	if turn {
		usual := n.turn.Load()
		limit += usual
		if took < limit {
			n.turn.Store(usual + (took-usual)/4)
			n.own.Add(took)
		} else {
			n.own.Add(usual)
			n.others.Add(took - usual)
		}
	} else {
		n.others.Add(took)
	}
	own, others := n.own.Load(), n.others.Load()
	if own+others > int64(recent) {
		n.own.Store(own / 2)
		n.others.Store(others / 2)
	}
	if n.turn.Load() >= int64(long) && (own+others < int64(reason) || others < 4*own) {
		return now
	}
	if took >= limit && now >= n.next.Load() {
		n.own.Store(0)
		n.others.Store(0)
		var length int64
		if now-n.found.Load() < int64(pause) {
			length = min(max(int64(pause), 2*n.paused.Load()), int64(longest))
		}
		n.paused.Store(length)
		n.found.Store(now + length)
		n.next.Store(now + length)
	}
	return now
}
