package copyturn

import (
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// anew lets the copies forget that they found a goroutine that computes, in a test before or on a machine
// that was busy for a moment.
func anew() *network {
	network := newNetwork()
	network.next.Store(0)
	network.found.Store(-int64(longest))
	network.own.Store(0)
	network.others.Store(0)
	return network
}

// late does the same thing twenty times beside a small question: a goroutine that waits in the network
// for a byte, which comes while the caller goes on without a pause, as a copy does that finds data at
// every read. turn ends the turn of the caller and reports whether a copy went on only after what it has
// to wait for. late returns in how many rounds it did not. On a busy machine the watchdog of the
// runtime asks the network now and then before the turn ends: those rounds say nothing.
func late(t *testing.T, turn func(came *atomic.Bool) bool) (late int) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	require.True(t, Needed())
	told := 0
	for range 20 {
		anew()
		reader, writer, err := os.Pipe()
		require.NoError(t, err)
		came, gone := new(atomic.Bool), make(chan struct{})
		go func() {
			reader.Read(make([]byte, 1))
			came.Store(true)
			close(gone)
		}()
		// There is nothing else to do meanwhile: the question waits, and the network was asked just
		// now, so the watchdog leaves it alone for the next 10 ms.
		time.Sleep(5 * time.Millisecond)
		_, err = writer.Write([]byte{1})
		require.NoError(t, err)
		for begin := time.Now(); time.Since(begin) < interval+interval/4; {
		}
		if !came.Load() {
			told++
			if !turn(came) {
				late++
			}
		}
		<-gone
		reader.Close()
		writer.Close()
	}
	require.NotZero(t, told)
	t.Logf("late in %d of %d rounds", late, told)
	return late
}

// What is readable when a copy ends its turn has run before the copy goes on.
func TestEnd(t *testing.T) {
	require.LessOrEqual(t, late(t, func(came *atomic.Bool) bool {
		End()
		return came.Load()
	}), 4)
}

// A copy that finds another one asking does not go on before the network has answered.
func TestEndBesideAnother(t *testing.T) {
	const others = 3
	require.LessOrEqual(t, late(t, func(*atomic.Bool) bool {
		network := newNetwork()
		before := network.next.Load()
		answered := make(chan bool, others)
		for range others {
			go func() { // begins when the End below waits in the network
				End()
				answered <- network.next.Load() != before
			}()
		}
		End()
		all := true
		for range others {
			all = <-answered && all
		}
		return all
	}), 4)
}

// A turn ends once in an interval, not at every call.
func TestEndOnceInAWhile(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	require.True(t, Needed())
	again := 0
	for range 20 {
		time.Sleep(2 * interval)
		End()
		var ran atomic.Bool // by a goroutine that runs as soon as this one ends its turn
		go func() { ran.Store(true) }()
		End()
		if ran.Load() {
			again++
		}
	}
	require.LessOrEqual(t, again, 4)
}

// A goroutine that computes leaves the copies their share of the slot. If each end of a turn waited for
// it, they would get one millisecond in ten or twenty.
func TestEndBesideWork(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	require.True(t, Needed())
	for _, copies := range []int{1, 2, 4} {
		t.Run(strconv.Itoa(copies), func(t *testing.T) {
			network := anew()
			var ended atomic.Bool
			var worked, copied atomic.Int32 // how often each kind went around
			around := func(count *atomic.Int32) {
				for begin := time.Now(); time.Since(begin) < 100*time.Microsecond; {
				}
				count.Add(1)
			}
			var group sync.WaitGroup
			group.Go(func() {
				for !ended.Load() {
					around(&worked)
				}
			})
			for range copies {
				group.Go(func() {
					for !ended.Load() {
						around(&copied)
						End()
					}
				})
			}
			time.Sleep(5 * pause)
			ended.Store(true)
			group.Wait()
			share := float64(copied.Load()) / float64(copied.Load()+worked.Load())
			t.Logf("the copies got %.0f %% of the slot", 100*share)
			require.Greater(t, share, .6*float64(copies)/float64(copies+1))

			// They ask again when the pause is over.
			next := network.next.Load()
			time.Sleep(time.Duration(next) - time.Since(network.began))
			End()
			require.NotEqual(t, next, network.next.Load())
		})
	}
}

// A goroutine that computes for once is no reason for a pause. If it goes on, the pause doubles as long as
// it does so, and all begins anew when none was found for a while.
func TestEndPauses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) { // what else the machine does is no part of the time in here
		network := &network{began: time.Now()}
		found := func() time.Duration { // nobody saw a copy for a whole slice while one was away
			time.Sleep(slice)
			now := network.look(false)
			return time.Duration(network.next.Load() - now)
		}
		time.Sleep(longest)
		network.look(false)
		require.Zero(t, network.next.Load(), "no copy was away")
		network.away.Add(1)
		require.Zero(t, found())
		for _, length := range []time.Duration{pause, 2 * pause, 4 * pause, longest, longest} {
			require.Equal(t, length, found())
			require.Equal(t, length-slice, found(), "a pause goes on as it is")
			time.Sleep(length)
		}
		time.Sleep(pause)
		require.Zero(t, found())
		require.Equal(t, pause, found())
	})
}

// Copies whose turns are long go on asking beside goroutines that compute as long as they get a fifth of the
// slot all the same. Those whose turns are short stop.
func TestEndPausesForAShare(t *testing.T) {
	const work = slice * 15 / 10
	for _, test := range []struct {
		name   string
		alone  int           // so many turns of the copies before, with nobody else
		turns  int           // so many behind each time that the others have the slot
		turn   time.Duration // how long they are
		within bool          // the others have the slot in the middle of a turn
		paused bool
	}{
		{"more than a fifth", 0, 1, slice * 60 / 100, false, false},
		{"less than a fifth", 0, 1, slice * 30 / 100, false, true},
		{"less than a fifth lately", 500, 1, slice * 30 / 100, false, true},
		{"more than a fifth in pieces", 0, 1, slice * 60 / 100, true, false},
		{"less than a fifth in pieces", 0, 1, slice * 30 / 100, true, true},
		{"more than a fifth in short turns", 0, 4, slice * 15 / 100, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				network := &network{began: time.Now()}
				network.turn.Store(int64(test.turn))
				copies := func(turns int) {
					for range turns {
						time.Sleep(test.turn)
						network.look(true)
					}
				}
				time.Sleep(longest)
				network.look(false)
				network.away.Add(1)
				copies(test.alone)
				paused := false
				for range 60 {
					time.Sleep(work)
					if !test.within {
						network.look(false)
					}
					copies(test.turns)
					paused = paused || network.paused.Load() > 0
				}
				require.Equal(t, test.paused, paused)
				require.Equal(t, test.paused, network.next.Load() > 0, "nobody was found")
			})
		})
	}
}

// pass moves the clock of the copies on, as if the goroutine that calls it had computed for so long. It
// holds the only slot, which is all the order that the others need; the race detector knows nothing of slots.
//
//go:norace
func (n *network) pass(d time.Duration) {
	n.began = n.began.Add(-d)
}

// Copies are not taken for a goroutine that computes, whether they take most of a slice for a turn or
// somebody else had most of one before their turn ended. One that does compute stops them if their turns are
// short, and only then.
//
// The turns only pass on the clock of the copies: if they took the time of the processor, whatever another
// process takes of it would count as computing, and the test would fail on a busy machine.
func TestEndBesideSlowCopies(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	require.True(t, Needed())
	const copies, turns = 4, 80
	for _, test := range []struct {
		name   string
		turn   time.Duration
		other  time.Duration // how long somebody else has the slot when a copy waits, at every eighth turn
		within time.Duration // and in the middle of a turn, as often
		paused bool
	}{
		{"long turns", slice * 90 / 100, slice * 85 / 100, slice * 85 / 100, false},
		{"long turns beside work", slice * 90 / 100, slice * 150 / 100, 0, false},
		{"short turns", slice * 15 / 100, slice * 85 / 100, slice * 85 / 100, false},
		{"short turns beside work", slice * 15 / 100, slice * 150 / 100, 0, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			network := anew()
			network.turn.Store(int64(test.turn))
			others := make(chan struct{}, copies*turns)
			go func() {
				for range others {
					network.pass(test.other)
				}
			}()
			var paused atomic.Int32
			var group sync.WaitGroup
			for range copies {
				group.Go(func() {
					for i := range turns {
						network.pass(test.turn)
						switch i % 8 {
						case 3:
							network.pass(test.within)
						case 7:
							others <- struct{}{}
						}
						End()
						if network.next.Load()-int64(time.Since(network.began)) > int64(2*interval) {
							paused.Add(1)
							anew()
						}
					}
				})
			}
			group.Wait()
			close(others)
			t.Logf("%d pauses in %d turns", paused.Load(), copies*turns)
			require.Equal(t, test.paused, paused.Load() > copies*turns/40)
		})
	}
}

// Go may get more slots, or lose them, while copies that began with one go on.
func TestEndWithChangingSlots(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	require.True(t, Needed())
	const copies = 16
	var ended atomic.Bool
	done := make(chan struct{}, copies)
	for range copies {
		go func() {
			for !ended.Load() {
				End()
			}
			done <- struct{}{}
		}()
	}
	for i := range 60 {
		runtime.GOMAXPROCS([]int{4, 1, 2, 1}[i%4])
		time.Sleep(5 * time.Millisecond)
	}
	ended.Store(true)
	deadline := time.After(10 * time.Second)
	for range copies {
		select {
		case <-done:
		case <-deadline:
			t.Fatal("a copy does not come back from the network")
		}
	}
}
