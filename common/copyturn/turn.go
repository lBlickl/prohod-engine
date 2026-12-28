// Package copyturn lets a goroutine that copies much data end its turn in the network when Go has
// one slot for goroutines (podkop-engine).
//
// On a machine with one processor the scheduler asks the network for readable sockets only when no
// goroutine can run. A copy that finds data at every read never waits, so nobody learns that a small
// question on another connection is there until the runtime's watchdog asks, 10 ms after the last
// time, and the answer waits in the same way. runtime.Gosched does not help: the scheduler takes the
// copy up again before it asks the network. So the copy itself waits in the network, for an eventfd
// that is readable already: the scheduler has to ask, and finds whatever else is readable.
//
// Two slots would do it as well, because a thread of its own would wait in the network then. But it
// takes up each packet at once, and what works in batches (the frames of XHTTP) loses them.
package copyturn
