package listener

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	sBufio "github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The room of the next read: doubled by a full read, halved only after a row of sparse ones.
func TestUDPInputBatch(t *testing.T) {
	t.Parallel()
	batch := udpInputBatch{size: udpInputBatchMin}
	require.False(t, batch.next(1))
	require.Equal(t, udpInputBatchMin, batch.size)
	for size := udpInputBatchMin * 2; size <= sBufio.DefaultPacketReadBatchSize; size *= 2 {
		require.True(t, batch.next(batch.size))
		require.Equal(t, size, batch.size)
	}
	require.Equal(t, sBufio.DefaultPacketReadBatchSize, batch.size)
	require.False(t, batch.next(batch.size))
	require.Equal(t, sBufio.DefaultPacketReadBatchSize, batch.size)
	// a stream that fills more than a quarter now and then keeps the room
	for range 10 {
		for range udpInputBatchSparse - 1 {
			require.False(t, batch.next(1))
		}
		require.False(t, batch.next(batch.size/2))
	}
	require.Equal(t, sBufio.DefaultPacketReadBatchSize, batch.size)
	// a quiet one gives it back step by step, down to the least
	reads := 0
	for batch.size > udpInputBatchMin {
		batch.next(1)
		reads++
	}
	require.Equal(t, 4*udpInputBatchSparse, reads)
	for range 2 * udpInputBatchSparse {
		require.False(t, batch.next(0))
	}
	require.Equal(t, udpInputBatchMin, batch.size)
}

type testBatchHandler struct {
	access  sync.Mutex
	first   chan struct{}
	release chan struct{}
	numbers []uint32
	sizes   []int
}

func (h *testBatchHandler) NewPacket(buffer *buf.Buffer, source M.Socksaddr) {
	panic("not a batch")
}

func (h *testBatchHandler) NewPacketBatch(buffers []*buf.Buffer, sources []M.Socksaddr) {
	h.access.Lock()
	h.sizes = append(h.sizes, len(buffers))
	for _, buffer := range buffers {
		h.numbers = append(h.numbers, binary.BigEndian.Uint32(buffer.Bytes()))
	}
	first := len(h.sizes) == 1
	h.access.Unlock()
	buf.ReleaseMulti(buffers)
	if first {
		close(h.first)
		<-h.release
	}
}

func (h *testBatchHandler) count() int {
	h.access.Lock()
	defer h.access.Unlock()
	return len(h.numbers)
}

// Packets that came while the listener was busy are more than its small first reads take:
// they are read in order and none is lost while the room grows.
func TestListenerBatchGrows(t *testing.T) {
	t.Parallel()
	const packets = 150 // within what the socket holds unread
	listenAddr := badoption.Addr(netip.AddrFrom4([4]byte{127, 0, 0, 1}))
	handler := &testBatchHandler{first: make(chan struct{}), release: make(chan struct{})}
	listener := New(Options{
		Context:       context.Background(),
		Logger:        log.NewNOPFactory().NewLogger("test"),
		Network:       []string{N.NetworkUDP},
		Listen:        option.ListenOptions{Listen: &listenAddr},
		PacketHandler: handler,
	})
	require.NoError(t, listener.Start())
	defer listener.Close()
	conn, err := net.DialUDP("udp4", nil, listener.UDPConn().LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer conn.Close()
	send := func(number int) {
		_, err := conn.Write(binary.BigEndian.AppendUint32(nil, uint32(number)))
		require.NoError(t, err)
	}
	send(0)
	select {
	case <-handler.first:
	case <-time.After(testWait):
		t.Fatal("the first packet did not arrive")
	}
	for number := 1; number < packets; number++ {
		send(number)
	}
	close(handler.release)
	require.Eventually(t, func() bool { return handler.count() == packets }, testWait, 5*time.Millisecond)
	handler.access.Lock()
	defer handler.access.Unlock()
	for number, got := range handler.numbers {
		require.Equal(t, uint32(number), got)
	}
	require.Equal(t, []int{1, 4, 8, 16, 32, 64, 25}, handler.sizes)
}
