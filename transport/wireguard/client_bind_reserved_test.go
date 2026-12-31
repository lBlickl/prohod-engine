package wireguard

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/internal/wireguardgo/conn"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
)

type memoryPacketConn struct {
	in  chan []byte
	out chan []byte
}

func (p *memoryPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	data := <-p.in
	n := copy(b, data)
	return n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, nil
}

func (p *memoryPacketConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	data := append([]byte(nil), b...)
	p.out <- data
	return len(data), nil
}

func (p *memoryPacketConn) Close() error                       { return nil }
func (p *memoryPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (p *memoryPacketConn) SetDeadline(t time.Time) error      { return nil }
func (p *memoryPacketConn) SetReadDeadline(t time.Time) error  { return nil }
func (p *memoryPacketConn) SetWriteDeadline(t time.Time) error { return nil }

type memoryBindDialer struct {
	pc *memoryPacketConn
}

func (d memoryBindDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, net.ErrClosed
}

func (d memoryBindDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.pc, nil
}

func netipMustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	addr, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

func TestClientBindPreservesAmneziaMagicWithoutReserved(t *testing.T) {
	pc := &memoryPacketConn{in: make(chan []byte, 2), out: make(chan []byte, 2)}
	bind := NewClientBind(context.Background(), log.NewNOPFactory().NewLogger("test"), memoryBindDialer{pc: pc}, M.Socksaddr{Addr: netipMustAddr(t, "127.0.0.1"), Port: 443}, [3]uint8{})
	fns, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()

	packet := []byte{0x00, 0x11, 0x22, 0x33, 0x04, 0x05}
	pc.in <- append([]byte(nil), packet...)
	buffers := [][]byte{make([]byte, 64)}
	sizes := []int{0}
	endpoints := []conn.Endpoint{nil}
	count, err := fns[0](buffers, sizes, endpoints)
	if err != nil || count != 1 {
		t.Fatalf("receive: count=%d err=%v", count, err)
	}
	if string(buffers[0][:sizes[0]]) != string(packet) {
		t.Fatalf("magic header changed on receive: %x", buffers[0][:sizes[0]])
	}

	ep, err := bind.ParseEndpoint("127.0.0.1:443")
	if err != nil {
		t.Fatal(err)
	}
	if err = bind.Send([][]byte{append([]byte(nil), packet...)}, ep, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case sent := <-pc.out:
		if string(sent) != string(packet) {
			t.Fatalf("magic header changed on send: %x", sent)
		}
	case <-time.After(time.Second):
		t.Fatal("no packet written")
	}

	bind.SetReservedForEndpoint(netip.AddrPortFrom(netipMustAddr(t, "127.0.0.1"), 443), [3]uint8{9, 8, 7})
	if !bind.hasReserved() {
		t.Fatal("expected reserved to be configured")
	}
}
