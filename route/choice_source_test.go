package route

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sourceURLTest is a URL test that spreads the devices, as the mode balance does: the member of a
// connection is the one of its source address, read where the balance reads it, in the context
// ChooseOutbound is called with. A connection whose address it does not find goes to shared.
type sourceURLTest struct {
	fakeURLTest
	members map[netip.Addr]adapter.Outbound
	shared  adapter.Outbound
}

func (g sourceURLTest) ChooseOutbound(ctx context.Context, network string) (context.Context, adapter.Outbound) {
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		if member, loaded := g.members[metadata.Source.Addr.Unmap()]; loaded {
			return ctx, member
		}
	}
	return ctx, g.shared
}

// chainRecorder is the connection manager of a router: it keeps the chain of each connection.
type chainRecorder struct {
	adapter.ConnectionManager
	chains map[string][]adapter.Outbound
}

func (r *chainRecorder) NewConnection(ctx context.Context, this N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.chains[N.NetworkTCP+" "+metadata.Source.AddrString()] = metadata.OutboundChain
	conn.Close()
}

func (r *chainRecorder) NewPacketConnection(ctx context.Context, this N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.chains[N.NetworkUDP+" "+metadata.Source.AddrString()] = metadata.OutboundChain
	conn.Close()
}

// The router asks a group that chooses the outbound of each connection with the source address of
// the connection in the context, for TCP and for UDP: without it a URL test in the mode balance takes
// all devices of the LAN for one (balanceKey), and all of them share one server. The context an
// inbound gives the router holds no address (tproxy, mixed, redirect, direct); the connection manager
// puts it in for the dial, after the group has chosen.
func TestRoutedConnectionChosenByItsSource(t *testing.T) {
	first, second, shared := fakeOutbound{typ: "vless"}, fakeOutbound{typ: "trojan"}, fakeOutbound{typ: "shadowsocks"}
	devices := map[string]adapter.Outbound{"192.168.1.2": first, "192.168.1.3": second, "fd00::2": second}
	members := make(map[netip.Addr]adapter.Outbound)
	for address, member := range devices {
		members[netip.MustParseAddr(address)] = member
	}
	group := sourceURLTest{fakeURLTest{fakeGroup{fakeOutbound{typ: "urltest"}, shared}}, members, shared}
	selector := fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, group}}
	var _ adapter.OutboundChooser = group
	for _, test := range []struct {
		name   string
		groups []adapter.Outbound
	}{
		{"URL test", []adapter.Outbound{group}},
		{"URL test in a selector", []adapter.Outbound{selector, group}},
	} {
		t.Run(test.name, func(t *testing.T) {
			router, output := newLoggedRouter(t)
			router.dnsTransport = fakeDNSTransportManager{}
			router.dns = fakeDNSRouter{}
			router.outbound = finalOutboundManager{final: test.groups[0]}
			recorder := &chainRecorder{chains: make(map[string][]adapter.Outbound)}
			router.connection = recorder
			for address := range devices {
				metadata := adapter.InboundContext{
					Inbound:     "tproxy-in",
					Source:      M.SocksaddrFrom(netip.MustParseAddr(address), 40000),
					Destination: M.ParseSocksaddr("203.0.113.5:443"),
				}
				conn, peer := net.Pipe()
				router.RouteConnectionEx(context.Background(), conn, metadata, nil)
				peer.Close()
				router.RoutePacketConnectionEx(context.Background(), closedPacketConn{}, metadata, nil)
			}
			for address, member := range devices {
				for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
					chain := recorder.chains[network+" "+address]
					require.Len(t, chain, len(test.groups)+1, output.String())
					assert.Equal(t, member.Type(), chain[len(chain)-1].Type(), "%s of %s: not the server of this device", network, address)
				}
			}
		})
	}
}
