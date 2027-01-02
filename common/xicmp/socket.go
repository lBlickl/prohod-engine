package xicmp

import (
	"net"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/net/icmp"
)

// addressFamily is the family of one ICMP socket.
type addressFamily uint8

const (
	// familyAny is the zero value: no family restriction ("udp").
	familyAny addressFamily = iota
	familyIPv4
	familyIPv6
)

func (f addressFamily) String() string {
	switch f {
	case familyIPv4:
		return "ICMPv4"
	case familyIPv6:
		return "ICMPv6"
	default:
		return "ICMP"
	}
}

// familyOf is the family of a validated target address.
func familyOf(ip netip.Addr) addressFamily {
	if ip.Is4() {
		return familyIPv4
	}
	return familyIPv6
}

// echoSocket is one ICMP socket of a family: a ping socket ("udp4"/"udp6") or a raw socket
// ("ip4:icmp"/"ip6:ipv6-icmp"). A connection has one per family of its targets; the tests
// have a fake one.
type echoSocket interface {
	// raw reports whether the socket is a raw one. A raw socket sees every echo reply the
	// host receives, so replies have to be filtered by echo id; a ping socket is matched by
	// the kernel and the id in the reply is the kernel's, not the one sent.
	raw() bool
	// writeEcho sends one complete ICMP echo message to target.
	writeEcho(message []byte, target netip.Addr) error
	// readEcho reads one ICMP message and the address it came from.
	readEcho(message []byte) (int, net.Addr, error)
	// setWriteDeadline sets the deadline of writes only.
	setWriteDeadline(t time.Time) error
	close() error
	localAddr() net.Addr
}

// icmpSocket is an echoSocket over a net.PacketConn: *icmp.PacketConn in the engine, a fake in
// the test of the open fallback.
type icmpSocket struct {
	socket net.PacketConn
	dgram  bool
}

var _ echoSocket = (*icmpSocket)(nil)

func (s *icmpSocket) raw() bool { return !s.dgram }

// writeEcho sends the message to target. A ping socket takes a UDP address as the
// destination of what is on the wire an ICMP request; a raw socket an IP address (x/net/icmp's
// WriteTo).
func (s *icmpSocket) writeEcho(message []byte, target netip.Addr) error {
	var destination net.Addr = &net.IPAddr{IP: target.AsSlice(), Zone: target.Zone()}
	if s.dgram {
		destination = &net.UDPAddr{IP: target.AsSlice(), Zone: target.Zone()}
	}
	_, err := s.socket.WriteTo(message, destination)
	return err
}

func (s *icmpSocket) readEcho(message []byte) (int, net.Addr, error) {
	return s.socket.ReadFrom(message)
}

func (s *icmpSocket) setWriteDeadline(t time.Time) error { return s.socket.SetWriteDeadline(t) }

func (s *icmpSocket) close() error { return s.socket.Close() }

func (s *icmpSocket) localAddr() net.Addr { return s.socket.LocalAddr() }

// socketOpener opens the echo socket of one family; newConnWith takes it, so the tests can
// put fakes behind the connection.
type socketOpener func(family addressFamily, dgram bool) (echoSocket, error)

// listenICMP is the listen function of the real opener: icmp.ListenPacket, or a fake in the
// tests of the ping socket fallback.
type listenICMP func(network, address string) (net.PacketConn, error)

func listenPacket(network, address string) (net.PacketConn, error) {
	return icmp.ListenPacket(network, address)
}

// pingListen is the listen network and address of the unprivileged ping socket of a family,
// those Xray's xicmp client opens for dgram: true.
func pingListen(family addressFamily) (network, address string) {
	if family == familyIPv4 {
		return "udp4", "0.0.0.0"
	}
	return "udp6", "::"
}

// rawListen is the listen network and address of the raw ICMP socket of a family, those
// Xray's client opens for dgram: false.
func rawListen(family addressFamily) (network, address string) {
	if family == familyIPv4 {
		return "ip4:icmp", "0.0.0.0"
	}
	return "ip6:ipv6-icmp", "::"
}

// openICMPSocket opens the ICMP socket of a target family at dial time.
func openICMPSocket(family addressFamily, dgram bool) (echoSocket, error) {
	return openICMPSocketWith(listenPacket, family, dgram)
}

// openICMPSocketWith opens the socket of a family. With dgram the ping socket is tried first
// and, when it cannot be opened, the raw socket of the family is tried instead: a dgram: true
// mask still works where ping sockets are refused (OpenWrt with ping_group_range "1 0", where
// even root gets EPERM) or absent, as long as raw ICMP is allowed. Without dgram the raw
// socket is the only one tried. The fallback is per family, so one family's ping socket being
// refused does not cost the other its ping socket.
func openICMPSocketWith(listen listenICMP, family addressFamily, dgram bool) (echoSocket, error) {
	if dgram {
		network, address := pingListen(family)
		socket, pingErr := listen(network, address)
		if pingErr == nil {
			return &icmpSocket{socket: socket, dgram: true}, nil
		}
		rawSocket, rawErr := listenRawSocket(listen, family)
		if rawErr == nil {
			return rawSocket, nil
		}
		return nil, E.Cause(E.Errors(
			E.Cause(pingErr, "ping socket ", network),
			rawErr,
		), "no ", family, " socket")
	}
	return listenRawSocket(listen, family)
}

// listenRawSocket opens the raw ICMP socket of a family.
func listenRawSocket(listen listenICMP, family addressFamily) (echoSocket, error) {
	network, address := rawListen(family)
	socket, err := listen(network, address)
	if err != nil {
		return nil, E.Cause(err, "raw socket ", network)
	}
	return &icmpSocket{socket: socket, dgram: false}, nil
}
