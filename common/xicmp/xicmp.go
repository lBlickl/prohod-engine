// Package xicmp carries the QUIC socket of Hysteria and Hysteria 2 over ICMP echo requests and
// replies: Xray-core's finalmask "xicmp" mask (transport/internet/finalmask/xicmp). Only the
// UDP connection the QUIC stack opens for the server goes through ICMP; everything else the
// outbound dials keeps its transport.
//
// The framing is Xray's: an echo request carries [8-byte random client id][UDP datagram] and
// the server answers with an echo reply that carries the datagram alone. The client id starts
// every request, so a plain ICMP responder that echoes the request data back is told from the
// server: its replies start with the client id and are dropped. The client also takes only the
// replies that come from the configured target IPs, and on a raw socket only those whose echo
// id is its own (a ping socket is matched by the kernel, which rewrites the echo id to the
// socket's own).
//
// Adapted from Xray-core's xicmp client (transport/internet/finalmask/xicmp/client.go and
// config.go, MPL-2.0): the echo framing, the 8-byte client id, the filtering and the
// dgram/raw socket choice are its. On top of Xray, the engine falls back to the raw socket of
// a family when its ping socket cannot be opened: dgram: true is what subscriptions carry,
// and OpenWrt with ping_group_range "1 0" refuses ping sockets even to root. The client here
// is a net.Conn with read and write deadlines for quic-go, and has no server side: the server
// is an Xray-core inbound with the same mask.
package xicmp

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// config is one validated xicmp mask.
type config struct {
	// dgram: try the ping socket ("udp4"/"udp6") of a family first and fall back to its raw
	// socket ("ip4:icmp"/"ip6:ipv6-icmp") when it cannot be opened.
	dgram bool
	// ips: literal target IPs, tried round-robin. Empty: the IP of the destination.
	ips []netip.Addr
}

// WrapDialer returns base with the UDP masks of the finalmask put on its UDP connections: a
// UDP dial ("udp", "udp4", "udp6") becomes an ICMP echo connection to the configured targets.
// base itself is returned when the mask has no UDP entry, and ListenPacket and every other
// network stay base's.
//
// The UDP list is validated here, so a bad mask fails the outbound instead of letting it go
// unmasked: an unsupported mask type, more than one mask, or an ip that is not a literal
// unicast IP address is an error. A domain destination without ips is an error at dial time,
// as in Xray (the mask cannot resolve it).
func WrapDialer(base N.Dialer, mask *option.FinalMaskOptions) (N.Dialer, error) {
	if mask == nil || len(mask.UDP) == 0 {
		return base, nil
	}
	if base == nil {
		return nil, E.New("finalmask.udp: no dialer to wrap")
	}
	config, err := parseConfig(mask.UDP)
	if err != nil {
		return nil, err
	}
	return &dialer{base: base, config: config}, nil
}

// parseConfig reads the UDP mask list: exactly one "xicmp" mask.
func parseConfig(masks []option.FinalMaskUDPOptions) (config, error) {
	if len(masks) == 0 {
		return config{}, E.New("finalmask.udp: no UDP mask")
	}
	if len(masks) > 1 {
		// Xray chains its masks; a chain of the one mask there is would be ICMP inside ICMP,
		// which is not a thing, and any other mask is unsupported anyway. Do not guess.
		return config{}, E.New("finalmask.udp: only one UDP mask is supported, got ", len(masks))
	}
	mask := masks[0]
	if kind := strings.ToLower(strings.TrimSpace(mask.Type)); kind != "xicmp" {
		return config{}, E.New("finalmask.udp[0]: the mask ", strconv.Quote(mask.Type), " is not supported (only xicmp)")
	}
	parsed := config{dgram: mask.Dgram}
	seen := make(map[netip.Addr]struct{}, len(mask.IPs))
	for index, value := range mask.IPs {
		ip, err := parseTarget(value)
		if err != nil {
			return config{}, E.Cause(err, "finalmask.udp[0].ips[", index, "]")
		}
		if _, duplicate := seen[ip]; duplicate {
			continue
		}
		seen[ip] = struct{}{}
		parsed.ips = append(parsed.ips, ip)
	}
	return parsed, nil
}

// parseTarget reads one configured target: a literal IP address, optionally with a zone (for
// a link-local IPv6 address). A host name, a CIDR, the unspecified address and a multicast
// address are not targets.
func parseTarget(value string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, E.Cause(err, strconv.Quote(value), " is not a literal IP address")
	}
	return validateTarget(ip)
}

// validateTarget normalizes a target address and refuses the addresses an echo request
// cannot go to.
func validateTarget(ip netip.Addr) (netip.Addr, error) {
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return netip.Addr{}, E.New("the unspecified address ", ip, " is not a target")
	}
	if ip.IsMulticast() {
		return netip.Addr{}, E.New("the multicast address ", ip, " is not a target")
	}
	return ip, nil
}

// dialer is base with xicmp on its UDP dials.
type dialer struct {
	base   N.Dialer
	config config
	// open opens one ICMP socket of a family. nil: openICMPSocket; the tests inject a fake.
	open socketOpener
}

var _ N.Dialer = (*dialer)(nil)

// DialContext turns a UDP dial into an xicmp connection. "udp4" and "udp6" restrict the
// targets to that family; every non-UDP network is base's.
func (d *dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if !strings.HasPrefix(network, "udp") {
		return d.base.DialContext(ctx, network, destination)
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	targets, err := d.targets(network, destination)
	if err != nil {
		return nil, err
	}
	open := d.open
	if open == nil {
		open = openICMPSocket
	}
	clientID, err := newClientID()
	if err != nil {
		return nil, E.Cause(err, "xicmp: generate client id")
	}
	conn, err := newConnWith(open, targets, d.config.dgram, clientID, newEchoID())
	if err != nil {
		return nil, err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return conn, nil
}

// ListenPacket is base's. A packet connection is not connected to one server, and the QUIC
// socket of a realm (which is opened this way and punches through STUN) is not a connected
// echo connection: the direct QUIC socket is a DialContext.
func (d *dialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.base.ListenPacket(ctx, destination)
}

// targets resolves the target IPs of one dial: the configured ips in order, restricted to the
// family the network asks for; or, when none are configured, the destination IP. A domain
// destination with no ips is an error, as in Xray's xicmp client.
func (d *dialer) targets(network string, destination M.Socksaddr) ([]netip.Addr, error) {
	family := networkFamily(network)
	if len(d.config.ips) > 0 {
		targets := make([]netip.Addr, 0, len(d.config.ips))
		for _, ip := range d.config.ips {
			if family != familyAny && familyOf(ip) != family {
				continue
			}
			targets = append(targets, ip)
		}
		if len(targets) == 0 {
			return nil, E.New("xicmp: the configured ips have no address of the family of ", network)
		}
		return targets, nil
	}
	if destination.IsDomain() {
		return nil, E.New("xicmp: destination ", destination.Fqdn, " is a domain and no ips are configured")
	}
	if !destination.Addr.IsValid() {
		return nil, E.New("xicmp: invalid destination")
	}
	target, err := validateTarget(destination.Addr)
	if err != nil {
		return nil, E.Cause(err, "xicmp: destination ", destination.Addr)
	}
	if family != familyAny && familyOf(target) != family {
		return nil, E.New("xicmp: destination ", target, " is not an address of the family of ", network)
	}
	return []netip.Addr{target}, nil
}

// networkFamily is the family a UDP network restricts the targets to: none for "udp", IPv4 for
// "udp4", IPv6 for "udp6".
func networkFamily(network string) addressFamily {
	switch network {
	case "udp4":
		return familyIPv4
	case "udp6":
		return familyIPv6
	default:
		return familyAny
	}
}
