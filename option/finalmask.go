package option

// FinalMaskOptions are the masks put on the connections an outbound opens itself, as Xray's
// finalmask (streamSettings.finalmask) puts them: they change how the bytes go over the wire,
// not the bytes. Only the masks the server does not see are taken: "fragment" for the TCP
// connections and "xicmp" for the UDP (QUIC) sockets of Hysteria and Hysteria 2. The TCP list
// is chained as Xray chains it: the first mask takes the writes first, the last one is nearest
// to the socket. The UDP list is not chained and holds at most one mask.
type FinalMaskOptions struct {
	TCP []FinalMaskTCPOptions `json:"tcp,omitempty"`
	UDP []FinalMaskUDPOptions `json:"udp,omitempty"`
}

// FinalMaskUDPOptions is one mask of the UDP list. "xicmp" is Xray's xicmp mask
// (transport/internet/finalmask/xicmp of Xray-core): the QUIC socket of a Hysteria or
// Hysteria 2 outbound carries its datagrams in ICMP echo requests instead of UDP ones, as
// [8-byte client id][datagram], and the server answers with an echo reply that carries the
// datagram alone. Only Hysteria and Hysteria 2 use the list; the masks of other outbounds'
// UDP sockets do nothing. The flat shape is the router's:
//
//	{"udp":[{"type":"xicmp","dgram":true,"ips":["203.0.113.7"]}]}
//
// dgram uses the unprivileged ICMP ping sockets ("udp4"/"udp6"); when one cannot be opened
// the engine falls back to a raw ICMP socket of the same family ("ip4:icmp"/"ip6:ipv6-icmp"),
// which needs the privilege to open it. ips are the literal (unicast) IP addresses the echo
// requests go to, the server's normally, tried round-robin; when empty the destination
// address of the outbound is the target, and it must then be an IP address, not a domain.
type FinalMaskUDPOptions struct {
	Type  string   `json:"type"`
	Dgram bool     `json:"dgram,omitempty"`
	IPs   []string `json:"ips,omitempty"`
}

// FinalMaskTCPOptions is one mask of the TCP list. "fragment" is Xray's fragment mask
// (transport/internet/finalmask/fragment of Xray-core):
//
//   - packets "tlshello": the first write, when it is a whole TLS record of the handshake
//     (the ClientHello), is cut into TLS records of the lengths below; with a single delay
//     of 0 the records go out in one write, otherwise each in a write of its own, the delay
//     after it.
//   - packets "N-M": the writes N to M of the connection (from 1) are cut into pieces of the
//     lengths below, each a write of its own; "" cuts every write.
//
// length or lengths (a range per piece, the last one for the rest) are required; delay or
// delays are milliseconds (none: 0); max_split bounds the number of pieces (0: none), the
// last piece takes what remains. A range is "from-to", a number, or {"from", "to"}.
type FinalMaskTCPOptions struct {
	Type     string            `json:"type"`
	Packets  string            `json:"packets,omitempty"`
	Length   *V2RayXHTTPRange  `json:"length,omitempty"`
	Lengths  []V2RayXHTTPRange `json:"lengths,omitempty"`
	Delay    *V2RayXHTTPRange  `json:"delay,omitempty"`
	Delays   []V2RayXHTTPRange `json:"delays,omitempty"`
	MaxSplit *V2RayXHTTPRange  `json:"max_split,omitempty"`
}
