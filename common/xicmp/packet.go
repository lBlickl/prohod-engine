package xicmp

import (
	"encoding/binary"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// The ICMP echo framing is Xray-core's (transport/internet/finalmask/xicmp): every echo
// request starts with the same 8-byte random client id, followed by the UDP datagram; the
// server's echo reply carries the datagram alone. An echo request that a plain responder
// merely echoes back therefore starts with the client id and is not taken for a reply.
const (
	// clientIDSize is the length of the client id that starts every echo request.
	clientIDSize = 8
	// echoHeaderSize is the length of an ICMP echo header: type, code, checksum, id, seq.
	echoHeaderSize = 8
	// maxICMPMessage is the largest ICMP message read (an IPv4 packet is at most 65535 bytes
	// and its header 20).
	maxICMPMessage = 65535
	// maxPayload is the largest UDP datagram one echo request can carry: an IPv4 packet of
	// at most 65535 bytes, less its 20-byte header, the 8-byte ICMP echo header and the
	// 8-byte client id. An IPv6 packet has room for a little more; the smaller limit is used
	// for both families.
	maxPayload = 65535 - 20 - echoHeaderSize - clientIDSize
)

// ICMP protocol numbers for icmp.ParseMessage (IANA ProtocolICMP and ProtocolIPv6ICMP).
const (
	protocolICMPv4 = 1
	protocolICMPv6 = 58
)

// marshalEcho builds one ICMP echo request of a family: type, code 0, id, seq and the data
// [client id][payload]. ICMPv4 gets its checksum here. ICMPv6 leaves the checksum zero for
// the kernel to fill in, as Xray does and as x/net/icmp's Message.Marshal does without a
// pseudo header.
func marshalEcho(isIPv4 bool, id int, seq int, clientID [clientIDSize]byte, payload []byte) []byte {
	message := make([]byte, echoHeaderSize+clientIDSize+len(payload))
	if isIPv4 {
		message[0] = byte(ipv4.ICMPTypeEcho)
	} else {
		message[0] = byte(ipv6.ICMPTypeEchoRequest)
	}
	binary.BigEndian.PutUint16(message[4:6], uint16(id))
	binary.BigEndian.PutUint16(message[6:8], uint16(seq))
	copy(message[echoHeaderSize:], clientID[:])
	copy(message[echoHeaderSize+clientIDSize:], payload)
	if isIPv4 {
		binary.BigEndian.PutUint16(message[2:4], checksum(message))
	}
	return message
}

// parseEchoReply parses one received ICMP message of a family and returns its echo body when
// it is an Echo Reply. Anything else (an Echo Request, an error message, a truncated or
// malformed message) is not a reply. It follows x/net/icmp's Message.Marshal and
// ParseMessage, which Xray's xicmp and the server also use.
func parseEchoReply(isIPv4 bool, message []byte) (*icmp.Echo, bool) {
	protocol := protocolICMPv6
	var replyType icmp.Type = ipv6.ICMPTypeEchoReply
	if isIPv4 {
		protocol = protocolICMPv4
		replyType = ipv4.ICMPTypeEchoReply
	}
	parsed, err := icmp.ParseMessage(protocol, message)
	if err != nil || parsed.Type != replyType {
		return nil, false
	}
	echo, ok := parsed.Body.(*icmp.Echo)
	if !ok {
		return nil, false
	}
	return echo, true
}

// checksum is the RFC 1071 one's complement sum of b, the ICMPv4 checksum. x/net/icmp's
// unexported checksum computes the same value (it reads the words as little-endian and stores
// the result byte-swapped, which is the big-endian checksum on the wire); this one is the
// plain form, so it can be tested against the RFC.
func checksum(b []byte) uint16 {
	var sum uint32
	for index := 0; index+1 < len(b); index += 2 {
		sum += uint32(b[index])<<8 | uint32(b[index+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
