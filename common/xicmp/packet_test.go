package xicmp

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// testClientID is the fixed client id of the tests.
func testClientID() [clientIDSize]byte {
	return [clientIDSize]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
}

// checksumValid reports whether the ICMPv4 checksum of a message covers it: the one's
// complement sum of all of it, checksum included, must be 0xffff.
func checksumValid(message []byte) bool {
	var sum uint32
	for index := 0; index+1 < len(message); index += 2 {
		sum += uint32(message[index])<<8 | uint32(message[index+1])
	}
	if len(message)%2 == 1 {
		sum += uint32(message[len(message)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return sum == 0xffff
}

// testMessage is one ICMP echo message of a family built with x/net/icmp, as the Xray server
// and the fake peer of the tests build them.
func testMessage(t *testing.T, isIPv4 bool, typ icmp.Type, id int, seq int, data []byte) []byte {
	t.Helper()
	message, err := (&icmp.Message{Type: typ, Body: &icmp.Echo{ID: id, Seq: seq, Data: data}}).Marshal(nil)
	require.NoError(t, err)
	return message
}

// testReply is the server's answer to a request: an Echo Reply carrying the datagram alone,
// with the echo id and sequence of the request (the kernel's id for a ping socket).
func testReply(t *testing.T, isIPv4 bool, id int, seq int, datagram []byte) []byte {
	t.Helper()
	var typ icmp.Type = ipv6.ICMPTypeEchoReply
	if isIPv4 {
		typ = ipv4.ICMPTypeEchoReply
	}
	return testMessage(t, isIPv4, typ, id, seq, datagram)
}

// marshalEcho writes exactly what x/net/icmp's Message.Marshal writes for the same request,
// the checksum of ICMPv4 included. The server parses the request with x/net, so this is the
// framing it expects.
func TestMarshalEchoMatchesXNet(t *testing.T) {
	clientID := testClientID()
	for _, isIPv4 := range []bool{true, false} {
		for _, payload := range [][]byte{nil, []byte("datagram"), {0x00, 0xff, 0x7f}} {
			var typ icmp.Type = ipv6.ICMPTypeEchoRequest
			if isIPv4 {
				typ = ipv4.ICMPTypeEcho
			}
			data := append(append([]byte(nil), clientID[:]...), payload...)
			expected := testMessage(t, isIPv4, typ, 0x1234, 0xabcd, data)
			actual := marshalEcho(isIPv4, 0x1234, 0xabcd, clientID, payload)
			require.Equal(t, expected, actual, "ipv4=%v payload=%x", isIPv4, payload)
			if isIPv4 {
				require.True(t, checksumValid(actual), "the ICMPv4 checksum of the request")
			} else {
				// ICMPv6 leaves the checksum to the kernel, as Xray and x/net/icmp do.
				require.Equal(t, []byte{0, 0}, actual[2:4])
			}
		}
	}
}

func TestChecksum(t *testing.T) {
	// [0x0800, 0x0000, 0x0001, 0x0001, 0xaabb] sums to 0xb2bd; its complement is 0x4d42.
	message := []byte{0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0xaa, 0xbb}
	require.Equal(t, uint16(0x4d42), checksum(message))
	require.Equal(t, uint16(0xffff), checksum([]byte{0, 0}), "the complement of a zero sum")
	// an odd length pads its last byte on the left
	require.Equal(t, uint16(0xfbfd), checksum([]byte{0x01, 0x02, 0x03}))
	// written big-endian into the message, the checksum makes the sum 0xffff
	message[2], message[3] = byte(checksum(message)>>8), byte(checksum(message))
	require.True(t, checksumValid(message))
	// one flipped bit breaks it
	message[9] ^= 1
	require.False(t, checksumValid(message))
}

func TestParseEchoReply(t *testing.T) {
	for _, isIPv4 := range []bool{true, false} {
		var requestType icmp.Type = ipv6.ICMPTypeEchoRequest
		if isIPv4 {
			requestType = ipv4.ICMPTypeEcho
		}
		reply := testReply(t, isIPv4, 7, 9, []byte("payload"))
		echo, ok := parseEchoReply(isIPv4, reply)
		require.True(t, ok, "ipv4=%v", isIPv4)
		require.Equal(t, 7, echo.ID)
		require.Equal(t, 9, echo.Seq)
		require.Equal(t, []byte("payload"), echo.Data)

		request := testMessage(t, isIPv4, requestType, 7, 9, []byte("request"))
		_, ok = parseEchoReply(isIPv4, request)
		require.False(t, ok, "an Echo Request is not a reply (ipv4=%v)", isIPv4)

		// the other family's reply is not a reply of this family
		_, ok = parseEchoReply(!isIPv4, reply)
		require.False(t, ok, "a reply of the other family (ipv4=%v)", isIPv4)
	}
	_, ok := parseEchoReply(true, []byte{byte(ipv4.ICMPTypeEcho)})
	require.False(t, ok, "a truncated message")
	_, ok = parseEchoReply(false, nil)
	require.False(t, ok, "an empty message")
}
