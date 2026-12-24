//go:build go1.25 && badlinkname && with_utls

package vless

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/badtls"
	"github.com/sagernet/sing-vmess/vless"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// The switch of Vision under the read waiter that takes all records it finds: behind the last
// padded record the raw records of the inner connection wait in the same buffer and look like
// more of the outer connection.

const visionTestUser = "8b6f0f5e-2c43-4a61-9d0e-1f6f2a7c9b11"

type visionTestClient struct {
	name string
	new  func(conn net.Conn) aTLS.Conn
}

type visionUTLSConn struct{ *utls.UConn }

func (c visionUTLSConn) ConnectionState() tls.ConnectionState { return tls.ConnectionState{} }
func (c visionUTLSConn) Upstream() any                        { return c.UConn }
func (c visionUTLSConn) ReaderReplaceable() bool              { return true }

var visionTestClients = []visionTestClient{
	{"uTLS", func(conn net.Conn) aTLS.Conn {
		return visionUTLSConn{utls.UClient(conn, &utls.Config{InsecureSkipVerify: true}, utls.HelloGolang)}
	}},
	{"crypto/tls", func(conn net.Conn) aTLS.Conn {
		return tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
	}},
}

// visionTestQueue takes the records that the TLS connection of the server writes.
type visionTestQueue struct {
	net.Conn
	queued []byte
	shut   bool
}

func (q *visionTestQueue) Write(p []byte) (int, error) {
	if q.shut {
		q.queued = append(q.queued, p...)
		return len(p), nil
	}
	return q.Conn.Write(p)
}

func visionTestBlock(content []byte, command byte, padding int) []byte {
	block := []byte{command, byte(len(content) >> 8), byte(len(content)), byte(padding >> 8), byte(padding)}
	return append(append(block, content...), make([]byte, padding)...)
}

func visionTestRecord(content int) []byte {
	record := make([]byte, 5+content)
	rand.Read(record)
	copy(record, []byte{23, 3, 3, byte(content >> 8), byte(content)})
	return record
}

func visionTestServerHello() []byte {
	hello := make([]byte, 127)
	copy(hello, []byte{22, 3, 3, 0, 122, 2, 0, 0, 118, 3, 3})
	hello[43] = 32
	copy(hello[76:], []byte{0x13, 0x01, 0, 0, 46})
	copy(hello[90:], []byte{0, 43, 0, 2, 3, 4})
	return hello
}

type visionSwitchTest struct {
	certificate tls.Certificate
	client      visionTestClient
	command     byte // of the last padded block
	hold        bool
	contents    []int // of the raw records, a few short ones unless given
	readAhead   bool  // the large buffer is asked for before the switch
}

// run makes one connection. The server's bytes from the last padded record on are cut at cut,
// the second part follows when the first has been read. It returns how many bytes there are to
// cut, and what is wrong with the copy.
func (s visionSwitchTest) run(t *testing.T, cut int) (length int, wrong error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer clientConn.Close()
	clientConn.SetDeadline(time.Now().Add(10 * time.Second))
	serverConn, err := listener.Accept()
	require.NoError(t, err)
	defer serverConn.Close()

	var want []byte
	served := make(chan error, 1)
	go func() {
		served <- func() error {
			queue := &visionTestQueue{Conn: serverConn}
			server := tls.Server(queue, &tls.Config{Certificates: []tls.Certificate{s.certificate}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true})
			request, err := vless.ReadRequest(server)
			if err != nil {
				return err
			}
			if _, err = server.Read(make([]byte, 16384)); err != nil {
				return err
			}
			queue.shut = true
			hello, inner := visionTestServerHello(), visionTestRecord(100)
			server.Write(append(append([]byte{0, 0}, request.UUID[:]...), visionTestBlock(hello, 0, 900)...))
			switchAt := len(queue.queued)
			server.Write(visionTestBlock(inner, s.command, 60))
			want = append(hello, inner...)
			contents := s.contents
			if contents == nil {
				contents = []int{300, 64, 200, 20}
			}
			for _, content := range contents {
				record := visionTestRecord(content)
				want = append(want, record...)
				if s.command == 2 {
					queue.queued = append(queue.queued, record...)
				} else {
					server.Write(record)
				}
			}
			length = len(queue.queued) - switchAt
			if _, err = serverConn.Write(queue.queued[:switchAt+cut]); err != nil {
				return err
			}
			if cut > 0 {
				time.Sleep(time.Millisecond)
			}
			_, err = serverConn.Write(queue.queued[switchAt+cut:])
			serverConn.(*net.TCPConn).CloseWrite()
			return err
		}()
	}()

	client, err := vless.NewClient(visionTestUser, vless.FlowVision, logger.NOP())
	require.NoError(t, err)
	readWaitConn, err := badtls.NewReadWaitConn(s.client.new(clientConn))
	require.NoError(t, err)
	vision, err := client.DialEarlyConn(readWaitConn, M.ParseSocksaddr("test:443"))
	require.NoError(t, err)
	if s.readAhead {
		readWaitConn.(*badtls.ReadWaitConn).InitializeReadWaiter(N.ReadWaitOptions{IncreaseBuffer: true})
	}
	if !s.hold {
		readWaitConn.(*badtls.ReadWaitConn).SetReadHold(false)
	}
	_, err = vision.Write([]byte{22, 3, 1, 0, 3, 1, 0, 0})
	require.NoError(t, err)
	var got bytes.Buffer
	_, err = bufio.Copy(&got, vision)
	require.NoError(t, <-served)
	if err == nil && !bytes.Equal(got.Bytes(), want) {
		err = errors.New("other bytes")
	}
	return length, err
}

func newVisionSwitchCertificate(t *testing.T) tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Every byte from the last padded record to the end of the first raw ones is once the last of a
// read of the socket.
func TestVisionSwitchCutEverywhere(t *testing.T) {
	test := visionSwitchTest{certificate: newVisionSwitchCertificate(t), hold: true}
	for _, test.client = range visionTestClients {
		for _, test.command = range []byte{2, 1} {
			length, err := test.run(t, 0)
			require.NoError(t, err, "%s, command %d, in one piece", test.client.name, test.command)
			var broken []int
			for cut := 1; cut <= length; cut++ {
				if _, err = test.run(t, cut); err != nil {
					broken = append(broken, cut)
					t.Logf("%s, command %d, cut at %d of %d: %v", test.client.name, test.command, cut, length, err)
				}
			}
			require.Empty(t, broken)
			t.Logf("%s, command %d: %d places", test.client.name, test.command, length+1)
		}
	}
}

// Behind the switch waits more than the read buffer of the TLS connection holds, small or large,
// all of it looking like records of the outer connection.
func TestVisionSwitchLongTail(t *testing.T) {
	contents := make([]int, 30)
	for i := range contents {
		contents[i] = 16384
	}
	test := visionSwitchTest{certificate: newVisionSwitchCertificate(t), hold: true, contents: contents}
	r := mrand.New(mrand.NewPCG(1, 2))
	for _, test.client = range visionTestClients {
		for _, test.command = range []byte{2, 1} {
			for _, test.readAhead = range []bool{false, true} {
				length, err := test.run(t, 0)
				require.NoError(t, err, "%s, command %d, read ahead %v, in one piece", test.client.name, test.command, test.readAhead)
				for range 100 {
					cut := 1 + r.IntN(length)
					_, err = test.run(t, cut)
					require.NoError(t, err, "%s, command %d, read ahead %v, cut at %d of %d", test.client.name, test.command, test.readAhead, cut, length)
				}
			}
		}
	}
}

// Without the hold the read waiter runs past the switch: this is what the hold is for. crypto/tls
// gives one record for each call anyway.
func TestVisionSwitchWithoutHold(t *testing.T) {
	test := visionSwitchTest{certificate: newVisionSwitchCertificate(t), client: visionTestClients[0], command: 2}
	_, err := test.run(t, 0)
	require.Error(t, err, test.client.name)
	t.Log(test.client.name, ": ", err)
}
