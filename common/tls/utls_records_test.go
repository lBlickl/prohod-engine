//go:build with_utls

package tls

import (
	"context"
	stdtls "crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

type recordedConn struct {
	net.Conn
	written []byte
}

func (c *recordedConn) Write(b []byte) (int, error) {
	c.written = append(c.written, b...)
	return c.Conn.Write(b)
}

// applicationRecords are the lengths of the records of the encrypted part, as their
// headers say them.
func (c *recordedConn) applicationRecords(t *testing.T) (lengths []int) {
	for data := c.written; len(data) > 0; {
		require.GreaterOrEqual(t, len(data), 5)
		length := int(data[3])<<8 | int(data[4])
		require.GreaterOrEqual(t, len(data), 5+length)
		if data[0] == 23 {
			lengths = append(lengths, length)
		}
		data = data[5+length:]
	}
	return
}

// What follows the hello is the browser's as well: the records of an upload are full from
// the first one, and a connection behind a hello of the Chrome family ends without an
// alert. The half close is told to the server behind every hello.
func TestNewUClientRecordsAndEnd(t *testing.T) {
	const (
		fullRecord = 16384 + 1 + 16
		alert      = 2 + 1 + 16
		size       = 3*16384 + 1000
	)
	require.True(t, endsWithoutAlert(utls.Hello360_Auto), "a Chromium browser, its hello without TLS 1.3")
	certificate := handshakeCertificate(t)
	for name, withoutAlert := range map[string]bool{
		"chrome": true, "edge": true, "edge159": true, "qq": true,
		"firefox": false, "safari": false, "ios": false, "randomized": false,
	} {
		for _, half := range []bool{false, true} {
			label := name + "/close"
			if half {
				label = name + "/half close"
			}
			t.Run(label, func(t *testing.T) {
				id, err := uTLSClientHelloID(name)
				require.NoError(t, err)
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer listener.Close()
				type result struct {
					n   int
					err error
				}
				done := make(chan result, 1)
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						done <- result{err: err}
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					server := stdtls.Server(conn, &stdtls.Config{Certificates: []stdtls.Certificate{certificate}, MinVersion: stdtls.VersionTLS13})
					data, err := io.ReadAll(server)
					done <- result{len(data), err}
				}()
				raw, err := net.Dial("tcp", listener.Addr().String())
				require.NoError(t, err)
				defer raw.Close()
				raw.SetDeadline(time.Now().Add(10 * time.Second))
				conn := &recordedConn{Conn: raw}
				uConn, err := newUClient(conn, &utls.Config{ServerName: "example.org", InsecureSkipVerify: true}, id, suitesOfFingerprint, false)
				require.NoError(t, err)
				require.NoError(t, uConn.HandshakeContext(context.Background()))
				_, err = uConn.Write(make([]byte, size))
				require.NoError(t, err)
				if half {
					require.NoError(t, uConn.CloseWrite())
				} else {
					require.NoError(t, uConn.Close())
				}
				served := <-done
				// crypto/tls takes a FIN between two records for the end, as Chrome's
				// servers have to
				require.NoError(t, served.err)
				require.Equal(t, size, served.n)
				records := conn.applicationRecords(t)
				expected := []int{fullRecord, fullRecord, fullRecord, 1000 + 1 + 16}
				if half || !withoutAlert {
					expected = append(expected, alert)
				}
				// after the Finished of the client, the first of them
				require.Equal(t, expected, records[1:])
			})
		}
	}
}
