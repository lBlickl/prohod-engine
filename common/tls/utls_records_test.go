//go:build with_utls

package tls

import (
	"context"
	stdtls "crypto/tls"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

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

func (c *recordedConn) Upstream() any {
	return c.Conn
}

// withoutHalfClose hides that the connection below can be half closed.
type withoutHalfClose struct {
	net.Conn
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
// alert. The half close of the library alone is an alert behind every hello.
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

// The half close of a connection made with a configuration: behind a hello of the Chrome family
// no alert is seen, the FIN tells it, and the download goes on after it; behind the others, and
// where the connection below cannot be half closed, the alert tells it.
func TestUTLSHalfClose(t *testing.T) {
	const (
		alert    = 2 + 1 + 16
		upload   = 1000
		download = 300000
	)
	certificate := handshakeCertificate(t)
	for _, test := range []struct {
		fingerprint string
		opaque      bool
		alert       bool
	}{
		{fingerprint: "chrome"},
		{fingerprint: "edge"},
		{fingerprint: "chrome", opaque: true, alert: true},
		{fingerprint: "firefox", alert: true},
		{fingerprint: "safari", alert: true},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				done <- err
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			server := stdtls.Server(conn, &stdtls.Config{Certificates: []stdtls.Certificate{certificate}, MinVersion: stdtls.VersionTLS13})
			data, err := io.ReadAll(server)
			if err == nil && len(data) != upload {
				err = io.ErrUnexpectedEOF
			}
			if err == nil {
				_, err = server.Write(make([]byte, download))
			}
			if err == nil {
				err = server.CloseWrite()
			}
			done <- err
		}()
		raw, err := net.Dial("tcp", listener.Addr().String())
		require.NoError(t, err)
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		below := &recordedConn{Conn: raw}
		if test.opaque {
			below.Conn = &withoutHalfClose{raw}
		}
		id, err := uTLSClientHelloID(test.fingerprint)
		require.NoError(t, err)
		config := &UTLSClientConfig{ctx: context.Background(), config: &utls.Config{ServerName: "example.org", InsecureSkipVerify: true}, id: id, order: suitesOfFingerprint}
		conn, err := config.Client(below)
		require.NoError(t, err)
		require.NoError(t, conn.HandshakeContext(context.Background()))
		_, err = conn.Write(make([]byte, upload))
		require.NoError(t, err)
		duplex, isDuplex := N.UnwrapWriter(conn).(N.WriteCloser)
		require.True(t, isDuplex)
		require.NoError(t, duplex.CloseWrite())
		received, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.Len(t, received, download)
		require.NoError(t, <-done)
		require.NoError(t, conn.Close())
		records := below.applicationRecords(t)
		require.Equal(t, test.alert, records[len(records)-1] == alert, "%+v: %v", test, records)
		listener.Close()
	}
}

// tunnelOutbound is a detour whose connections end as those over REALITY do: a half close of
// them is a Close. directTunnelOutbound is a direct outbound, its connection a socket.
type tunnelOutbound struct {
	adapter.Outbound
	dialed *recordedConn
}

type directTunnelOutbound struct {
	tunnelOutbound
}

func (o *directTunnelOutbound) IsEmpty() bool {
	return false
}

func (o *directTunnelOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := net.Dial("tcp", destination.String())
	o.dialed = &recordedConn{Conn: conn}
	return o.dialed, err
}

type tunnelConn struct {
	*recordedConn
}

func (c tunnelConn) CloseWrite() error {
	return c.Close()
}

func (o *tunnelOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := net.Dial("tcp", destination.String())
	o.dialed = &recordedConn{Conn: conn}
	return tunnelConn{o.dialed}, err
}

// Inside the connection of another outbound the half close is the alert behind every hello: the
// outbound's own half close would end the download with the upload.
func TestUTLSHalfCloseThroughDetour(t *testing.T) {
	const (
		alert    = 2 + 1 + 16
		upload   = 1000
		download = 300000
	)
	certificate := handshakeCertificate(t)
	proxy, direct := &tunnelOutbound{}, &directTunnelOutbound{}
	outbounds := detourOutbounds{outbounds: map[string]adapter.Outbound{"proxy": proxy, "direct": direct}}
	for _, test := range []struct {
		detour string
		alert  bool
	}{
		{"proxy", true},
		{"direct", false},
	} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		done := make(chan error, 1)
		go func() {
			done <- func() error {
				conn, err := listener.Accept()
				if err != nil {
					return err
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				server := stdtls.Server(conn, &stdtls.Config{Certificates: []stdtls.Certificate{certificate}, MinVersion: stdtls.VersionTLS13})
				data, err := io.ReadAll(server)
				if err != nil {
					return err
				}
				if len(data) != upload {
					return io.ErrUnexpectedEOF
				}
				_, err = server.Write(make([]byte, download))
				if err != nil {
					return err
				}
				return server.CloseWrite()
			}()
		}()
		config, err := NewClient(context.Background(), log.NewNOPFactory().Logger(), "127.0.0.1", option.OutboundTLSOptions{
			Enabled: true, ServerName: "example.org", Insecure: true, UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		})
		require.NoError(t, err)
		conn, err := NewDialer(dialer.NewDetour(outbounds, test.detour, false), config).DialTLSContext(context.Background(), M.SocksaddrFromNet(listener.Addr()))
		require.NoError(t, err)
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		_, err = conn.Write(make([]byte, upload))
		require.NoError(t, err)
		duplex, isDuplex := N.UnwrapWriter(conn).(N.WriteCloser)
		require.True(t, isDuplex)
		require.NoError(t, duplex.CloseWrite())
		received, err := io.ReadAll(conn)
		require.NoError(t, err, test.detour)
		require.Len(t, received, download, test.detour)
		require.NoError(t, <-done, test.detour)
		require.NoError(t, conn.Close())
		dialed := direct.dialed
		if test.detour == "proxy" {
			dialed = proxy.dialed
		}
		records := dialed.applicationRecords(t)
		require.Equal(t, test.alert, records[len(records)-1] == alert, "%s: %v", test.detour, records)
		listener.Close()
	}
}
