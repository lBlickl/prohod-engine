//go:build with_utls && go1.25 && badlinkname

package tls

import (
	"context"
	stdtls "crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/badtls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// A TLS 1.2 server may ask for a new handshake (HelloRequest). With the hello of a browser it
// is refused, the read ends with an error, and the process goes on: through the read waiter,
// with which the copy loop reads, and through Read, with which the transports read. The
// handshake state is released by then (releaseHandshakeState). Before the uTLS copy refused
// it, the read waiter ended in a panic of the session controller and Read in a nil pointer.
func TestHelloRequestIsRefused(t *testing.T) {
	certificate := handshakeCertificate(t)
	for _, name := range []string{
		"chrome", "firefox", "edge", "edge159", "safari", "ios", "android", "360", "qq", "random", "randomized",
	} {
		for _, reader := range []string{"waiter", "read"} {
			t.Run(name+"/"+reader, func(t *testing.T) {
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer listener.Close()
				accepted := make(chan *stdtls.Conn, 1)
				go func() {
					serverSide, acceptErr := listener.Accept()
					if acceptErr != nil {
						return
					}
					server := stdtls.Server(serverSide, &stdtls.Config{
						Certificates: []stdtls.Certificate{certificate}, MaxVersion: stdtls.VersionTLS12,
					})
					_ = server.Handshake()
					accepted <- server
				}()
				config, err := NewUTLSClient(context.Background(), log.NewNOPFactory().Logger(), "test", option.OutboundTLSOptions{
					Enabled: true, Insecure: true, UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: name},
				})
				require.NoError(t, err)
				clientSide, err := net.Dial("tcp", listener.Addr().String())
				require.NoError(t, err)
				defer clientSide.Close()
				require.NoError(t, clientSide.SetDeadline(time.Now().Add(10*time.Second)))
				client, err := ClientHandshake(context.Background(), clientSide, config)
				require.NoError(t, err)
				require.Equal(t, uint16(stdtls.VersionTLS12), client.ConnectionState().Version)
				server := <-accepted
				defer server.Close()

				raw, err := badtls.NewRawConn(server)
				require.NoError(t, err)
				raw.Out.Lock()
				_, err = raw.WriteRecordLocked(22, []byte{0, 0, 0, 0})
				raw.Out.Unlock()
				require.NoError(t, err)
				if reader == "waiter" {
					waiter, isReadWaiter := client.(N.ReadWaiter)
					require.True(t, isReadWaiter)
					waiter.InitializeReadWaiter(N.ReadWaitOptions{})
					_, err = waiter.WaitReadBuffer()
				} else {
					_, err = client.Read(make([]byte, 16))
				}
				require.ErrorContains(t, err, "no renegotiation")
			})
		}
	}
}
