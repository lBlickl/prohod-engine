//go:build podkop_slim && prohod_servers && with_quic

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProhodServersQUICLoad(t *testing.T) {
	for _, config := range []string{
		`{"inbounds": [{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": 0, "users": [{"password": "p"}], "tls": {"enabled": true, ` + testCertificate + `}}]}`,
		`{"inbounds": [{"type": "tuic", "listen": "127.0.0.1", "listen_port": 0, "users": [{"uuid": "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11", "password": "p"}], "tls": {"enabled": true, ` + testCertificate + `}}]}`,
	} {
		require.NoError(t, newBox(config), config)
	}
}
