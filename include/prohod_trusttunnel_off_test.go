//go:build podkop_slim && !with_trusttunnel

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProhodTrustTunnelTagOffRefused(t *testing.T) {
	err := newBox(`{"outbounds": [{"type": "trusttunnel", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p", "tls": {"enabled": true}}]}`)
	require.ErrorContains(t, err, "trusttunnel is not included in this build, rebuild with -tags with_trusttunnel")
	err = newBox(`{"inbounds": [{"type": "trusttunnel", "listen": "127.0.0.1", "listen_port": 0}]}`)
	require.ErrorContains(t, err, "trusttunnel is not included in this build, rebuild with -tags with_trusttunnel")
}
