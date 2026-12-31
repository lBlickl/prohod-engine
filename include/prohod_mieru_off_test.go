//go:build podkop_slim && !with_mieru

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProhodMieruTagOffRefused(t *testing.T) {
	err := newBox(`{"outbounds": [{"type": "mieru", "server": "127.0.0.1", "server_port": 20002, "username": "u", "password": "p", "transport": "TCP"}]}`)
	require.ErrorContains(t, err, "mieru is not included in this build, rebuild with -tags with_mieru")
	err = newBox(`{"inbounds": [{"type": "mieru", "listen": "127.0.0.1", "listen_port": 20001}]}`)
	require.ErrorContains(t, err, "mieru is not included in this build, rebuild with -tags with_mieru")
}
