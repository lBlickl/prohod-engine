//go:build podkop_slim && prohod_servers

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProhodServersLoad(t *testing.T) {
	for _, config := range []string{
		`{"inbounds": [{"type": "socks", "listen": "127.0.0.1", "listen_port": 0}]}`,
		`{"inbounds": [{"type": "http", "listen": "127.0.0.1", "listen_port": 0}]}`,
		`{"inbounds": [{"type": "shadowsocks", "listen": "127.0.0.1", "listen_port": 0, "method": "aes-128-gcm", "password": "p"}]}`,
		`{"inbounds": [{"type": "vmess", "listen": "127.0.0.1", "listen_port": 0, "users": [{"uuid": "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"}]}]}`,
		`{"inbounds": [{"type": "trojan", "listen": "127.0.0.1", "listen_port": 0, "users": [{"password": "p"}]}]}`,
		`{"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": 0, "users": [{"uuid": "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"}]}]}`,
		`{"inbounds": [{"type": "anytls", "listen": "127.0.0.1", "listen_port": 0, "users": [{"password": "p"}]}]}`,
	} {
		require.NoError(t, newBox(config), config)
	}
	require.ErrorContains(t, newBox(`{"inbounds": [{"type": "tun"}]}`), "tun inbound"+notIncludedSlim)
}
