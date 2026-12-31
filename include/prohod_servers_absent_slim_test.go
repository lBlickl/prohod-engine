//go:build podkop_slim && !prohod_servers

package include

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestProhodServersAbsentRefused(t *testing.T) {
	for _, inboundType := range []string{"socks", "http", "shadowsocks", "vmess", "trojan", "vless", "anytls", "hysteria2", "tuic"} {
		config := `{"inbounds": [{"type": "` + inboundType + `", "listen": "127.0.0.1", "listen_port": 0}]}`
		require.ErrorContains(t, newBox(config), inboundType+" inbound"+notIncludedSlim, config)
	}
}
