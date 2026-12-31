//go:build prohod_servers && with_trusttunnel && with_mieru && with_wireguard && with_gvisor

package include

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/sagernet/sing-box/common/sharelink"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

const prohodTestUUID = "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"

func prohodKeyBase64(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func TestProhodCanonicalConfigurationLoads(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	decryption := "mlkem768x25519plus.native.600s." + base64.RawURLEncoding.EncodeToString(priv.Bytes())

	config := `{
		"log": {"level": "error"},
		"endpoints": [{
			"type": "amneziawg",
			"tag": "awg-out",
			"system": false,
			"address": ["10.0.0.2/32"],
			"private_key": "` + prohodKeyBase64(1) + `",
			"amnezia": {
				"jc": 4, "jmin": 40, "jmax": 70,
				"s1": 30, "s2": 40, "s3": 20, "s4": 16,
				"h1": "100000-200000", "h2": "300000-400000", "h3": 500000, "h4": {"from": 700000, "to": 800000},
				"random_trailers": true, "disable_cookies": true
			},
			"peers": [{
				"address": "127.0.0.1", "port": 51820,
				"public_key": "` + prohodKeyBase64(2) + `",
				"allowed_ips": ["0.0.0.0/0"],
				"persistent_keepalive_interval": "15-25"
			}]
		}, {
			"type": "wireguard",
			"tag": "wg-plain",
			"system": false,
			"address": ["10.0.1.2/32"],
			"private_key": "` + prohodKeyBase64(3) + `",
			"peers": [{
				"address": "127.0.0.1", "port": 51821,
				"public_key": "` + prohodKeyBase64(4) + `",
				"allowed_ips": ["0.0.0.0/0"],
				"persistent_keepalive_interval": 25
			}]
		}],
		"inbounds": [
			{"type": "trojan", "tag": "trojan-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"password": "p"}], "tls": ` + prohodServerTLS() + `},
			{"type": "hysteria2", "tag": "hy2-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"password": "p"}], "tls": ` + prohodServerTLS() + `},
			{"type": "vless", "tag": "vless-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"uuid": "` + prohodTestUUID + `"}], "tls": ` + prohodServerTLS() + `},
			{"type": "vless", "tag": "vless-enc-in", "listen": "127.0.0.1", "listen_port": 0, "decryption": "` + decryption + `", "users": [{"uuid": "` + prohodTestUUID + `", "flow": "xtls-rprx-vision"}]},
			{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 0},
			{"type": "http", "tag": "http-in", "listen": "127.0.0.1", "listen_port": 0},
			{"type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "listen_port": 0, "method": "aes-128-gcm", "password": "p"},
			{"type": "vmess", "tag": "vmess-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"uuid": "` + prohodTestUUID + `"}]},
			{"type": "tuic", "tag": "tuic-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"uuid": "` + prohodTestUUID + `", "password": "p"}], "tls": ` + prohodServerTLS() + `},
			{"type": "anytls", "tag": "anytls-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"password": "p"}]},
			{"type": "trusttunnel", "tag": "tt-in", "listen": "127.0.0.1", "listen_port": 0, "users": [{"username": "u", "password": "p"}], "tls": ` + prohodServerTLS() + `},
			{"type": "mieru", "tag": "mieru-in", "listen": "127.0.0.1", "listen_port": 20001, "transport": "TCP", "users": [{"name": "u", "password": "p"}]}
		],
		"outbounds": [
			{"type": "trusttunnel", "tag": "tt-tcp", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p", "tls": ` + prohodTLS() + `},
			{"type": "trusttunnel", "tag": "tt-quic", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p", "quic": true, "quic_congestion_control": "bbr", "tls": ` + prohodTLS() + `},
			{"type": "mieru", "tag": "mieru-out", "server": "127.0.0.1", "server_port": 20002, "username": "u", "password": "p", "transport": "TCP", "multiplexing": "MULTIPLEXING_DEFAULT"}
		]
	}`
	mustProhodBox(t, config)
}

func TestProhodShareLinksCreateOutbounds(t *testing.T) {
	for _, link := range []string{
		"tt://?AAECAQ92cG4uZXhhbXBsZS5jb20FBWFsaWNlBglzZWNyZXQxMjMCCzEuMi4zLjQ6NDQz",
		"mierus://alice:s3cret@127.0.0.1?profile=default&port=20002&protocol=TCP#mieru-node",
	} {
		decoded, _, err := sharelink.Decode(link)
		require.NoError(t, err, link)
		raw, err := json.Marshal(decoded)
		require.NoError(t, err)
		mustProhodBox(t, `{"outbounds": [`+string(raw)+`]}`)
	}
	_, _, err := sharelink.Decode("mieru://!!!")
	require.ErrorContains(t, err, "decode mieru link")
}

func TestProhodVLESSDecryptionInvalidRefused(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	key := base64.RawURLEncoding.EncodeToString(priv.Bytes())
	for _, bad := range []string{
		"mlkem768x25519plus.native.0rtt." + key,
		"mlkem768x25519plus.plain.600s." + key,
		"mlkem768x25519plus.native.600s.short",
	} {
		config := `{"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": 0, "decryption": "` + bad + `", "users": [{"uuid": "` + prohodTestUUID + `"}]}]}`
		err := prohodCheckBox(config)
		require.ErrorContains(t, err, "decryption")
		require.NotContains(t, err.Error(), key)
	}
}
