package sharelink

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

const (
	trustTunnelMinimalLink = "tt://?AAECAQ92cG4uZXhhbXBsZS5jb20FBWFsaWNlBglzZWNyZXQxMjMCCzEuMi4zLjQ6NDQz"
	trustTunnelFullLink    = "tt://?AAECARZzZWN1cmUudnBuLmV4YW1wbGUuY29tBQxwcmVtaXVtX3VzZXIGFHZlcnlfc2VjcmV0X3Bhc3N3b3JkAhAxOTIuMTY4LjEuMTo4NDQzAgwxMC4wLjAuMTo0NDMLCWEwYjAvZjBmMAMPY2RuLmV4YW1wbGUub3JnBAEACgEBCQECDAZPZmZpY2UNDg10bHM6Ly8xLjEuMS4x"
	trustTunnelCertLink    = "tt://?AAECAQ92cG4uZXhhbXBsZS5jb20FA2JvYgYJcEBzczp3L3JkAhFbMjAwMTpkYjg6OjFdOjQ0MwoBAQhBqzCCAacwggFNoAMCAQICFHOv5TrL5qeepw8EybZ-5ukOcKOaMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD3Zwbi5leGFtcGxlLmNvbTAgFw0yNjEwMjAwNzUxMzhaGA8yMTI2MDkyNjA3NTEzOFowGjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhGFFLgDaOKtrPYZ8xRPadekJvHgcgNzp_aaD20Fka1P5lrIudB7a3AoiP7OYmueU4bmGAU6i-sK23gMcP8Y53KNvMG0wHQYDVR0OBBYEFBokiAwSxGMK5UTzQ9usZC1xPCQnMB8GA1UdIwQYMBaAFBokiAwSxGMK5UTzQ9usZC1xPCQnMA8GA1UdEwEB_wQFMAMBAf8wGgYDVR0RBBMwEYIPdnBuLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIQD_aiBy_xyLnqtTk8Uz_1a-bNHFcdo5iFHtgFm9epIi7AIgXM7bxYnKVxhTowuzsDPDPj6ZBOBDkvh2b6j-CfSXF1kMCUhvbWUgbm9kZQ"
	trustTunnelSNICertLink = "tt://?AAECAQ92cG4uZXhhbXBsZS5jb20FBWNhcm9sBgZzM2NyZXQCEDE5OC41MS4xMDAuNzo0NDMDD2Nkbi5leGFtcGxlLm9yZwhBqzCCAacwggFNoAMCAQICFHOv5TrL5qeepw8EybZ-5ukOcKOaMAoGCCqGSM49BAMCMBoxGDAWBgNVBAMMD3Zwbi5leGFtcGxlLmNvbTAgFw0yNjEwMjAwNzUxMzhaGA8yMTI2MDkyNjA3NTEzOFowGjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEhGFFLgDaOKtrPYZ8xRPadekJvHgcgNzp_aaD20Fka1P5lrIudB7a3AoiP7OYmueU4bmGAU6i-sK23gMcP8Y53KNvMG0wHQYDVR0OBBYEFBokiAwSxGMK5UTzQ9usZC1xPCQnMB8GA1UdIwQYMBaAFBokiAwSxGMK5UTzQ9usZC1xPCQnMA8GA1UdEwEB_wQFMAMBAf8wGgYDVR0RBBMwEYIPdnBuLmV4YW1wbGUuY29tMAoGCCqGSM49BAMCA0gAMEUCIQD_aiBy_xyLnqtTk8Uz_1a-bNHFcdo5iFHtgFm9epIi7AIgXM7bxYnKVxhTowuzsDPDPj6ZBOBDkvh2b6j-CfSXF1k"
	trustTunnelSubOnlyLink = "tt://?AAECDi5odHRwczovL3VzZXI6cGFzc0B2cG4uZXhhbXBsZS5jb20vc3Vic2NyaXB0aW9u"
)

var (
	trustTunnelCertificate = []string{
		"-----BEGIN CERTIFICATE-----",
		"MIIBpzCCAU2gAwIBAgIUc6/lOsvmp56nDwTJtn7m6Q5wo5owCgYIKoZIzj0EAwIw",
		"GjEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMCAXDTI2MTAyMDA3NTEzOFoYDzIx",
		"MjYwOTI2MDc1MTM4WjAaMRgwFgYDVQQDDA92cG4uZXhhbXBsZS5jb20wWTATBgcq",
		"hkjOPQIBBggqhkjOPQMBBwNCAASEYUUuANo4q2s9hnzFE9p16Qm8eByA3On9poPb",
		"QWRrU/mWsi50HtrcCiI/s5ia55ThuYYBTqL6wrbeAxw/xjnco28wbTAdBgNVHQ4E",
		"FgQUGiSIDBLEYwrlRPND26xkLXE8JCcwHwYDVR0jBBgwFoAUGiSIDBLEYwrlRPND",
		"26xkLXE8JCcwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgg92cG4uZXhhbXBs",
		"ZS5jb20wCgYIKoZIzj0EAwIDSAAwRQIhAP9qIHL/HIueq1OTxTP/Vr5s0cVx2jmI",
		"Ue2AWb16kiLsAiBcztvFicpXGFOjC7OwM8M+PpkE4EOS+HZvqP4J9JcXWQ==",
		"-----END CERTIFICATE-----",
	}
	trustTunnelCertificateKeyHash = "buIyZbc+vp6maJYhw/3ovQ8w5F52MjXhKbCqkhQ140M="
)

func TestSharelinkTrustTunnel(t *testing.T) {
	t.Parallel()
	keyHash, err := base64.StdEncoding.DecodeString(trustTunnelCertificateKeyHash)
	require.NoError(t, err)
	tests := []struct {
		name string
		link string
		want option.TrustTunnelOutboundOptions
		tag  string
	}{
		{"minimal", trustTunnelMinimalLink, option.TrustTunnelOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "1.2.3.4", ServerPort: 443},
			Username:      "alice",
			Password:      "secret123",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
				Enabled: true, ServerName: "vpn.example.com",
			}},
		}, ""},
		{"every field", trustTunnelFullLink, option.TrustTunnelOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "192.168.1.1", ServerPort: 8443},
			Username:      "premium_user",
			Password:      "very_secret_password",
			QUIC:          true,
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
				Enabled: true, ServerName: "cdn.example.org",
			}},
		}, "Office"},
		{"self-signed certificate", trustTunnelCertLink, option.TrustTunnelOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "2001:db8::1", ServerPort: 443},
			Username:      "bob",
			Password:      "p@ss:w/rd",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
				Enabled: true, ServerName: "vpn.example.com", Certificate: trustTunnelCertificate, Fragment: true,
			}},
		}, "Home node"},
		{"custom SNI with certificate", trustTunnelSNICertLink, option.TrustTunnelOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "198.51.100.7", ServerPort: 443},
			Username:      "carol",
			Password:      "s3cret",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
				Enabled: true, ServerName: "cdn.example.org", CertificatePublicKeySHA256: badoption.Listable[[]byte]{keyHash},
			}},
		}, ""},
		{"name in the fragment", trustTunnelMinimalLink + "#My%20node", option.TrustTunnelOutboundOptions{
			ServerOptions: option.ServerOptions{Server: "1.2.3.4", ServerPort: 443},
			Username:      "alice",
			Password:      "secret123",
			OutboundTLSOptionsContainer: option.OutboundTLSOptionsContainer{TLS: &option.OutboundTLSOptions{
				Enabled: true, ServerName: "vpn.example.com",
			}},
		}, "My node"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			outbound, warnings, err := Decode(test.link)
			require.NoError(t, err)
			require.Empty(t, warnings)
			require.Equal(t, constant.TypeTrustTunnel, outbound.Type)
			require.Equal(t, test.tag, outbound.Tag)
			require.Equal(t, test.want, optionsOf[option.TrustTunnelOutboundOptions](t, outbound))
		})
	}
}

func TestSharelinkTrustTunnelRefusals(t *testing.T) {
	t.Parallel()
	field := func(tag, value string) string {
		return string([]byte{tag[0], byte(len(value))}) + value
	}
	encode := func(payload string) string {
		return "tt://?" + base64.RawURLEncoding.EncodeToString([]byte(payload))
	}
	server := field("\x01", "vpn.example.com") + field("\x05", "alice") + field("\x06", "secret") + field("\x02", "1.2.3.4:443")
	for name, test := range map[string]struct {
		link string
		want string
	}{
		"subscription only":     {trustTunnelSubOnlyLink, "only names a subscription"},
		"auth key":              {encode(field("\x00", "\x02") + server + field("\x0f", "00112233445566778899aabbccddeeff")), "client_random_auth_key"},
		"newer format":          {encode(field("\x00", "\x03") + server), "format version 3"},
		"no password":           {encode(field("\x01", "vpn.example.com") + field("\x05", "alice") + field("\x02", "1.2.3.4:443")), "without password"},
		"unknown protocol":      {encode(server + field("\x09", "\x03")), "unknown upstream_protocol 3"},
		"malformed flag":        {encode(server + field("\x07", "\x02")), "skip_verification"},
		"cut short":             {encode(server[:len(server)-2]), "cut short"},
		"address without port":  {encode(field("\x01", "vpn.example.com") + field("\x05", "alice") + field("\x06", "secret") + field("\x02", "1.2.3.4")), "TrustTunnel address"},
		"settings in the host":  {"tt://" + strings.TrimPrefix(trustTunnelMinimalLink, "tt://?"), "after tt://?"},
		"bad base64":            {"tt://?!!!", "decode TrustTunnel link"},
		"no settings separator": {"tt://", "after tt://?"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := Decode(test.link)
			require.ErrorContains(t, err, test.want)
		})
	}
}
