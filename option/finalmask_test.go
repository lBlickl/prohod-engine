package option

import (
	"testing"

	"github.com/sagernet/sing/common/json"
	"github.com/stretchr/testify/require"
)

// The UDP mask is the flat xicmp entry the router emits:
// {"udp":[{"type":"xicmp","dgram":true,"ips":["31.77.136.218"]}]}.
func TestFinalMaskUDPOptions(t *testing.T) {
	var options FinalMaskOptions
	require.NoError(t, json.Unmarshal([]byte(`{
		"tcp": [{"type": "fragment", "packets": "tlshello", "length": "11-24"}],
		"udp": [{"type": "xicmp", "dgram": true, "ips": ["31.77.136.218"]}]
	}`), &options))
	require.Equal(t, []FinalMaskTCPOptions{{
		Type:    "fragment",
		Packets: "tlshello",
		Length:  &V2RayXHTTPRange{From: 11, To: 24},
	}}, options.TCP, "the TCP mask still parses beside the UDP one")
	require.Equal(t, []FinalMaskUDPOptions{{
		Type:  "xicmp",
		Dgram: true,
		IPs:   []string{"31.77.136.218"},
	}}, options.UDP)

	// dgram and ips are optional: no dgram is a raw socket, no ips is the destination IP.
	var minimal FinalMaskOptions
	require.NoError(t, json.Unmarshal([]byte(`{"udp": [{"type": "xicmp"}]}`), &minimal))
	require.Equal(t, []FinalMaskUDPOptions{{Type: "xicmp"}}, minimal.UDP)

	output, err := json.Marshal(options)
	require.NoError(t, err)
	var again FinalMaskOptions
	require.NoError(t, json.Unmarshal(output, &again))
	require.Equal(t, options, again)
}

// The Hysteria outbounds take the flat finalmask in their JSON, as the router emits it.
func TestHysteriaOutboundsFinalMask(t *testing.T) {
	var hysteria HysteriaOutboundOptions
	require.NoError(t, json.Unmarshal([]byte(`{
		"server": "31.77.136.218",
		"server_port": 41443,
		"auth_str": "secret",
		"finalmask": {"udp": [{"type": "xicmp", "dgram": true, "ips": ["31.77.136.218"]}]}
	}`), &hysteria))
	require.Equal(t, "31.77.136.218", hysteria.Server)
	require.Equal(t, uint16(41443), hysteria.ServerPort)
	require.NotNil(t, hysteria.FinalMask)
	require.Equal(t, []FinalMaskUDPOptions{{
		Type:  "xicmp",
		Dgram: true,
		IPs:   []string{"31.77.136.218"},
	}}, hysteria.FinalMask.UDP)

	var hysteria2 Hysteria2OutboundOptions
	require.NoError(t, json.Unmarshal([]byte(`{
		"server": "31.77.136.218",
		"server_port": 41443,
		"password": "secret",
		"finalmask": {"udp": [{"type": "xicmp", "dgram": true, "ips": ["31.77.136.218"]}]}
	}`), &hysteria2))
	require.Equal(t, "31.77.136.218", hysteria2.Server)
	require.NotNil(t, hysteria2.FinalMask)
	require.Equal(t, []FinalMaskUDPOptions{{
		Type:  "xicmp",
		Dgram: true,
		IPs:   []string{"31.77.136.218"},
	}}, hysteria2.FinalMask.UDP)
}
