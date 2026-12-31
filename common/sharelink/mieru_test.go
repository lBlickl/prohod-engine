//go:build with_mieru

package sharelink

import (
	"testing"

	mieruappctl "github.com/enfein/mieru/v3/pkg/appctl"
	mierupb "github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
	"github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestSharelinkMieruSimpleLink(t *testing.T) {
	t.Parallel()
	outbound, warnings, err := Decode("mierus://alice:s3cret@203.0.113.7?profile=default&port=2012-2022&protocol=TCP&multiplexing=MULTIPLEXING_HIGH#Mieru")
	require.NoError(t, err)
	require.Empty(t, warnings)
	require.Equal(t, constant.TypeMieru, outbound.Type)
	require.Equal(t, "Mieru", outbound.Tag)
	options := optionsOf[option.MieruOutboundOptions](t, outbound)
	require.Equal(t, "203.0.113.7", options.Server)
	require.Equal(t, "alice", options.UserName)
	require.Equal(t, "s3cret", options.Password)
	require.Equal(t, "TCP", options.Transport)
	require.Equal(t, []string{"2012-2022"}, []string(options.ServerPortRanges))
	require.Equal(t, "MULTIPLEXING_HIGH", options.Multiplexing)
}

func TestSharelinkMieruStandardLink(t *testing.T) {
	t.Parallel()
	link, err := mieruappctl.ClientConfigToURL(&mierupb.ClientConfig{
		Profiles: []*mierupb.ClientProfile{{
			ProfileName:   proto.String("default"),
			Mtu:           proto.Int32(1280),
			HandshakeMode: mierupb.HandshakeMode_HANDSHAKE_NO_WAIT.Enum(),
			User:          &mierupb.User{Name: proto.String("alice"), Password: proto.String("s3cret")},
			Servers: []*mierupb.ServerEndpoint{{
				DomainName: proto.String("mieru.example"),
				PortBindings: []*mierupb.PortBinding{{
					Port: proto.Int32(443), Protocol: mierupb.TransportProtocol_TCP.Enum(),
				}},
			}},
		}},
		ActiveProfile: proto.String("default"),
	})
	require.NoError(t, err)
	outbound, _, err := Decode(link)
	require.NoError(t, err)
	require.Equal(t, constant.TypeMieru, outbound.Type)
	options := optionsOf[option.MieruOutboundOptions](t, outbound)
	require.Equal(t, "mieru.example", options.Server)
	require.EqualValues(t, 443, options.ServerPort)
	require.Equal(t, "TCP", options.Transport)
	require.EqualValues(t, 1280, options.MTU)
	require.Equal(t, "HANDSHAKE_NO_WAIT", options.HandshakeMode)
}

func TestSharelinkMieruLinksAsMieruReadsThem(t *testing.T) {
	t.Parallel()
	tcp, udp := mierupb.TransportProtocol_TCP.Enum(), mierupb.TransportProtocol_UDP.Enum()
	level := mierupb.MultiplexingLevel_MULTIPLEXING_HIGH
	profiles := []*mierupb.ClientProfile{{
		ProfileName: proto.String("plain"),
		User:        &mierupb.User{Name: proto.String("alice"), Password: proto.String("s3cret")},
		Servers: []*mierupb.ServerEndpoint{{
			DomainName:   proto.String("mieru.example"),
			PortBindings: []*mierupb.PortBinding{{Port: proto.Int32(443), Protocol: tcp}},
		}},
	}, {
		ProfileName:   proto.String("every field"),
		User:          &mierupb.User{Name: proto.String("b@b:/?#"), Password: proto.String("p&s=s+w%d")},
		Mtu:           proto.Int32(1400),
		Multiplexing:  &mierupb.MultiplexingConfig{Level: &level},
		HandshakeMode: mierupb.HandshakeMode_HANDSHAKE_NO_WAIT.Enum(),
		TrafficPattern: &mierupb.TrafficPattern{
			Seed:        proto.Int32(7),
			UnlockAll:   proto.Bool(true),
			TcpFragment: &mierupb.TCPFragment{Enable: proto.Bool(true), MaxSleepMs: proto.Int32(10)},
		},
		Servers: []*mierupb.ServerEndpoint{{
			IpAddress: proto.String("203.0.113.7"),
			PortBindings: []*mierupb.PortBinding{
				{PortRange: proto.String("2012-2022"), Protocol: udp},
				{Port: proto.Int32(2030), Protocol: udp},
			},
		}, {
			IpAddress:    proto.String("2001:db8::7"),
			PortBindings: []*mierupb.PortBinding{{Port: proto.Int32(8964), Protocol: tcp}},
		}},
	}}
	var links []string
	for _, profile := range profiles {
		profileLinks, err := mieruappctl.ClientProfileToMultiURLs(profile)
		require.NoError(t, err)
		links = append(links, profileLinks...)
	}
	configLink, err := mieruappctl.ClientConfigToURL(&mierupb.ClientConfig{Profiles: profiles, ActiveProfile: proto.String("every field")})
	require.NoError(t, err)
	links = append(links, configLink,
		"mierus://alice@mieru.example?profile=p&port=443&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?port=443&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&port=443",
		"mierus://alice:s3cret@mieru.example?profile=p&port=0&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&port=65536&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&port=2022-2012&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&port=1-2-3&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&mtu=x&port=443&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&traffic-pattern=%25&port=443&protocol=TCP",
		"mieru://not base64",
	)
	for _, link := range links {
		want, wantErr := mieruappctl.ParseURLClientConfig(link)
		got, err := parseMieruClientConfig(link)
		if (err == nil) != (wantErr == nil) {
			t.Fatalf("%s: got error %v, mieru got %v", link, err, wantErr)
		}
		if err == nil && !proto.Equal(got, want) {
			t.Fatalf("%s:\ngot   %v\nmieru %v", link, got, want)
		}
	}

	// Multi-profile links must not silently pick the wrong profile; a single-server
	// link from mieru's own encoder decodes through sharelink.Decode into one outbound.
	multiLink, err := mieruappctl.ClientConfigToURL(&mierupb.ClientConfig{Profiles: profiles})
	require.NoError(t, err)
	_, _, err = Decode(multiLink)
	require.ErrorContains(t, err, "active_profile")

	singleLinks, err := mieruappctl.ClientProfileToMultiURLs(profiles[0])
	require.NoError(t, err)
	for _, link := range singleLinks {
		_, _, err = Decode(link)
		require.NoError(t, err, link)
	}
}

func TestSharelinkMieruOutboundRejectsInvalidProfiles(t *testing.T) {
	t.Parallel()
	for _, link := range []string{
		"mierus://alice:s3cret@mieru.example?profile=p&port=443&protocol=UDP&port=444&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&port=0&protocol=TCP",
		"mierus://alice:s3cret@mieru.example?profile=p&port=443",
	} {
		_, _, err := Decode(link)
		require.Error(t, err, link)
	}
}
